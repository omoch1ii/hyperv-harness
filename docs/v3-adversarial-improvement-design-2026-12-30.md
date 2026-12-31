# Hyper-V Harness v3 アーキテクチャ改善詳細設計書（Rev.2 — 外部敵対的レビュー反映版）

- **作成日**: 2026-12-30（Rev.2: 2026-12-31 独立フレッシュコンテキスト敵対的レビュー＋公開一次資料裏取り反映）
- **対象リポジトリ**: `hyperv-harness` および連携先 `ARTEX`
- **目的**: ARTEX エージェントとの協調による Hyper-V 未知脆弱性（L2→L1 脱出・DoS・情報漏洩）探索性能および無人自動化の抜本的引き上げ。

---

## 1. 現状のアーキテクチャ課題総括（実コード・実測DB裏取り）

### 1.1 実測実績（`.state/state.db` 集計）

- **全 49 ジョブ**: `done` 38件（790/790 cases, 42 recoveries）、`budget_stop` 2件（119/160 cases, 3 recoveries）、`controls_failed` 3件（0/280 cases）、`failed` 5件（5/2,225 cases）、`cancelled` 1件（0/80 cases）。
- **全 914 Verdict**: `negative` **783件（85.7%）**、`inconclusive` **88件（9.6%）**、`host_wedge` **43件（4.7%）**、実クラッシュ（`host_bugcheck` / `vmwp` crash）**0件**。
- **スループット実測**: リカバリ無し小バッチ **3.75〜8.77 cases/s**（例: `conc-vtpm-test` 8.77 c/s、`vmbus-unbound-v2-bench-bench` 6.67 c/s）／リカバリ発生時 **0.18〜0.48 cases/s**（例: `perf-smoke-20261230` 0.26 c/s、`wedge-state-exp-20261229` 0.48 c/s）。

### 1.2 発見能力を頭打ちにしている 5 大ボトルネック（Rev.1 の致命的見落としを補完）

| # | ボトルネック | 実コード根拠（`file:line`） | 影響 |
| --- | --- | --- | --- |
| **E1** | **L2 攻撃サーフェス深度の不足（Fuzzing Theater）** | `assets/l2/synthvid_fuzz.c:175,182,264`, `hvcall_fuzz.c:21-48`, `vmbus_core_fuzz.c:31,36,42-51,177-182,244-265,340`, `storvsp.py:11-14,138-143`, `vsmb_plan9.py:98-108,203`, `netvsc_rndis.py:21-31`, `uefi_vtpm.py:2-7,246,255-260` | `charp` sysfs 1024B 上限により生ペイロード ≤511B に制限（16KiB VMBus / 4KiB Hypercall 到達不可）。`vmbus_core_fuzz.c` のリング指標・`threads` はログ出力のみの死蔵パラメータ＋mutex 直列化。`synthvid` バージョン定数 `0x00030005` は `SYNTHVID_VERSION(3,5)=0x00050003` のエンディアン誤り。Python プローブの大半が Linux ゲストドライバ経由の read-only またはパスサニタイズ済み。 |
| **E2** | **並行性・TOCTOU・Double-Fetch 欠如** | `assets/l2/vmbus_core_fuzz.c:340`, `bin/hvlab-l2run` | Hyper-V L2→L1 脆弱性の主戦場である VMBus リング Double-Fetch や GPADL 破棄レース（DMA 進行中の `vmbus_teardown_gpadl`）を表現・実行できない。 |
| **E3** | **サブクラッシュ・フィードバック枯渇** | `hvcall_fuzz.c:51-62`, `vmbus_core_fuzz.c:55-65`, `archive.py:1-7` | クラッシュしない限り `HV_STATUS_*`・VMBus 応答バイト差分・L1 ETW/WPP 到達度が `adaptive.py` や ARTEX に返らず、入口ヘッダ弾きと深部パーサ到達を区別できない。 |
| **E4** | **エージェント表現力の断絶** | `mcp_server.py:658,740`, `campaign.py`, `mutator.py` | `hv_run_probe`（使い捨て単発）と `hv_run_campaign`（静的 YAML パラメータ変異）の二択しかなく、ARTEX がステートフル多段プロトコル検証やカスタム C/Python プローブを反復できない。 |
| **E5** | **ARTEX 証跡検証ゲートの非互換** | `ARTEX/agent/tools.go:1961`, `ARTEX/db/finding_traffic.go:780-895`, `manifest_export.py:37-75` | `VerifyFindingProofForNode` は ARTEX HTTP プロキシの `finding_traffic_bindings` を照合する設計であり、`.zip` や `archive-manifest.json` では決して通過しない。 |

---

## 2. 改善詳細設計（Phase 0 〜 Phase D）

### 2.1 Phase 0（最優先）: 攻撃サーフェス深度・並行性・フィードバック・エージェント表現力の刷新

#### 0-1. `/dev/hvlab_fuzz`（`ioctl` + `mmap`）トランスポート導入と C モジュール欠陥修正
- **対象**: `assets/l2/vmbus_core_fuzz.c`, `assets/l2/synthvid_fuzz.c`, `assets/l2/hvcall_fuzz.c`, `assets/l2/unbound_vmbus_fuzz.c`, `assets/l2/hv_balloon_fuzz.c`, `bin/hvlab-l2run`
- **設計**:
  1. **sysfs `charp` 1024B 上限の撤廃**: 既存の `module_param(..., charp, 0644)` 経路は後方互換の簡易経路として残しつつ、共通キャラクタデバイス `/dev/hvlab_fuzz`（`miscdevice`）を導入する。
     - `mmap()` で最大 64 KiB の共有バッファ（入力ペイロード・応答受信バッファ・共有 GPADL ページ）をユーザー空間へ直接マップし、`ioctl(HVLAB_IOC_EXEC)` で構造化コマンド（`op`, `payload_len`, `hdr_words`, `flags`, `timeout_ms`）を投入する。
     - これにより 16 KiB `MAX_PKT` VMBus パケット、4 KiB 境界整列済み Hypercall Rep-Call 入力ページ、大型 SynthVid カーソル/EDID/VRAM 構造体を `-ENOSPC` なしで送出可能にする。
  2. **`synthvid_fuzz.c:182` バージョンエンディアン修正**: `SYNTHVID_VERSION(major, minor)` を `((minor << 16) | (major))` としてマクロ定義し、既定値を `0x00050003`（3.5）へ修正（および 3.2/3.5/5.3 の切替をスキーマで明示可能にする）。
  3. **`vmbus_core_fuzz.c` の死蔵パラメータ実装と直列化解除**:
     - `read_index` / `write_index` / `ring_size` をログ出力のみから、実際のアウトバウンドリングヘッダ（`hv_ring_buffer`）操作（境界外・ラップアラウンド・不整合長テスト、復元ガード付き）へ接続する。
     - `gpadl_restore` を新規 GPADL 確保ではなく、既存 GPADL ハンドルに対する再割当／二重解放／使用中解放テストへ修正する。
     - `hvcall_fuzz.c:21-48` の既定値を見直し、4 KiB 入力ページ構造体・有効オーバーレイ GPA の自動セットアップモードを追加する。

#### 0-2. 真のマルチ vCPU 並行レース（Double-Fetch / GPADL Teardown）ハーネス
- **対象**: `assets/l2/vmbus_core_fuzz.c`（または新規 `assets/l2/vmbus_race_fuzz.c`）、`schemas/vmbus_core.yaml`
- **設計**:
  1. `ioctl(HVLAB_IOC_RACE)` で `threads`（2〜8 本）の `kthread_run` ワーカーを別々の vCPU（`kthread_bind`）に配置し、`atomic_t` スピンバリアで同時起動する。
  2. 以下の 2 種類のレースプリミティブをネイティブ実装する（`vc_lock` による実行フェーズの直列化を撤廃し、初期化・終了時のみロック）：
     - **Double-Fetch（TOCTOU）モード**: スレッド A が GPADL 共有ページまたは VMBus リング内ペイロードの指定オフセット（長さ・サイズ・オフセットフィールド）を `WRITE_ONCE` で高速反転（正常値 ↔ 境界超過値）し続ける間、スレッド B が `vmbus_sendpacket` を連続発行する。
     - **GPADL Teardown / Channel Lifecycle レースモード**: スレッド A が GPADL 参照付きパケットを送信するのと同時に、スレッド B が `vmbus_teardown_gpadl` またはチャネル close/reopen を実行する。

#### 0-3. サブクラッシュ・フィードバック経路の確立
- **対象**: `assets/l2/*.c`, `bin/hvlab-l2run`, `hyperv_harness/archive.py`, `hyperv_harness/adaptive.py`, `hyperv_harness/mcp_server.py`
- **設計**:
  1. **ゲスト側プロトコル応答デコード**:
     - `hvcall_fuzz`: 返却された 16-bit `HV_STATUS_*` コードを名前付き文字列（例: `HV_STATUS_INVALID_HYPERCALL_CODE`, `HV_STATUS_INVALID_ALIGNMENT`, `HV_STATUS_ACCESS_DENIED`, `HV_STATUS_SUCCESS`）＋ `reps_completed` ＋ 出力ページ先頭 64B の非ゼロバイトハッシュ／ダンプとして構造化返却する（未初期化ホストメモリリーク検知にも利用）。
     - VMBus 系モジュール: `vmbus_recvpacket` で受信した VSP 応答の `recv_len`, `reply_msg_type`, `reply_status`, `reply_head_hex`（先頭 64B）を結果 JSON に必ず含める。
  2. **ホスト側 ETW/WPP 到達度テレメトリ（段階導入・オプトイン）**:
     - `Microsoft-Windows-Hyper-V-Worker` / `Microsoft-Windows-Hyper-V-VmSwitch` / VMBus ETW プロバイダを軽量セッションで収集し、ケースバッチ単位のイベント種別ヒストグラム（`etw_event_ids`）を `adaptive.py` の新規性判定および MCP 応答要約へ還流する。

#### 0-4. ステートフル・エージェント探索プリミティブ（`hv_session`）
- **対象**: `hyperv_harness/mcp_server.py`, `hyperv_harness/probe.py`, `bin/hvlab-l2run`
- **設計**:
  1. `hv_run_probe`（単発）と `hv_run_campaign`（静的バッチ）の間を埋める **`hv_session` ツール群**（`hv_session_open`, `hv_session_step`, `hv_session_close`）を追加する。
  2. L2 側に短命のステートフル・ワーカープロセス（アイドル TTL 既定 120s で自動終了・クリーンアップ）を起動し、ARTEX エージェントが `open_channel → handshake → alloc_gpadl → write_shared_mem → send_packet → inspect_reply → mutate_and_resend → teardown` を対話的・条件分岐付きで実行できるようにする。
  3. 許可ディレクトリ（`jobs/custom_probes/`）配下に限定したカスタム C/Python プローブのビルド・実行（タイムアウト・サイズ上限・終了時自動 rmmod 保証付き）を `hv_run_probe` の明示モードとして整備する。

#### 0-5. 深層 L2 Python プローブの刷新（Fuzzing Theater 脱却）
- **対象**: `assets/l2/storvsp.py`, `assets/l2/vsmb_plan9.py`, `assets/l2/netvsc_rndis.py`, `assets/l2/uefi_vtpm.py`
- **設計**:
  - **`vsmb_plan9.py`**: 現行の `safe_path()`（`realpath` チェック）および `O_RDONLY | O_NOFOLLOW` を維持した `safe` モードに加え、専用 `fuzz_raw` モード（独立した使い捨て共有ディレクトリ前提）を追加し、`../` 連鎖・symlink 競合・`O_RDWR`/`ftruncate`/`rename` レースをホスト側 vSMB/Plan9 VSP へ直接到達させる。
  - **`storvsp.py`**: 7 種の read-only SCSI CDB 制限を超え、独立した使い捨てスクラッチ VHDX に対する `SG_DXFER_TO_DEV` 境界テストおよび `uio_hv_generic` 経由の raw StorVSP VMBus パケット送出モードを追加する。
  - **`netvsc_rndis.py`**: `hv_netvsc` unbind → `uio_hv_generic` bind → GPADL/NVSP ハンドシェイク → 終了時 `hv_netvsc` 再バインドのライフサイクルを自動化（管理用 NIC とファズ用第 2 NIC を分離して SSH 切断を防止）。
  - **`uefi_vtpm.py`**: 読み取り専用 `efivarfs` に加え、独立テスト GUID 名前空間に対する `SetVariable`（サイズ境界・不正属性・大量作成/削除）および TPM2 コマンドバッファ境界テスト（`/dev/tpmrm0` / `/dev/tpm0`）を追加する。

---

### 2.2 Phase A: ARTEX ↔ `hvlab-mcp` 統合・セキュリティ・証跡ゲート正常化

#### A-1. 認証・接続・パス制限のセキュリティ強化
- **対象**: `hyperv_harness/mcp_server.py`, `hyperv_harness/campaign.py`, `hyperv_harness/probe.py`, `hyperv_harness/cli.py`, `ARTEX/mcphttp/client.go`
- **設計**:
  1. **トークン管理**: CLI 引数 `--token`（`mcp_server.py:1448`, `/proc/<pid>/cmdline` に露出）を廃止し、`HVLAB_MCP_TOKEN` 環境変数または `0600` トークンファイル（既定 `~/.config/hvlab/mcp_token`）のみを受理する。
  2. **認証強制と `/health` 最小化**:
     - 非ループバック（`0.0.0.0` 等）バインド時にトークン未設定なら起動を拒否（fail-closed）。ループバックでも既定でトークンファイルを要求し、無認証モードは明示フラグ `--allow-insecure-local` 時のみ許可。
     - 未認証 `GET /health` は最小限の生存確認（`{"ok": true}`）のみ返し、`active_jobs`, `pool_stats`, `schema_version` は認証必須の `GET /status` へ分離する。
  3. **ARTEX 側の環境変数展開修正**: 平文トークンをディスク設定ファイルへ複製する回避策を廃止し、`ARTEX/mcphttp/client.go:95-115` 側でヘッダ値内の `${ENV_VAR}` 展開をサポートする（未展開リテラルが残る場合は送信前エラー）。`hvlabctl mcp-config --format artex` は既定で `${HVLAB_MCP_TOKEN}` プレースホルダ＋`ARTEX_MCP_ALLOW_LOCAL=1` の設定スニペットのみ出力する。
  4. **パストラバーサル・コマンドインジェクション封鎖**:
     - `mcp_server.py` の `yaml_arg` / `upload_paths` および `campaign.py:_resolve` を許可ルート（`jobs/`, `campaigns/`, `assets/`, `corpus/` の `Path.resolve().is_relative_to()` 厳格検証）へ閉じ込める。
     - L1/L0 への PowerShell・SSH 呼び出しはすべて Base64 `-EncodedCommand` または引数配列渡しに統一し、文字列連結によるメタ文字注入経路を遮断する。

#### A-2. `compact_json` の順序バグ修正とツール別必須キー保護
- **対象**: `hyperv_harness/util.py:166-265`, `hyperv_harness/mcp_server.py:66-92`
- **設計**:
  1. `compact_json(obj, max_bytes=2048, *, keep_keys: set[str] | None = None, tail_keys: set[str] = {"dmesg_tail", "stderr_tail"}, no_truncate_keys: set[str] = {"ok", "job_id", "artifact_id", "full_artifact_path", "error_kind", "truncated"})` へ拡張する。
  2. **Stage 2（`util.py:197-205`）の順序バグ修正**: 180B 一律切り詰めの対象から `no_truncate_keys` を完全除外し、`tail_keys` は先頭切り捨て（末尾保持）で切り詰める。
  3. Stage 3 で `keep_keys` 以外の冗長キーを削除し、Stage 4 の最終フォールバックでもツール別の優先キーリスト（ハードコード `("error", "campaign", "job_id")` を廃止）を使用する。
  4. 切り詰め発生時（`truncated=True`）は完全 JSON をディスクに保存し、切り詰められていない `full_artifact_path` を必ず返却する。

#### A-3. `hv_run_campaign` `overrides` のネストスキーマ明示マッピング
- **対象**: `hyperv_harness/mcp_server.py:714-722`, `hyperv_harness/campaign.py`
- **設計**:
  - `mcp_server.py` のフラット代入（`raw[k] = overrides[k]`）を廃止し、`campaign.py` の実スキーマ構造へ明示マッピングする変換テーブルを導入する（存在しない `timeout_s` / `checkpoint_mode` は採用しない）：
    - `collect_dumps` → `raw["oracle"]["collect_dumps"]`
    - `adaptive` → `raw["mutation"]["adaptive"]`
    - `per_case_timeout_s` → `raw["per_case_timeout_s"]`
    - `setup_timeout_s` → `raw["setup_timeout_s"]`
    - `wall_s` → `raw["budget"]["wall_s"]`
    - `cases` → `raw["budget"]["cases"]`
    - `checkpoint` → `raw["checkpoint"]`
    - `engine` → `raw["engine"]`
    - `max_recoveries` → `raw["recovery"]["max_recoveries"]`
  - 未知の override キーは黙殺せず `400 / invalid_override` エラーを返す。

#### A-4. ARTEX 証跡検証ゲートの正規アーキテクチャ（偽 `.zip` ブリッジの撤回）
- **対象**: `hyperv_harness/manifest_export.py`, `hyperv_harness/probe.py`, `ARTEX/db/finding_traffic.go:780-895`, `ARTEX/agent/tools.go:1961`
- **設計**:
  - **前提の明確化**: `ARTEX` の既存 `VerifyFindingProofForNode` は HTTP プロキシの `finding_traffic_bindings` を照合するため、`hyperv-harness` 側で `.zip` を作るだけでは ARTEX のゴール証明ゲートを通過できない。
  - **2 層設計**:
    1. **`hyperv-harness` 側（ローカル監査・再現アーカイブ統一）**: `probe.py` にも `archive-manifest.json`（SHA-256 + タイムスタンプ + 実行パラメータ + L1 イベント/ダンプ参照）生成を統一適用し、オプションで自己完結 `.zip` 再現バンドルを出力する。
    2. **`ARTEX` 側（非 HTTP ツール証跡検証パスの追加）**: `ARTEX/db/finding_traffic.go` および `ARTEX/agent/tools.go:1961` に、HTTP トラフィック以外の検証済みツール証跡（`factSourceToolArtifact`）を受理する `VerifyToolArtifactProof` を追加する。同関数は `archive-manifest.json` の存在・全エントリ SHA-256 整合性・`verdict` が陽性（`host_bugcheck` / `vmwp_crash` / `host_wedge` / `info_leak`）であること・対象ホスト/VM 識別子の一致を検証して `VerifyFindingProofForNode` を通過させる。

---

### 2.3 Phase B: テレメトリ精度・マルチゲスト分離・オラクル・Driver Verifier 安全化

#### B-1. VM GUID スコーピング・`-Oldest` カーソル増分取得・低レイテンシ `vmwp` 追跡
- **対象**: `hyperv_harness/ps/collect.ps1`, `hyperv_harness/ps/collect_fast.ps1`, `hyperv_harness/backend.py`
- **設計**:
  1. **`Get-WinEvent -Oldest` によるバースト欠落防止**: カーソル（`EventRecordID > $lastId`）付き増分取得時は **必ず `-Oldest` を付与**し、200 件超のイベントバースト時にも最古の原因イベント（トリガ）を取り逃さず、取得した末尾イベントの `RecordId` までカーソルを安全に進める。
  2. **ログクリア／ローテーション検知（R1）**: `collect_fast.ps1` でログ最新 `RecordId` が保持カーソル未満（`latest_id < cursor_id`）の場合、ログリセットを検知してカーソルを `0` へ巻き戻し、UTC ISO-8601 `TimeCreated[@SystemTime >= '...']` で再同期する。
  3. **低レイテンシな `vmwp.exe` GUID スコーピング**:
     - 高速ポーリング毎に重い `Get-CimInstance Win32_Process` を全件実行せず、`Get-Process -Name vmwp`（既存スキーマ `Id`, `WorkingSet64`, `Threads.Count`, `StartTime` を完全維持）を実行し、セッション内でキャッシュした `PID -> vmGuid` マップと突合する。
     - 未キャッシュの新規 `vmwp` PID が出現した場合のみ、対象 PID 単体に対して `Get-CimInstance Win32_Process -Filter "ProcessId=$pid"` を 1 回だけ照会してキャッシュを更新する（`CommandLine` が null の場合は権限不足フラグを記録）。

#### B-2. XML 名前付き `<Data Name="...">` 解析と BugCheck 判定ルールの厳格分離
- **対象**: `hyperv_harness/ps/collect.ps1`, `hyperv_harness/oracle.py:256-375`
- **設計**:
  1. **名前付き XML `EventData` 抽出**: 公開 Windows Event XML スキーマ（例: Event ID 1000 `<Data Name="AppName">`, `<Data Name="ModuleName">`, `<Data Name="ExceptionCode">`, `<Data Name="FaultingOffset">`、Event ID 41 `<Data Name="BugcheckCode">`）に従い、`collect.ps1` で `[xml]$e.ToXml()` から `event_data_map`（`Name` 属性 → 値）と `event_data_list`（無名 `<Data>` 用フォールバック）の両方を抽出する。位置インデックスの決め打ち（`[5]=P1` 等）は行わない。
  2. **BugCheck 判定の 2 ルール厳格分離**（矛盾・誤検知の解消）：
     - **Rule 1（明示的 BugCheck）**: `log == "system"` かつ Provider ∈ `{"BugCheck", "Microsoft-Windows-WER-SystemErrorReporting"}` かつ `id == 1001`。
     - **Rule 2（Kernel-Power 異常停止）**: `log == "system"` かつ Provider == `"Microsoft-Windows-Kernel-Power"` かつ `id == 41` **かつ `int(event_data_map["BugcheckCode"]) != 0`**（`BugcheckCode == 0` の単なる電源断・リセットは `host_reset` として分離し誤検知しない）。
     - **補助シグナル**: `EventLog` Event ID `6008` は単独では `host_bugcheck` とせず、異常再起動の補助証拠として付与する。`Hyper-V-Compute-Admin` 等の Event ID `1001` は BugCheck 判定から完全除外する。

#### B-3. `sensitivity: both` サポートと L0 スナップショット・ロールバック保護
- **対象**: `hyperv_harness/sensitivity.py`, `plugins/*.yaml`, `hyperv_harness/backend.py`
- **設計**:
  1. **検証分離と `both` プロファイル解禁**: `sensitivity.py` で `verifier_drivers`（`_DRIVER_NAME = *.sys`）と `pageheap_exes`（`_EXE_NAME = *.exe`）を分離検証し、`sensitivity.py:11-16` の排他制約を解除して `sensitivity: both`（`vmwp.exe` PageHeap + 対象 VSP ドライバ Verifier の同時有効化）を正式サポートする。
  2. **L0 側 L1 チェックポイントによる自動ロールバック（R7 抜本対策）**:
     - ネスト Hyper-V の L1 ホストで `vmbus.sys` / `vmswitch.sys` / `storvsp.sys` へ Driver Verifier を有効化すると、SSH 起動前のブートループ（BSOD）に陥るリスクがある。
     - Verifier 適用前に **L0 側（`win-ps`）で L1 VM の標準チェックポイント（`hvlab-pre-verifier`）を自動作成**することを必須化する。
     - L1 再起動後、ハードタイムアウト（既定 300s）以内に SSH 疎通＋`verifier /querysettings` 確認が完了しない場合、L0 から `Restore-VMCheckpoint` で L1 を自動ロールバックしてラボのブリックを防止する。

---

### 2.4 Phase C: スケジューリング・Bisect・最小化（回帰防止）

#### C-1. `adaptive.py` / `archive.py` / `campaign.py` の数理・仕様修正
- **対象**: `hyperv_harness/archive.py`, `hyperv_harness/adaptive.py`, `hyperv_harness/runner.py`, `hyperv_harness/campaign.py`
- **設計**:
  1. **`novelty_key()` からタイミング要素を完全排除**: `archive.py:5-6` の設計原則に従い、`latency_bucket_log2` は**採用しない**。代わりに Phase 0-3 で得られる離散プロトコル応答 `(target, exit_class, hv_status_or_reply_code, dmesg_tag, etw_sig)` をキー化し、ネスト Hyper-V のジッタによるアーカイブ汚染を防ぐ。
  2. **失敗率乗数ペナルティ**: `adaptive.py:187-193` において、`inconclusive` / `host_error` に対する `-0.25` 加算（UCB1 探索項と `stagnant_batches >= 2` の 1.6x ブーストに相殺される）をやめ、アームごとの失敗率 `fail_rate = errors / max(1, trials)` を独立追跡して `w = base_ucb * (1.0 - fail_rate) ** 2`（下限 `0.05`）を乗算する。
  3. **`campaign.py` の `engine` 分岐統一**: `engine: adaptive` を追加する場合、`campaign.py:141-143,188-189,345,371` の全 `engine == "unattended"` 分岐をヘルパ `_is_autonomous_engine(engine)` へ統一し、デフォルト予算・warm-start・adaptive 有効化の整合を保つ。

#### C-2. 独立予算 Bisect とスキーマ準拠 `minimize.py`
- **対象**: `hyperv_harness/runner.py`, `hyperv_harness/minimize.py`, `hyperv_harness/repro_bundle.py`
- **設計**:
  1. **Bisect（独立予算＋Flaky 早期打ち切り）**: バッチサイズ $B > 1$ で陽性異常が発生した場合、本体と分離した `bisect_max_recoveries = 4` の予算内で ① 事前リプレイ（再現しなければ `flaky` タグ付与で即打ち切り）→ ② 最大 $\lceil \log_2 B \rceil$ 回の二分探索 → ③ 単一ケースで再現しない場合はプレフィックス二分探索で最小先行シーケンスごと `repro_bundle` へ保存する。
  2. **`minimize.py` の全候補スキーマ検証**:
     - `minimize.py:86` の `del cand[key]` を `schema_defaults[key]` 置換へ変更するだけでなく、`minimize.py:59-80` の `0` / `1` / `""` 試行候補もすべてスキーマ型・enum・min/max で検証し、無効値（例: `op=""`, `sv_version=0`）の投入を防ぐ。
     - `is_signal: Callable[[dict], bool]`（`minimize.py:101,135`）および `runner.py` 呼び出し元を `(verdict, signature_v1)` 一致検証へリファクタし、無関係な別クラッシュへの縮約ドリフトを防ぐ。

---

### 2.5 Phase D: 非破壊リカバリ・チェックポイント・CDB・無人運用堅牢化

#### D-1. `ps/recover.ps1` の順序是正とゾンビ `vmwp.exe` エスカレーション
- **対象**: `hyperv_harness/ps/recover.ps1`, `hyperv_harness/backend.py`
- **設計**:
  1. **Stage 1（VM 単体停止・起動）**: 対象 `$VmName` のみ `Stop-VM -TurnOff -Force` → `Start-VM`（上限 20s）。
  2. **Stage 2（対象 GUID の `vmwp.exe` のみ強制終了）**: 既存 `recover.ps1:77-85` の GUID フィルタ `vmwp` kill を `vmms` 再起動（`recover.ps1:50`）より**前**へ移動する。`$vmGuid` の UUID 形式検証および `CommandLine` 非 null 検証を必須とし、権限不足時は誤爆を避けて `insufficient_privilege` を返す。
  3. **Stage 3（ホスト全体 `vmms` 再起動）**: 他の稼働中ゲストが存在しない場合、または `allow_host_wide_recovery=true` の場合に限り実行。他ゲスト稼働中かつ不許可なら `recovery_blocked_by_peer_guest` で安全停止。
  4. **Stage 4（ゾンビ `vmwp.exe` 検知 → L1 再起動）**: Stage 2 の `Stop-Process -Force` 後も当該 PID がカーネルモード IRP / GPADL リークで残存（ゾンビ化）している場合、Stage 3 を試行しても復旧不能なため、他ゲスト不在（または明示許可）確認のうえ L1 ホスト再起動へエスカレーションする。

#### D-2. Lazy Checkpoint・AVHDX 肥大化防止・ポストリストアゲート
- **対象**: `hyperv_harness/ps/checkpoint_restore.ps1`, `hyperv_harness/backend.py`, `hyperv_harness/runner.py`
- **設計**:
  1. バッチ毎のチェックポイント作成を廃止し、キャンペーン開始時にクリーンなベースライン 1 点のみ作成、異常・汚染時のみ復元する（Lazy Checkpoint）。
  2. 復元直後にポストリストア・ヘルスゲート（① L2 SSH 疎通、② L2 時刻同期、③ 作業ディレクトリ・ランナー確認）を通過してから次ケースを実行する。
  3. チェックポイント復元回数または `.avhdx` ファイルサイズが閾値を超過した場合、キャンペーン終了時またはメンテナンス時に古いチェックポイントを削除して AVHDX マージを促し、L1 ディスク肥大化を防ぐ。

#### D-3. CDB ダンプ解析の実行基盤明示と非同期化
- **対象**: `hyperv_harness/win_debug.py`, `hyperv_harness/backend.py`, `hyperv_harness/runner.py`
- **設計**:
  1. **ダンプ採取上限の分離**: `collect_dumps` を `adaptive`/`unattended` 時は既定 `true` とし、上限をユーザーダンプ（512 MiB）とカーネルミニダンプ／ライブダンプ（2 GiB）で分離設定する。
  2. **L0 非同期解析（既定） vs L1 ローカル解析（オプトイン）**:
     - 現行 `win_debug.py:43-62` は **L0（`win-ps`）** で `cdb.exe` を実行しているため、既定ではメインのファズループをブロックしないバックグラウンドワーカーで L1→L0 転送および L0 `cdb.exe` `!analyze -v` 要約抽出を実行する。
     - L1 側へ `cdb.exe` とローカルシンボルキャッシュをプロビジョニングした環境では、設定フラグ `cdb_location: l1` で L1 ローカル解析→数 KB の要約テキストのみ転送する省帯域モードへ切替可能にする。

#### D-4. `maintenance.py` の実運用化（Read-Write DB・孤立コンテナ・L1 ディスク）
- **対象**: `hyperv_harness/maintenance.py`, `hyperv_harness/runner.py`, `hyperv_harness/db.py`
- **設計**:
  1. **Stale `running` ジョブと `lab_anomaly.json` の自動回収**:
     - `dispatch.lock` は短命 `flock` でありプロセス終了時に OS が自動解放するため、真の無人停止要因である ① SQLite の stale `running` 行、② 残留 `.state/lab_anomaly.json` を対象にする。
     - `maintenance.py:104` の `?mode=ro` を改め、専用リパー処理で `runner_pid` の生存確認＋ハートビート TTL 超過を検証し、死亡済みランナーの `running` ジョブを `failed (runner_died)` へ遷移させ、L1/L2 ヘルスチェック通過後に stale な `lab_anomaly.json` を自動クリアする。
  2. **孤立 Hyper-V コンテナ回収**: `container:nanoserver` / `container:servercore` のタイムアウト・異常終了時に残存する L1 側孤立コンテナ（`hcsdiag list` / `docker ps`）を `hvlab-` ラベルで識別し、TTL 超過分を強制回収する。
  3. **L1/L2 ストレージ剪定**: WSL 側だけでなく、L1 側の `C:\Windows\Minidump`, `C:\ProgramData\Microsoft\Windows\WER`, 古い `.avhdx`・ダンプ領域の空き容量を定期監視し、閾値（例: 残り 15 GiB 未満）で古いアーカイブを自動剪定または新規キャンペーンを安全一時停止する。

---

## 3. 外部独立レビュー（Fresh-Context Adversarial Review）反映トレーサビリティ

本 Rev.2 設計書は、コンテキストをクリアした独立 `reviewer` サブエージェントによる敵対的監査と公開一次資料の裏取りから得られた全 10 項目のチェックリストを以下の通り反映している。

| 優先度 | 外部レビュー指摘項目 | Rev.1 の問題点 | Rev.2 での反映箇所 |
| --- | --- | --- | --- |
| **P0-1** | `charp` 1024B 上限撤廃・並行レース・`synthvid` バージョン修正・`vmbus_core` デッドパラメータ解消 | 完全に欠落（配管最適化のみ） | **Phase 0-1, 0-2** |
| **P0-2** | ARTEX `VerifyFindingProofForNode` 非互換（偽 `.zip` ブリッジ撤回） | `.zip` で ARTEX 検証通過すると誤認 | **Phase A-4**（ARTEX 側 `VerifyToolArtifactProof` 追加へ再設計） |
| **P0-3** | サブクラッシュ・フィードバック＆ステートフル探索プリミティブ | 完全に欠落 | **Phase 0-3, 0-4** |
| **P0-4** | `Get-WinEvent -Oldest`、`vmwp` CIM オーバーヘッド/スキーマ不整合、XML 名前付き `EventData`、BugCheck 41/1001 矛盾 | 最新優先切り捨て・位置インデックス決め打ち・Provider 矛盾 | **Phase B-1, B-2** |
| **P0-5** | `compact_json` Stage 2 順序バグ、`overrides` ネスト不整合、`--token` 露出・`/health` 情報漏洩・パストラバーサル | Stage 2 が `full_artifact_path` を破壊、フラット `overrides` が空振り | **Phase A-1, A-2, A-3** |
| **P1-6** | `novelty_key` からのタイミング排除、失敗率乗数ペナルティ、`campaign.py` `engine` 分岐統一 | `latency_bucket_log2` によるノイズ汚染、`-0.25` の数理破綻 | **Phase C-1** |
| **P1-7** | `minimize.py` の `0`/`1`/`""` 候補スキーマ検証、`is_signal` の `(verdict, signature_v1)` 化 | `del cand[key]` 置換のみでは無効値投入が残存 | **Phase C-2** |
| **P1-8** | `sensitivity: both` 解禁＋Driver Verifier 前の L0 スナップショット自動ロールバック | 排他制限見落とし・L1 ブートループ時復旧不能 | **Phase B-3** |
| **P1-9** | 深層 L2 Python プローブ（`storvsp`, `vsmb_plan9`, `netvsc_rndis`, `uefi_vtpm`）の脱サニタイズ | 完全に欠落 | **Phase 0-5** |
| **P2-10** | `recover.ps1` 順序是正＋ゾンビ `vmwp` L1 再起動、L0/L1 CDB 実行基盤明示、`maintenance.py` RW 化・孤立コンテナ・L1 ディスク剪定 | `dispatch.lock` 誤診、`win_debug.py` L0 動作見落とし、`?mode=ro` 見落とし | **Phase D-1, D-2, D-3, D-4** |

---

## 4. 実装ロードマップと受け入れ基準（Acceptance Criteria）

| 順序 | フェーズ | 主な成果物 | 受け入れ基準（検証可能指標） |
| --- | --- | --- | --- |
| **Step 1** | **Phase A + B**（基盤正常化・安全性） | `util.py`, `mcp_server.py`, `campaign.py`, `ARTEX/mcphttp/client.go`, `ps/collect*.ps1`, `oracle.py`, `sensitivity.py`, `ARTEX` 証跡検証パス | 1) ARTEX から `127.0.0.1:8765` へ `${HVLAB_MCP_TOKEN}` 展開＋認証付きで接続成功。<br>2) 2KB 超過応答でも `full_artifact_path` と `dmesg_tail` 末尾が保持される。<br>3) 日本語 Event 1000/1001/41（`BugcheckCode==0` 除外含む）のユニットテスト全通過。<br>4) 2 ゲスト並列時にイベント・`vmwp` 混線 0 件。<br>5) Verifier 適用前に L0 チェックポイントが作成され、タイムアウト時自動ロールバックされる。 |
| **Step 2** | **Phase 0**（発見力・探索深度） | `/dev/hvlab_fuzz` (`ioctl`+`mmap`), `vmbus_core_fuzz.c`, `synthvid_fuzz.c`, `hvcall_fuzz.c`, `hv_session`, 深層 Python プローブ 4 種 | 1) 16 KiB VMBus パケットおよび 4 KiB Hypercall ページが `-ENOSPC` 無しで実機送出できる。<br>2) `synthvid` ハンドシェイクが 3.5（`0x00050003`）で成立する。<br>3) 2+ vCPU 同時 Double-Fetch / GPADL teardown レースが動作する。<br>4) `HV_STATUS_*` と VMBus 応答先頭 64B が MCP 応答および `adaptive.py` へ還流する。<br>5) `hv_session` で多段ステートフル探索が実行・自動クリーンアップされる。 |
| **Step 3** | **Phase C**（学習・特定・最小化） | `archive.py`, `adaptive.py`, `runner.py`, `minimize.py`, `repro_bundle.py` | 1) `inconclusive` 連発アームの選択重みが失敗率乗数で確実に低下する。<br>2) バッチ 16 の中間ケース異常を独立予算 Bisect で特定し、非決定的異常は早期打ち切りされる。<br>3) `minimize.py` の全候補がスキーマ制約を満たし `(verdict, signature_v1)` 一致で縮約される。 |
| **Step 4** | **Phase D**（非破壊リカバリ・無人稼働） | `ps/recover.ps1`, `ps/checkpoint_restore.ps1`, `win_debug.py`, `maintenance.py` | 1) Stage 1/2 リカバリ中に並列稼働中の他ゲスト SSH が切断されない。<br>2) ゾンビ `vmwp.exe` 検知時に Stage 4 へ適切にエスカレーションする。<br>3) 12 時間無人連続稼働で stale `running` ジョブ・孤立コンテナ・L1 ディスク枯渇が 0 件。 |
