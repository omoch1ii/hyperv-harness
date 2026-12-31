# Hyper-V Lab MCP Server (`hvlab-mcp`) 技術仕様書

作成日: 2026-12-30  
対象リポジトリ: `hyperv-harness`<br>
対象ラボ: `C:\HyperV-Lab` (`HVLab-L1` + マルチゲスト L2 + Hyper-V Isolation Containers + L0 解析基盤)

---

## 設計上の判断

**公開インターフェースを維持し、利用者が結果から判断できる範囲を明文化する。** 10 ツール、READ・WAIT・MUTATE の分類、stdio と HTTP、構造化した短い応答、既存のエラー名と出力上限を維持する。静的解析と保存済み資料の監査は引き続き別の用途として扱う。

本書の 1〜7 節は公開仕様、8 節は過去の観測記録。[権限と監査の設計要件](#権限と監査の設計要件) と [応答の解釈](#応答の解釈) は追加の受け入れ基準であり、現行版での適合は未確認。今回の設計変更で呼び出し方法や JSON の必須キーは変わらない。

| 判断する内容 | 正本 | 食い違った場合 |
| --- | --- | --- |
| 利用者に約束する振る舞い | 本書の該当節 | README や利用例の重複記載を訂正する |
| ある版が実際に公開した名前・引数・注釈 | その版で記録されたツール定義 | 本書との差を互換性の確認事項として残す |
| 実行の成否・所要時間 | 対象の受け入れ記録の JSON | 別の実行の数値を混ぜず、出典不明の値を保留する |
| 保存済み資料の整合性・帰属 | [証跡の監査仕様](artex-evidence-design.md#cliとマニフェスト) | ハッシュの一致と操作主体の確認を別々に記録する |

## 1. 目的と位置づけ

従来のエージェント運用では、外部エージェント（ARTEX / Codex / Claude 等）が `ssh hvlab-l1` / `ssh hvlab-l2` を直接叩いた結果、以下の問題が頻発していた。

- 細切れコマンド実行（転送・実行・ログ確認・復旧待ちを個別 call）による **tool call 爆発**
- SSH → `bash` / `cmd` / PowerShell 多段エスケープ崩れによる **自己修正ループ**
- BSOD / ハング / NIC 障害時の **無意味なリトライとポーリング連打**
- 長大な生ログ出力による **コンテキスト圧迫と判断劣化**

`hvlab-mcp` は既存の `hyperv-harness` v2（`L1PsSession`, `L2Session`, `collect_fast.ps1`, `guest_lock`, `win_debug`, `repro_bundle`, SQLite ジョブキュー）の前面に立つ **既存パッケージと Python 3.11 以上の標準ライブラリを利用する MCP サーバー** であり、以下を実現する。

1. **能力境界（Capability Boundary）による SSH 排除**: ワーカーに `192.0.2.0/24` への直接 SSH を渡さず、`hvlab-mcp` の 10 個の粗粒度ツールのみを公開する。
2. **1 回の意図 = 1 tool call**: アドホック検証（`hv_run_probe`）で「ファイル配置 → 実行 → `dmesg` / L1 差分検知 → クラッシュ証拠回収 → ソフト復旧 → 構造化要約返却」を 1 call に完結させる。
3. **永続セッションの再利用**: `SessionPool` が `L1PsSession` を tool call 跨ぎで保持し、対話的検証のオーバーヘッドを削減する。
4. **出力上限と標準エラー契約**: 既定で `<= 2048` UTF-8 バイト（`hv_get_artifact` / `hv_triage` は最大 `16384`）の構造化 JSON を返し、エラー時は `error_kind` / `retryable` / `next_action` を必ず付与する。

> **設計境界**: `C:\HyperV-Lab\ghidra-project` や `l1-binaries` 等の静的解析（ステートレス・read-only）は本サーバーに混ぜず、動的ラボ制御・診断・証拠保全に責務を限定する。

---

## 2. ラボトポロジとの対応

| 層 | ホスト / VM | 役割・主な機能 | `hvlab-mcp` での扱い |
| --- | --- | --- | --- |
| **L0** | `<L0-HOST>` (Win11 Pro, スコープ外) | `cdb.exe`, `kd.exe`, `C:\HyperV-Lab\symbols`, `Get-LabScreen.ps1`, `Capture-Baseline.ps1` | `hv_triage` (`cdb`), `hv_capture_diag` (`kd_probe`, `screen`) |
| **L1** | `HVLab-L1` (WS2025 `26100.34034`) | 8 ドライバ Verifier + 3 プロセス PageHeap, KDNET UDP 50000, `Set-LabMode.ps1`, `TTD.exe`, `procdump64.exe`, Docker `--isolation=hyperv` | `hv_get_lab_state`, `hv_set_env`, `hv_capture_diag`, `hv_run_probe` (`container:*`) |
| **L2** | `HVLab-L2` (`l2`, Ubuntu 24.04.5, `SecureBoot Off`) | 主ファジング機、`hv_balloon`/Synthvid/VMBus/Hypercall `.ko` | `hv_run_probe(target="l2")`, `hv_run_campaign` |
| **L2** | `HVLab-L2-vTPM` (`l2-vtpm`, Ubuntu 24.04.5, `SecureBoot On`) | `/dev/tpm0`, Dynamic Memory, 私設ネット `198.51.100.11` | `hv_run_probe(target="l2-vtpm")`, `hv_run_campaign` |
| **L2** | `HVLab-L2-Win` (`l2-win`, WS2025 Server Core, `SecureBoot On`) | vTPM, Dynamic Memory, 私設ネット `198.51.100.12` | `hv_run_probe(target="l2-win")`, `hv_run_campaign` |
| **Container** | Hyper-V Isolation (`nanoserver:ltsc2025` / `servercore:ltsc2025`) | MSRC Track #3 分離コンテナ境界 | `hv_run_probe(target="container:nanoserver|servercore")`, `hv_capture_diag(kind="containers_smoke")` |

---

## 3. プロトコル・トランスポート仕様

### 3.1 JSON-RPC 2.0 / MCP メソッド
- サポートするプロトコルバージョン: `2025-11-25`（優先）, `2025-06-18`, `2025-03-26`, `2024-11-05`
- 対応メソッド:
  - `initialize` → `protocolVersion`, `capabilities: {"tools": {"listChanged": false}}`, `serverInfo: {"name": "hvlab-mcp", "version": "<__version__>"}`
  - `notifications/initialized` → 応答なし（stdio）/ `202 Accepted`（HTTP）
  - `ping` → `{}`
  - `tools/list` → 10 ツールの `name`, `description`, `inputSchema`, `annotations`
  - `tools/call` → `{"content": [{"type": "text", "text": "<compact JSON>"}], "isError": <bool>}`
  - `resources/list` → `{"resources": []}`
  - `prompts/list` → `{"prompts": []}`
- エラーコード: `-32700` (Parse error), `-32600` (Invalid Request), `-32601` (Method not found), `-32602` (Invalid params)

### 3.2 stdio トランスポート
```bash
./bin/hvlab-mcp --transport stdio
```
- `stdout` は JSON-RPC 1 行フレーム専用。起動時に `sys.stdout` を `sys.stderr` へ退避し、内部ライブラリからの stray `print()` によるフレーミング破壊を構造的に防止する。
- 改行区切り UTF-8 JSON を `sys.stdin` から読み、`real_out` へ即 `flush()` する。

### 3.3 Streamable HTTP トランスポート（ARTEX `mcphttp` 互換）
```bash
export HVLAB_MCP_TOKEN="$(cat ~/.config/hvlab/mcp_token)"  # chmod 600; or --allow-insecure-local for loopback dev
./bin/hvlab-mcp --transport http --host 127.0.0.1 --port 8765 --path /mcp
```
- `POST /mcp`:
  - `HVLAB_MCP_TOKEN` または 0600 の `~/.config/hvlab/mcp_token` のみを受理（`--token` CLI 引数は廃止）。`Authorization: Bearer <token>` 不一致・欠落は `401 Unauthorized`。非ループバックでトークン未設定は起動拒否（fail-closed）。ループバックでも無認証は `--allow-insecure-local` 明示時のみ。
  - 未認証 `GET /health` は `{"ok":true}` の生存確認のみ。`active_jobs` / `pool_stats` / `schema_version` は認証必須の `GET /status` へ分離。
  - `Content-Length > 8 MiB` は `413 Payload Too Large`（base64 済み `4 MiB` ステージングを余裕をもって収容）。
- Bearer 認証比較は `hmac.compare_digest` を使用（タイミング攻撃耐性）。
  - `method == "initialize"` のとき新規 UUID の `Mcp-Session-Id` を発行し `200 OK` + `Content-Type: application/json` を返す。
  - それ以外のメソッドで `Mcp-Session-Id` ヘッダーが指定され、かつ未登録／期限切れの場合は **`404 Not Found`** を返す（Streamable HTTP 仕様準拠・ARTEX `mcphttp` の自動セッション再確立を誘発）。
  - notification（`id` なし）は `202 Accepted`（ボディ空）。
- `DELETE /mcp`: `Mcp-Session-Id` を破棄し `204 No Content`。
- `GET /health`: `200 OK`、`{"ok": true}` のみ（未認証の生存確認）。詳細は認証必須の `GET /status`（service/version/schema_version/backend/sessions/session_pool/pool_stats/active_jobs）。
- 環境変数:
  - `HVLAB_MCP_TOKEN`（または 0600 の `~/.config/hvlab/mcp_token`）: Bearer トークン
  - `HVLAB_MCP_HOST`: バインドホスト（既定 `127.0.0.1`）
  - `HVLAB_MCP_PORT`: バインドポート（既定 `8765`）
  - `HVLAB_MCP_IDLE_TTL_S`: `SessionPool` および HTTP セッションのアイドル TTL 秒（既定 `300`）
  - `HVLAB_LAB_ROOT`: Windows 側ラボルート（既定 `C:\HyperV-Lab`）
  - `HVLAB_L1_PERSISTENT_PS`: `0` で `L1PsSession` 永続化を無効化

### 権限と監査の設計要件

分類は呼び出しの意図を表す。許可の判断には、実際に起こり得る副作用と利用者の承認範囲を使う。認証の成功、ツールの注釈、クライアント側の分類だけでは変更を許可しない。ローカル利用でも stdio と HTTP に同じ条件を適用する。

| 分類 | 許容する範囲 | 境界を越える例 |
| --- | --- | --- |
| READ | 既存情報の参照 | 参照先の変更や自動修復 |
| WAIT | 指定済みの処理の経過観測 | 待機期限に達したことを理由にした取消や再実行 |
| MUTATE | 承認された対象と変更の範囲内 | 別の対象への適用、承認時に示していないデータの破棄 |

- **読み取り専用の利用者**には変更を認めない。通常のアクセス記録と通信セッションの管理は、対象環境や利用者の記録に対する変更と区別する。
- **変更を伴う依頼**は、主体・対象・操作・影響範囲のいずれかが不明なら保留する。データを失う操作には、失われる範囲を明示した承認が必要。対象や影響が変われば以前の承認を流用しない。
- **終了が確認できない操作**は結果不明とする。通信の切断から、変更がなかったことや再実行の許可を推定しない。
- **監査記録**では、要求の識別子、時刻、主体、対象、操作、許可または拒否の理由、必要な承認の参照、観測できた結果を対応付ける。認証情報、引数全文、ログ本文は含めない。拒否も記録する。要求と結果の対応が取れない場合は未確認として扱う。

---

## 4. 共通レスポンス・エラー契約

### 4.1 成功レスポンス
全ツールが `ok: true` を含むコンパクト JSON 文字列を `content[0].text` に格納する。既定バイト上限は **`2048` UTF-8 バイト**（`hv_get_artifact` / `hv_triage` は `max_bytes` 引数で最大 `16384` まで指定可能）。

### 4.2 エラーレスポンス
ツールレベルの失敗は JSON-RPC エラーではなく `isError: true` + 以下の構造化 JSON で返す。

```json
{
  "ok": false,
  "error_kind": "invalid_input|unknown_tool|preflight_failed|lab_anomaly|guest_unreachable|compile_error|timeout|lock_busy|not_found|backend_error|internal_error",
  "retryable": false,
  "error": "human readable message",
  "next_action": "recommended single next tool call or fix"
}
```

### 応答の解釈

4.1 節の上限は `content[0].text` の文字列を UTF-8 にしたときのバイト数に適用する。外側の JSON-RPC フレームは計測に含めない。応答の成否、取得できた範囲、証跡の確かさは別々に判定する。

| 利用者に示す意味 | 必要な根拠 | 判断できないこと |
| --- | --- | --- |
| 該当なし | 指定範囲全体を取得し、該当件数がゼロ | 対象範囲外の状況 |
| 未取得 | 情報源の読み取りが完了していない | 件数や異常の有無 |
| 省略あり | 取得した情報の一部を要約から除外した | 表示件数と総件数の一致 |
| 未確認 | 原本との照合、帰属、操作結果などを確認できない | 正当性や操作の完了 |

これらは表示上の意味で、追加の API 列挙値ではない。省略と未確認は同時に成立する。既存の応答から区別できない場合は「未確認」とする。例えば空の一覧を受け取っても、取得範囲が不明なら「該当なし」と報告しない。

短縮時にも成功・失敗の別、失敗時の必須項目、結果の解釈を変える欠落情報を維持する。`retryable` は技術的な再試行可能性を表し、利用者からの承認を代替しない。

---

## 5. 10 ツール完全仕様

| # | ツール名 | 種別 (Anti-poll) | Annotations | 主な用途 |
| --- | --- | --- | --- | --- |
| 1 | `hv_get_lab_state` | READ | `readOnlyHint: true` | L1 + 全 L2 VM + 任意 preflight + active jobs + session pool 状態 |
| 2 | `hv_get_jobs` | READ | `readOnlyHint: true` | ジョブ一覧取得・中断ジョブの `resume` |
| 3 | `hv_get_artifact` | READ | `readOnlyHint: true` | Probe / ジョブケース / 最新シグナルの有界読み出し・`grep`・オフセット指定 |
| 4 | `hv_run_probe` | MUTATE | `destructiveHint: false` | **中核ツール**: 1-shot 検証実行 + L1 差分検知 + 自動証拠回収・復旧 |
| 5 | `hv_run_campaign` | MUTATE | `destructiveHint: false` | 既存 12 サーフェス探索キャンペーン投入（同期待ち可） |
| 6 | `hv_wait_job` | WAIT | `readOnlyHint: true` | ジョブ完了または状態変化までのロングポール待機 |
| 7 | `hv_triage` | MUTATE/COMPUTE | `readOnlyHint: false` | ダンプ解析 (`cdb.exe` + symbols) または新規シグナルの予算付き最小化 |
| 8 | `hv_capture_diag` | MUTATE | `destructiveHint: false` | KDNET / LiveDump / TTD / 画面キャプチャ / ログ収集 / コンテナスモーク |
| 9 | `hv_set_env` | MUTATE | `destructiveHint: true` | チェックポイント・`ensure`・`Set-LabMode` (`fuzz`/`clean`)・復旧・キャンセル |
| 10 | `hv_export_repro` | MUTATE | `destructiveHint: false` | MSRC Complete Report 準拠再現バンドル出力 |

### 5.1 `hv_get_lab_state` (READ)
- **Input Schema**:
  - `include_preflight_guest` (`string`, optional, enum: `["l2", "l2-vtpm", "l2-win"]`)
  - `include_jobs` (`boolean`, default: `true`)
  - `full` (`boolean`, default: `false`, `true` 時上限 `8192` bytes)
- **Output**:
  `{ok, backend, host: {build, ram_gb, cpus, disk_c_free_gb, disk_d_free_gb, kd_enabled, containers, sensitivity}, vms: [...], lab_anomaly, preflight?, active_jobs?, session_pool}`

### 5.2 `hv_get_jobs` (READ)
- **Input Schema**:
  - `active` (`boolean`, default: `false`)
  - `all` (`boolean`, default: `false`)
  - `results` (`boolean`, default: `false`)
  - `campaign` (`string`, optional)
  - `state` (`string`, optional)
  - `limit` (`integer`, default: `20`, range `1..100`)
  - `resume` (`boolean`, default: `false`)
- **Output**: `runner.jobs_summary(...)` + 任意 `resume` 結果（`<= 2048` bytes）

### 5.3 `hv_get_artifact` (READ)
- **Input Schema**:
  - `artifact_id` (`string`, optional, 例: `probe-20261230T090000Z-abc123`)
  - `job_id` (`string`, optional)
  - `case_id` (`string`, optional)
  - `latest_signal` (`boolean`, default: `false`)
  - `stream` (`string`, default: `"summary"`, enum: `["summary", "stdout", "stderr", "dmesg", "l1_events", "l2", "cdb", "verdict", "summary_md"]`)
  - `grep` (`string`, optional, 大文字小文字非区別正規表現／部分一致)
  - `offset` (`integer`, default: `0`)
  - `max_bytes` (`integer`, default: `4096`, range `256..16384`)
- **Output**:
  - `stream="summary"` の場合: `probe.json` / `inspect_case` / `summary_json`
  - ストリーム読み出し時: `{ok, artifact_id|job_id, stream, total_bytes, offset, returned_bytes, truncated, content}`

### 5.4 `hv_run_probe` (MUTATE) — 中核ツール
- **Input Schema**:
  - `target` (`string`, **required**, enum: `["l2", "l2-vtpm", "l2-win", "container:nanoserver", "container:servercore"]`)
  - `kind` (`string`, **required**, enum: `["cmd", "script", "c_exec", "c_kmod"]`)
  - `argv` (`array<string>`, optional — `kind="cmd"` で使用、シェルを介さず配列で実行)
  - `lang` (`string`, optional, enum: `["sh", "py", "ps1", "cmd", "bat"]` — `container:nanoserver` は既定 `"cmd"` かつ `"ps1"` 拒否、`l2-win` / `container:servercore` は既定 `"ps1"` かつ `"sh"` 拒否)
  - `code` (`string`, optional — インラインスクリプト／C ソース)
  - `cflags` (`array<string>`, optional — `c_exec` 用許可リスト済み `gcc` フラグ: `-O0..O3`, `-g`, `-Wall`, `-Wextra`, `-pthread`, `-lpthread`, `-lm`, `-lrt`, `-ldl`, `-std=c11|gnu11|c99|gnu99`, `-DNAME[=VAL]`)
  - `settle_ms` (`integer`, default: `0`, range `0..10000` — `c_kmod` の `insmod` → `rmmod` 間待機ミリ秒)
  - `files` (`array<{name: string, content?: string, content_b64?: string}>`, optional — ステージング対象)
  - `upload_paths` (`array<string>`, optional — L0/WSL 上のローカルファイルを取り込み、合計上限 `4 MiB`)
  - `timeout_s` (`number`, default: `30`, range `1..300`)
  - `checkpoint` (`string`, optional — 実行前に `lab_lock` 下で復元するチェックポイント名)
  - `collect_l1` (`boolean`, default: `true` — 実行前後の `collect_fast` / dirty 時フル収集)
  - `auto_recover` (`boolean`, default: `true` — `host_wedge` / `vmwp_crash` / `host_bugcheck` 検知時に自動復旧)
- **実行フロー**:
  1. 入力検証・`upload_paths` 読み込み（合計 `<= 4 MiB`、パストラバーサル拒否）
  2. `lab_anomaly()` チェック（異常記録済みなら fail-closed）
  3. 任意 `checkpoint` 指定時は **`lab_lock()` 下で先に復元して解放**（ロック順序逆転・デッドロック防止）
  4. `guest_lock(lock_key)` を取得（`container:*` は `"l1-container"`）
  5. 実行前 L1 ベースライン取得（`collect_fast`）
  6. `backend.run_probe(...)` 実行（Linux は `subprocess.run(argv)`、`l2-win` は `-EncodedCommand`、コンテナは `docker run --isolation=hyperv --rm`）
  7. 実行後 L1 差分取得（異常・タイムアウト時は `collect(..., copy_dumps=True)` へ自動昇格）
  8. ステータス分類: `ok` | `nonzero_exit` | `compile_error` | `toolchain_missing` | `mok_signature_required` | `timeout` | `guest_crash` | `setup_error` | `host_wedge` | `vmwp_crash` | `host_bugcheck`
     - **偽陽性ガード**: L1 イベントは `started_at - 2s` 以降のみ対象とし、`1001` は `WER-SystemErrorReporting`/`BugCheck` プロバイダーのみ（`Hyper-V-Compute` の HCS 開始ログ `1001` は除外）、`41` は `Kernel-Power` のみ、`1000` は `Application Error` + `vmwp` のみをホスト異常と判定する。
     - **実行方式**: Linux は `subprocess.run(argv)`（`c_exec` はゲストに `gcc` が無ければ L0/WSL で `-static` クロスコンパイルして自動転送、`HVLAB_PROBE_HOST_CC=0` で無効化）、`l2-win` / `container:*` は `System.Diagnostics.Process` で `stdout` / `stderr` を完全分離し、空引数配列による誤渡しを防止。
  9. アーティファクト保存（`runs/_probes/<probe_id>/`）
  10. ホストシグナルかつ `auto_recover=true` の場合、**`guest_lock` 解放後に `lab_lock()` 下で `backend.recover()`** を実行
- **Output (`<= 2048` bytes)**:
  `{ok, probe_id, artifact_id, target, kind, status, exit_code, duration_ms, stdout_tail, stderr_tail, dmesg_tail, l1_delta_summary, recovered, artifact_dir}`

### 5.5 `hv_run_campaign` (MUTATE)
- **Input Schema**:
  - `yaml` (`string`, optional — YAML パスまたは `examples/` 内テンプレート名)
  - `inline_campaign` (`object`, optional — `.state/mcp_campaigns/` に一時 YAML 化)
  - `overrides` (`object`, optional — `guest`, `cases`, `batch`, `storage`, `sensitivity`)
  - `sync_wait_s` (`number`, default: `30`, range `0..300`, `0` で即時非同期返却)
- **Output (`<= 2048` bytes)**: `runner.go_result(job_id)`（未完了時は `state` と `job_id` を含み、以降は `hv_wait_job` を促す）

### 5.6 `hv_wait_job` (WAIT)
- **Input Schema**:
  - `job_id` (`string`, **required**)
  - `timeout_s` (`number`, default: `60`, range `0..300`)
  - `wait_for_change` (`boolean`, default: `false`)
- **Output (`<= 2048` bytes)**: 完了時は `runner.go_result(job_id)`、継続中は `runner.status_obj(job_id)`

### 5.7 `hv_triage` (MUTATE/COMPUTE)
- **Input Schema**:
  - `action` (`string`, default: `"triage"`, enum: `["triage", "minimize"]`)
  - `job_id` (`string`, optional)
  - `case_id` (`string`, optional)
  - `artifact_id` (`string`, optional — `probe-...`)
  - `case_dir` (`string`, optional)
  - `run_cdb` (`boolean`, default: `true`)
  - `max_bytes` (`integer`, default: `4096`, range `256..16384`)
  - `max_trials` (`integer`, default: `15`, `action="minimize"` 用)
  - `wall_min` (`number`, default: `5`, `action="minimize"` 用)
- **Output**: `triage` 時は `verdict`, `signature`, `signature_v1`, `dumps`, `cdb_mode`, `analysis`, `cdb_excerpt` を返却し `triage.json` を保存。`minimize` 時は `lab_lock()` 下で `minimize.py` を実行し `minimize.json` を保存。

### 5.8 `hv_capture_diag` (MUTATE)
- **Input Schema**:
  - `kind` (`string`, **required**, enum: `["kd_status", "kd_probe", "live_dump", "ttd_status", "ttd_capture", "screen", "collect", "containers_smoke"]`)
  - `guest` (`string`, default: `"l2"`)
  - `process` (`string`, default: `"vmwp"`, enum: `["vmwp", "vmms", "vmcompute"]`)
  - `duration_s` (`integer`, default: `10`, range `1..120`)
  - `timeout_s` (`number`, default: `15`, range `1..120`)
  - `image` (`string`, default: `"nanoserver"`, enum: `["nanoserver", "servercore"]`)
  - `vm_name` (`string`, default: `"HVLab-L2"`, enum: `["HVLab-L1", "HVLab-L2", "HVLab-L2-vTPM", "HVLab-L2-Win"]` — L2 3 台は昇格済み L1 SSH 経由で **UAC 不要** の直接 PNG 取得、`HVLab-L1` は非昇格 L0 時 `error_kind="elevation_required"` を返却)
  - `since` (`string`, optional, ISO 8601 UTC)
  - `copy_dumps` (`boolean`, default: `false`)
  - `out_dir` (`string`, optional)
- **Output (`<= 2048` bytes)**: 各診断ツールの構造化結果・出力ファイルパス・SHA-256

### 5.9 `hv_set_env` (MUTATE)
- **Input Schema**:
  - `action` (`string`, **required**, enum: `["checkpoint_list", "checkpoint_save", "checkpoint_restore", "ensure", "mode_status", "mode_fuzz", "mode_clean", "recover", "cancel_job", "prune"]`)
  - `keep_jobs` / `keep_probes` / `max_age_days` / `dry_run`（`action="prune"` 用。`runs/_probes/` はジョブ剪定から独立管理）
  - `guest` (`string`, default: `"l2"`)
  - `name` (`string`, optional — チェックポイント名または `ensure` 対象: `secureboot-off|secureboot-on|mok|sensitivity-<profile>|<checkpoint>`)
  - `reason` (`string`, default: `"wedge"`, enum: `["wedge", "bugcheck", "vmwp_crash"]`)
  - `checkpoint` (`string`, optional — `recover` 用)
  - `kd_transport` (`string`, default: `"net"`, enum: `["net", "serial"]`)
  - `allow_reboot` (`boolean`, default: `false` — 明示指定時のみ L1/L2 再起動を許可)
  - `job_id` (`string`, optional — `cancel_job` 用)
- **ロック**: 状態変更操作（`checkpoint_save/restore`, `ensure`, `mode_fuzz/clean`, `recover`）は `lab_lock()` 下で実行。

### 5.10 `hv_export_repro` (MUTATE)
- **Input Schema**:
  - `job_id` (`string`, **required**)
  - `case_id` (`string`, **required**)
  - `out_dir` (`string`, optional — 既定 `.state/repro/<job_id>-<case_id>`)
- **Output (`<= 2048` bytes)**: `repro_bundle.export_repro(...)` の結果

---

## 6. 永続セッション・ロック設計・アーティファクト配置

### 6.1 `SessionPool` とパス境界
- キー: `(backend_mode, str(harness_home()), guest_id)`
- **`L1PsSession` 共有・排他ロック**: `L1PsSession` は `threading.RLock()` で `run_script()` / `close()` を保護し、`SessionPool` は同一 `(mode, harness_home)` 配下の全ゲスト（`l2`, `l2-vtpm`, `l2-win`）間で **1 本の `L1PsSession`** を共有する。
- アイドル時間が `idle_ttl_s`（既定 300 秒）を超えたセッションは次アクセス時／定期掃除でクローズ。
- `BackendError` 発生時は該当バックエンドおよび共有 `L1PsSession` を破棄して次回自動再接続する。
- **パス境界（Capability Boundary）**: `upload_paths`、`hv_triage(case_dir)`、`hv_capture_diag(out_dir)`、`hv_export_repro(out_dir)` はシンボリックリンク解決後に許可ルート（`harness_home()`, `/tmp`, `HVLAB_MCP_ALLOWED_ROOTS`）外および機密パス（`.ssh`, `L1-credential.xml`, `known_hosts`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`）を拒否する。

### 6.2 ロック順序規約（デッドロック防止）
- **厳格な順序**: `guest_lock` と `lab_lock` を同時にネストしない。
- `checkpoint` 復元が必要な場合: `lab_lock()` 取得 → 復元 → 解放 → `guest_lock(target)` 取得 → 実行 → 解放。
- 自動復旧が必要な場合: `guest_lock(target)` 解放 → `lab_lock()` 取得 → `recover()` → 解放。

### 6.3 Probe アーティファクト配置
```text
runs/_probes/<probe_id>/
  probe.json        # メタデータ・分類結果・L1 差分要約・復旧結果
  stdout.log        # 全文 stdout（hv_get_artifact stream=stdout で参照）
  stderr.log        # 全文 stderr
  dmesg.log         # Linux L2 実行前後の dmesg 差分
  l1_events.json    # 実行後 L1 収集データ（delta / events / dump_files）
  dumps/            # ホスト異常時に回収されたダンプ（存在時）
  triage.json       # hv_triage 実行結果（存在時）
  cdb.txt           # cdb.exe 解析全文（存在時）
```

---

## 7. ARTEX 統合設定例

### 7.1 `mcphttp` エンドポイント設定（Streamable HTTP）
```json
{
  "name": "hvlab",
  "transport": "http",
  "url": "http://127.0.0.1:8765/mcp",
  "env": {
    "Authorization": "Bearer ${HVLAB_MCP_TOKEN}"
  },
  "timeout_seconds": 330
}
```

### 7.2 Anti-polling 分類設定（`ARTEX_ANTIPOLL_*`）
```bash
ARTEX_ANTIPOLL_READ_TOOLS=mcp__hvlab__hv_get_lab_state,mcp__hvlab__hv_get_jobs,mcp__hvlab__hv_get_artifact
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__hvlab__hv_wait_job
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__hvlab__hv_run_probe,mcp__hvlab__hv_run_campaign,mcp__hvlab__hv_triage,mcp__hvlab__hv_capture_diag,mcp__hvlab__hv_set_env,mcp__hvlab__hv_export_repro
```

### 7.3 直接 SSH 封じ込め（Capability Boundary）
- ARTEX ワーカーから `192.0.2.0/24`（`hvlab-l1` / `hvlab-l2` / `hvlab-l2-vtpm` / `hvlab-l2-win`）への直接 SSH / TCP 22 接続を拒否し、`hvlab-mcp` エンドポイント（`127.0.0.1:8765/mcp` または stdio）のみを許可する。
- これにより、プロンプト指示だけでなくインフラ境界で「SSH 逃亡 → クォート崩れ → tool call 爆発」を根絶する。

---

## 8. 実機受け入れ検証サマリ（2026-12-30）

### 確認できた範囲

[保存済み記録の照合](audit-review.md) では、合計の再集計と個別の承認・観測・応答の整合性を検査できる。実行時の拒否や記録の完全性は別途検証が必要で、以下の受け入れ判定には加算しない。

[MCP の記録](mcp-live-acceptance-2026-12-30.json) の `checks` は 40 件すべて合格。所要時間は同じ記録の `wall_ms` を参照する。対象はその記録に列挙された項目に限る。[VM ライフサイクルの記録](live-regression-acceptance-2026-12-30.json) は独立した診断で、MCP の合格件数に含めない。

追加要件の受け入れは項目ごとに判定する。対象版と根拠を特定できない場合は未確認、期待と異なる観測があれば不適合とする。

| 要件 | 適合と判断するために必要な記録 | 現時点 |
| --- | --- | --- |
| 読み取り専用の保証 | 両経路で変更が拒否され、対象の状態が維持されたこと | 未確認 |
| 承認の範囲 | 承認内容と実際の対象・操作・影響の一致、範囲外の拒否 | 未確認 |
| 操作の追跡 | 許可、拒否、結果不明の各記録で主体と判断根拠が追え、秘密情報が含まれないこと | 未確認 |
| 要約の正確さ | 完全なゼロ件、取得失敗、省略、照合不能を区別できること | 未確認 |
| 応答上限 | 日本語を含む成功・失敗の両方でバイト上限と必須項目が保たれること | 未確認 |

### 旧集計の扱い

旧稿の総所要時間と一部の個別時間は保存済み JSON と一致しなかった。下表は出典の照合が済んでいない過去のメモとして保存する。受け入れ判定や性能比較には使用しない。

<details>
<summary>旧稿の集計表を表示</summary>

| 検証項目 | 結果 | 実測レイテンシ |
| --- | --- | ---: |
| `stdio` 初期化・`tools/list`・`hv_get_lab_state(l2)` | PASS | `3,631 ms` |
| Streamable HTTP 認証・セッション確立・共有 `L1PsSession` | PASS (`401`/`200`/`202`, `shared_l1_sessions=1`) | `13 ms` |
| 3 ゲスト preflight (`l2` / `l2-vtpm` / `l2-win`) | PASS | `3,146` / `1,085` / `2,980 ms` |
| `l2` `cmd` / `py` (`stdout`+`stderr` 分離) | PASS | `341` / `224 ms` |
| `l2` `c_exec` (`-pthread`、オフライン導入済み `HVLab-L2` `gcc 13.3.0` ネイティブビルド) | PASS (`PTHREAD_SUM=44`) | `271 ms` |
| `l2` `c_kmod` (`settle_ms=150`、ビルド → `insmod` → 待機 → `rmmod` → `dmesg` 差分) | PASS (`INIT_OK` + `EXIT_OK`) | `1,294 ms` |
| `hv_get_artifact` `grep` (`dmesg` / `stdout`) | PASS | `1` / `1 ms` |
| `l2-vtpm` `c_kmod` ツールチェーン検知 | PASS (`toolchain_missing` 分類) | `195 ms` |
| `l2-vtpm` `/dev/tpm0`・`198.51.100.11`・L2↔L2 `ping` (`198.51.100.12`) | PASS (`0.415 ms` RTT) | `268` / `213` / `253 ms` |
| `l2-win` `cmd` (`hostname.exe`)・`ps1` 分離・`cmd` スクリプト・`198.51.100.12` | PASS | `2,040` / `2,522` / `2,078` / `3,670 ms` |
| `container:nanoserver` (`cmd`/既定スクリプト/`ps1` 拒否) | PASS | `6,560` / `8,598` / `1 ms` |
| `container:servercore` (`ps1` `stdout`+`stderr` 分離) | PASS | `12,094 ms` |
| HTTP 4 並列（`l2` + `l2-vtpm` + `l2-win` + `lab_state` 共有 `L1PsSession`） | PASS (`4/4`) | `9,933 ms` |
| `kd_status` / `kd_probe` / `ttd_status` / `containers_smoke` / `collect` | PASS | `139` / `9,442` / `34` / `3,754` / `2,350 ms` |
| `screen` (`HVLab-L2` / `HVLab-L2-vTPM` / `HVLab-L2-Win` UAC 不要 PNG) | PASS | `1,729` / `1,683` / `1,701 ms` |
| `screen` (`HVLab-L1` 非昇格 L0 ガード) | PASS (`elevation_required`) | `252 ms` |
| `checkpoint_list` / `mode_status` / `sensitivity-status` / `prune(dry_run)` | PASS | `582` / `261` / `37` / `67 ms` |
| 実機キャンペーン (`vtpm-live-01`, 5 cases) / `hv_triage` | PASS | `5,118` / `5 ms` |

> **チェックポイント**: `HVLab-L2` に Ubuntu 24.04 (`noble`) の `gcc 13.3.0` / `gcc-13 13.3.0` / `make 4.3` / `binutils 2.42`（計 34 `.deb`、+0.2 GB）をオフライン導入し、新チェックポイント **`ready-fuzz-cc-20261230`** を保存済み（既存チェックポイント `ready-fuzz-20261230`、`clean-secureboot-on-mok-20261230` 等は維持）。

</details>

### 実機検証で発見・修正した不具合
1. **`Hyper-V-Compute-Admin` ID `1001` による偽 `host_bugcheck`**: タイムスタンプ（`started_at - 2s`）およびプロバイダー厳密照合を追加して解消。
2. **`hostname.exe` への空引数 `""` 渡し**: `Invoke-ProcDirect` を `[AllowEmptyCollection()]` + `$null` スキップへ修正。
3. **`gcc`/`make` 不在のオフライン L2**: `c_exec` は L0/WSL 静的クロスコンパイル自動フォールバックを追加、`c_kmod` は `toolchain_missing` で明示分類。
4. **`Get-LabScreen.ps1` の ExecutionPolicy / UAC 制約**: L2 3 VM は昇格済み L1 SSH 経由で UAC 不要 PNG 取得を実装、`HVLab-L1` は `-ExecutionPolicy Bypass` + `elevation_required` 分類へ改善。
5. **L2↔L2 TCP 22 疎通**: `HVLab-L2Win-SSH` が意図的に L0 (`192.0.2.9`) のみ許可していたため、スモーク確認は ICMP (`0.397 ms`) で実施。
