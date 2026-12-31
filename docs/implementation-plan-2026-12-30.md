# Hyper-V 検証ハーネス 詳細実装計画書 (2026-12-30)

本書は `docs/design-2026-12-30.md` を受けて、現状の `hyperv-harness` コードベースから目標アーキテクチャへ到達するための**ファイル単位・インターフェース単位・テスト単位の詳細実装計画**を定義する。

---

## 0. 現状ベースライン（2026-12-30 時点）

- **既存テスト**: `python3 -m unittest discover -s tests` で 131 tests OK（ただし `ResourceWarning: unclosed file` が 2 件残存）。
- **実装済みサーフェス**: `synthvid`, `hvcall`, `vmbus_core` の 3 プラグイン。
- **未コミット進行中変更**: `adaptive.py`, `mutator.py`, `archive.py`, `campaign.py`, `runner.py`, `schemas/*.yaml`, `tests/test_exploration_perf.py`。
- **主なギャップ**:
  1. `ps/collect.ps1` が `Application` (WER) や `LiveKernelReports`、イベント詳細を十分に収集していない。
  2. `vmbus_core` の一部パラメータ（`read_index`, `write_index`, 複数リソース保持）や並列実行時の排他構造にギャップがある。
  3. 設計上の重要サーフェス（`netvsc_rndis`, `storvsp`, `vmbus_unbound`, `vpcivsp`, `balloon`, `vsmb_plan9`, `ic_services`, `uefi_vtpm`）が未プラグイン化。
  4. 連続エラー率による自動停止、感度プロファイル A/B 比較の実運用フロー、MSRC Complete Report 形式の再現バンドル出力が未整備。

---

## Phase 1: 観測性・オラクル精度の底上げ

### 1.1 L1 ホスト観測の拡充
- **対象ファイル**: `hyperv_harness/ps/collect.ps1`, `hyperv_harness/backend.py`
- **実装仕様**:
  - 収集ログチャネルに `Application`（WER: Event ID `1000`, `1001` のうち `vmwp.exe` / `vmms.exe` / Hyper-V 関連）を追加する。
  - ダンプ探索ディレクトリに `C:\Windows\LiveKernelReports`（再帰探索）と `C:\Windows\MEMORY.DMP` のメタデータ（パス・サイズ・更新日時・SHA-256 先頭またはサイズ差分）を追加する。
  - 既存の `vmms` / `vmwp` プロセス情報に `WorkingSet64`, `HandleCount`, `ThreadCount` を追加し、リソース異常増加（リーク兆候）の前後差分を記録可能にする。
  - 出力 JSON が肥大化しないよう、イベント本文は 512 文字上限・最大 200 件/ログの上限を維持し、件数超過時は `truncated: true` を付与する。

### 1.2 オラクル判定とシグネチャ正規化の強化
- **対象ファイル**: `hyperv_harness/oracle.py`, `signatures.yaml`
- **実装仕様**:
  - `classify_case()` に WER イベント（`Application` ログの `1000`/`1001`）と新規 `LiveKernelReports` ファイル検出を統合し、`vmwp_crash` / `host_bugcheck` / `host_error` の判定精度を上げる。
  - L2 SSH 接続断のみ（L1 側イベント・プロセス・VM 状態に変化なし）のケースは確実に `inconclusive` とし、ホストシグナルへ誤分類しない不変条件をテストで固定する。
  - `parse_cdb_analyze()` の抽出項目（`bugcheck_code`, `exception_code`, `module`, `offset`, `top3_frames`, `msrc_candidate`）を `signature_v1` 計算と一貫接続し、ダンプ取得済みケースの重複集約精度を上げる。
  - `signatures.yaml` のスキーマ検証関数（必須キー: `signature`, `kind`, `description`, `first_seen`）を追加し、不正記述を起動時に検知する。

### 1.3 Phase 1 テスト・受け入れ条件
- **追加テスト**: `tests/test_oracle_observability.py`
  - WER Event 1000/1001、LiveKernelReports 新規出現、SSH 単独切断、既知シグネチャ一致、未知シグネチャ分類の各ユニットテスト。
- **完了条件**: 全ケースで期待 `verdict` と `signature_v1` が決定論的に一致すること。

---

## Phase 2: 実行基盤の堅牢化とリソース衛生

### 2.1 FD リーク・リソース衛生の完全解消
- **対象ファイル**: `hyperv_harness/runner.py`, `hyperv_harness/backend.py`, `bin/hvlab-l2run`, `tests/`
- **実装仕様**:
  - `python3 -W error::ResourceWarning -m unittest discover -s tests` で発生源を特定し、`open()` / `subprocess.Popen` / SQLite 接続の未クローズを `with` 文または `try/finally` で確実に閉じる。
  - `backend.py` の SSH ControlMaster ソケット管理（`cleanup_stale_mux`）をジョブ開始前・異常終了後のフックに組み込む。

### 2.2 ジョブ制御・予算停止・冪等レジュームの強化
- **対象ファイル**: `hyperv_harness/runner.py`, `hyperv_harness/campaign.py`, `hyperv_harness/db.py`, `hyperv_harness/cli.py`
- **実装仕様**:
  - キャンペーン YAML の `budget` セクションに `max_consecutive_errors`（例: デフォルト 10）および `max_inconclusive_ratio`（例: 50 ケース以上で 0.5 超過時に停止）を追加し、ラボ障害時の空転を防ぐ。
  - `resume_cursor` 再開時に、`progress.jsonl` と SQLite `cases` テーブルの不整合（クラッシュ直前の部分書き込み）を安全に巻き戻して再実行できるリカバリ処理を追加する。
  - `hvlabctl status` / `hvlabctl jobs` に現在のフェーズ・推定スループット（cases/min）・連続エラー数を 2KB 以内で出力する。
  - `maintenance.py` に `jobs/` だけでなく `runs/` および `.state/collect/` の古い一時ディレクトリを安全に整理するオプションを追加し、`hvlabctl prune --dry-run` で事前確認可能にする。

### 2.3 Phase 2 テスト・受け入れ条件
- **追加テスト**: `tests/test_runner_resilience.py`
  - バッチ途中クラッシュ後の `resume_cursor` 再開、連続エラーによる `budget_stop`、`ResourceWarning` をエラー扱いにした全テストスイート通過。
- **完了条件**: `python3 -W error::ResourceWarning -m unittest discover -s tests` がエラー 0 で通過すること。

---

## Phase 3: スキーマ表現力・適応探索・感度 A/B 評価の完成

### 3.1 スキーマ契約と変異エンジンの拡張
- **対象ファイル**: `hyperv_harness/mutator.py`, `hyperv_harness/plugin.py`, `schemas/*.yaml`
- **実装仕様**:
  - スキーマ YAML に以下の宣言的制約を追加し、`plugin.py` のバリデータでロード時に検証する:
    - `constraints`: フィールド間関係（例: `wire_len >= declared_size` の正常系と意図的乖離の境界系を区別するモード）
    - `conditional_fields`: 親フィールド値に応じて有効化される子フィールド定義（既に一部導入済みの `active_field_set` を全サーフェスへ標準化）
    - `sequences`: `_ops` 形式のテンプレート（例: `open -> create -> use -> teardown` のようなライフサイクル基底列）
  - `effective_param_sig()` が `_ops` シーケンス内の有効フィールド差分も正確に正規化できるよう統一し、無意味な重複実行を削減する。

### 3.2 適応探索とアーカイブの安定化
- **対象ファイル**: `hyperv_harness/adaptive.py`, `hyperv_harness/archive.py`, `hyperv_harness/runner.py`
- **実装仕様**:
  - `AdaptiveExplorer` の状態（演算子別試行回数・報酬・フロンティア）をジョブディレクトリ内 `adaptive_state.json` へバッチごとに永続化し、ジョブレジューム時も学習状態を引き継ぐ。
  - `Archive` のリプレイ検証失敗ケース（`quarantine/`）の比率をテレメトリに記録し、非決定性が高いサーフェスを可視化する。

### 3.3 感度プロファイル A/B 比較ワークフローの標準化
- **対象ファイル**: `hyperv_harness/sensitivity.py`, `hyperv_harness/campaign.py`, `hyperv_harness/cli.py`, `docs/sensitivity-ab.md`
- **実装仕様**:
  - `sensitivity.py` の Driver Verifier 対象ドライバ一覧をプラグインマニフェスト（`plugins/<name>.yaml` の `verifier_drivers` フィールド）から動的解決できるよう拡張し、サーフェスごとに適切なドライバのみを検証対象にできるようにする。
  - `hvlabctl ab-compare <job_none> <job_pageheap> <job_verifier>` サブコマンドを追加し、同一シード・同一コーパスでの `cases/min`、新規シグナル数、`none` 再現率を比較 JSON として出力する。

### 3.4 Phase 3 テスト・受け入れ条件
- **追加テスト**: `tests/test_schema_constraints.py`, `tests/test_adaptive_resume.py`, `tests/test_ab_compare.py`
- **完了条件**: 既存 3 プラグインすべてでスキーマ検証・重複排除・適応状態レジューム・A/B 集計が `SimBackend` 上で完全に動作すること。

---

## Phase 4: 検証対象サーフェス（P0/P1）のプラグイン展開

すべてのサーフェスは以下の統一チェックリストを満たすプラグイン単位で段階追加する。

### 4.1 プラグイン共通実装テンプレート
各サーフェス `<name>` について、以下の 5 点を 1 セットとして整備する:
1. `plugins/<name>.yaml`: `name`, `module`, `module_name`, `schema`, `corpus`, `controls`, `cleanup`, `resources`, `verifier_drivers`, `l2`（`settle_s`, `opened_param`, `status_keys`）
2. `schemas/<name>.yaml`: `target`, `defaults`, `fields`, `conditional_fields`, `sequences`, `mutation_ops`, `resources`
3. `corpus/<name>/`: 正常ハンドシェイク済みシード群 + `controls/negative.json`（モジュール側が確実に拒否する陰性対照）
4. `examples/<name>-01.yaml`: 標準キャンペーン設定（予算・バッチ・感度プロファイル明記）
5. `tests/test_plugin_<name>.py`: マニフェスト検証、スキーマ変異生成、`SimBackend` での陽性/陰性コントロールおよび 1 バッチ完走テスト

### 4.2 展開優先順位と設計ポイント

| 順序 | プラグイン名 | 対象層 | 主な設計ポイント（スキーマ・状態機械・観測） |
|---|---|---|---|
| **1** | `vmbus_core`（既存深化） | Layer B (Ring 0) | 既存パラメータの未反映箇所の整合化、複数ハンドル保持状態機械、`vmbusr.sys`/`vmbkmclr.sys` の Verifier 紐付け |
| **2** | `synthvid` / `hvcall`（既存深化） | Layer A / B | フィールド依存制約の整備、TLFS 分類ごとのシード拡充、状態遷移シーケンス追加 |
| **3** | `netvsc_rndis` | Layer B (Ring 0) | NVSP バージョン交渉後の状態遷移スキーマ、RNDIS/OID・オフロード設定のパラメータ化、`vmswitch.sys` Verifier 紐付け |
| **4** | `storvsp` | Layer B (Ring 0) | VStor ハンドシェイク、SRB/SCSI 長さ・SG リスト構造のスキーマ化、`storvsp.sys` Verifier 紐付け |
| **5** | `vmbus_unbound` | Layer C (Ring 3) | 未バインドチャネル GUID リストの宣言的管理、`vmwp.exe` PageHeap プロファイル紐付け |
| **6** | `vpcivsp` | Layer B (Ring 0) | コンフィグ空間・リソース割り当てメッセージのスキーマ化、`vpcivsp.sys` Verifier 紐付け |
| **7** | `balloon` | Layer B (Ring 0) | Dynamic Memory 2.0 バージョン交渉と PFN レンジ配列のスキーマ化 |
| **8** | `vsmb_plan9` | Layer C (Ring 3) | Isolation Container / 共有ディレクトリ構成の preflight 検出、vSMB/9P トランザクションスキーマ、`vmwp.exe` PageHeap 紐付け |
| **9** | `ic_services` | Layer C (Ring 3) | KVP/VSS/Heartbeat/TimeSync の各メッセージ型と可変長フィールド境界のスキーマ化 |
| **10** | `uefi_vtpm` / `hvsocket` | Layer C / D | UEFI ランタイム変数・vTPM コマンド・`AF_HYPERV` ソケットのライフサイクルスキーマ化 |

---

## Phase 5: トリアージ自動化・再現バンドル・運用標準化

### 5.1 再現性確認と最小化の統合フロー
- **対象ファイル**: `hyperv_harness/minimize.py`, `hyperv_harness/runner.py`, `hyperv_harness/cli.py`
- **実装仕様**:
  - 新規ホストシグナル検知時の標準パイプラインを以下で自動化する:
    1. 現行プロファイルでの再現確認（3 回試行で再現率を記録）
    2. 感度 `none` での再現確認ジョブ自動キュー投入（既に一部実装済みの `_queue_sensitivity_repro` を拡充）
    3. 再現確認済みケースに対する予算付き `minimize`（ddmin: `_ops` 半分割 → 単一 op 削除 → フィールド単純化）
    4. `cdb` 解析による `signature_v1` 確定と `triage.json` 更新

### 5.2 MSRC Complete Report 準拠の証拠・再現バンドル出力
- **対象ファイル**: `hyperv_harness/manifest_export.py`, `hyperv_harness/evidence.py`, `hyperv_harness/cli.py`
- **実装仕様**:
  - `hvlabctl export-repro <job_id> <case_id> --out <dir>` サブコマンドを追加し、以下を含む自己完結バンドルを生成する:
    - `case.json` / 最小化済み `minimized_case.json`（単独再現入力）
    - `environment.json`（L1 Windows ビルド番号、L2 カーネル版、感度プロファイル実測値、モジュール SHA-256）
    - `triage.json`（`verdict`, `signature_v1`, `cdb` 要約、再現率、`none` 環境再現結果）
    - `l1_events.json` / `l2.log`（関連ログ抜粋）
    - `archive-manifest.json`（全ファイルの SHA-256 と所有者メタデータ、`evidence.py` 監査通過済み）
    - `REPORT_TEMPLATE.md`（MSRC 提出時に必要な環境・影響・再現手順の事実サマリを自動埋め込み）

### 5.3 回帰テストとテレメトリの継続運用
- **対象ファイル**: `hyperv_harness/regression.py`, `hyperv_harness/telemetry.py`, `hyperv_harness/maintenance.py`
- **実装仕様**:
  - `hvlabctl metrics --job <job_id>` でフェーズ別時間（preflight / controls / batch_exec / collect / recover / finalize_archive）の割合を出力し、ボトルネックを継続監視する。
  - 定期保守として `hvlabctl regression --sim`（CI 用）および実機回帰チェック、ならびに `hvlabctl prune` によるディスク容量制御を標準手順化する。

---

## 全体検証マトリクス

| 検証レベル | 実行コマンド / 手法 | 対象 | 合格基準 |
|---|---|---|---|
| **L0 ユニットテスト** | `python3 -W error::ResourceWarning -m unittest discover -s tests` | 全モジュール・全プラグイン | 失敗 0、ResourceWarning 0 |
| **L0 監査検証** | `python3 -m hyperv_harness.evidence <run_dir>` | `archive-manifest.json` | `ok: true`、ハッシュ不一致 0 |
| **L0 回帰シミュレーション** | `python3 -m hyperv_harness.regression --sim` | VM ライフサイクル状態遷移 | `ok: true` |
| **L1/L2 実機スモーク** | `bin/hvlabctl preflight` → 陽性/陰性コントロール → 10 ケース小規模実行 | 各追加プラグイン | preflight 全項目 ok、陽性到達・陰性拒否確認、完走 |
| **L1/L2 感度 A/B** | `none` / `pageheap` / `verifier` 同一シード比較 | 主要サーフェス | スループットと検知率の定量表が生成されること |
