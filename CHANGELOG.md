# 変更履歴

## 未リリース

### v3 敵対的レビュー修正・追加監査

- 敵対的レビューで検出したバグを回帰テスト先行で修正（`unittest` 284件、`mypy` 0、`ruff` 0）。
  - `campaign.py`: `budget.wall_s`（秒）を `wall_min`（分）へ誤変換していた単位バグを修正。
  - `mcp_server.py`: custom probe の `.ko` ファイル名をシェルへ埋め込むインジェクションを `shlex.quote` で封鎖。
  - `bin/hvlab-l2run` / `vmbus_core_fuzz.c`: `write_shared_mem` の offset 未反映、`mutate_and_resend` の未実装、`race_len` 境界検査漏れ、`gpadl_restore` のメモリリークを修正。
  - `hvcall_fuzz.c`: ioctl 64-bit `fast_in1/fast_in2` の上位・下位ワード順を修正（L2実機で `0x5566778811223344` / `0xddeeff0099aabbcc` を確認）。
  - `session.py` / `oracle.py` / `sensitivity.py` / `repro_bundle.py` / `maintenance.py` / `backend.py`: close 時の登録残留、文字列イベントID、非dict JSON・None値での例外、CDBコマンドの単一引用符エスケープ等を修正。
  - `assets/l2/netvsc_rndis.py` / `hvsocket.py` / `mutator.py`: IPv4/TCP total length、AF_VSOCKオプションのlevel、`_ops` 不正値の例外型を修正。
- L2カーネル `6.8.0-139-generic` 上で `hv_balloon_fuzz` / `hvcall_fuzz` / `synthvid_fuzz` / `unbound_vmbus_fuzz` / `vmbus_core_fuzz` の `.ko` を再ビルドし、`assets/l2/SHA256SUMS` を更新。L2で `hvcall_fuzz` の ioctl 値と `/dev/hvlab_fuzz` の生成・削除、`vmbus_core_fuzz` のロード/アンロードをスモーク確認。
- PowerShell全7スクリプトをWindows PowerShell 5.1のASTパーサーで構文検証し、`collect_fast.ps1` のカーソルリセット挙動テストを追加。
- 詳細な監査記録は [pi レビュー追跡結果](docs/pi-review-follow-up.md) を参照。

### MCP 設計

- [技術仕様書](docs/mcp-server-spec-2026-12-30.md#設計上の判断) に権限、監査、要約表示の判定基準を追加。公開 API と実行時の挙動は維持。
- 受け入れ記録と旧集計の不一致を明示し、検証済みの範囲と追加要件を区別。

### ローカル開発

- 開発用の依存関係を `.[dev]` にまとめ、[ローカルチェック](docs/development.md) を追加。
- [ドキュメント目次](docs/README.md) で仕様、設計計画、過去の確認結果を区別。

### 証跡監査

- [ローカル監査コマンド](docs/audit-review.md) を追加。保存済みの承認範囲、観測された変更、応答の欠落、受け入れ結果の集計を照合できる。
- ファイルの検証、レポート作成、型定義を分離。既存の CLI と監査 API、マニフェストと SQLite の形式は維持。
- v1 の出力、索引の再利用、マニフェストのない記録、未対応バージョンを確認する互換性テストを追加。
- ファイル名の大文字・小文字と、過去の受領版に戻った場合の食い違いをテストに追加。

### VM ライフサイクル診断

- 実行ごとに状態を管理し、チェックポイントと TCP 接続の判定を共通化。
- 期限後に観測した状態を記録しつつ、期限内の成功には数えないことを模擬時計で検証。
