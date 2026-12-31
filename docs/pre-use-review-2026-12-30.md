# Hyper-V ハーネス使用前確認

確認日 2026-12-30。対象は作業ツリーの VM ライフサイクル回帰とオフライン証跡監査。基準コミットは `ddcfa4a`。作業ツリーにあった未コミットの変更も含めて確認した。

## 使用判断

**VM ライフサイクルのシミュレーションと保存済み証跡の監査は使用可能。実機での起動・停止・復元の受け入れは保留。** 起動・復元の応答消失後の再確認と、マニフェスト未掲載ファイルの検出を実装し、回帰テストで確認した。実機回帰に使う専用 VM とチェックポイントの組は未確定で、実機操作は未実施。自動ファジングはこの使用判断の対象外。

| 確認項目 | 結果 | 確認内容 |
| --- | --- | --- |
| ライフサイクル回帰テスト | WSL で 13 件合格 | `hvlabctl regression --sim` の入口、初期条件の不一致での中止、復元後の TCP 失敗時の停止、応答消失後に起動や復元を確認できた場合の停止と、確認できなかった場合の報告を検証。操作が拒否された VM を停止しないことも確認。 [テスト](../tests/test_hyperv_regression.py) |
| ライフサイクル CLI | Windows Python で 2 通りとも 6 項目合格 | `--backend sim` の通常実行と `--wait-for-startup-tcp` 付きで、事前確認、起動、停止、復元、復元後の TCP 確認、終了処理が `passed`。TCP の観測はシミュレーション。 [実装](../hyperv_harness/regression.py) |
| PowerShell の実機アダプター | 構文エラー 0 件 | アダプターを静的に構文解析した。Windows から UNC パス上のスクリプトを起動する試行は実行ポリシーで拒否された。実機コマンドの実行結果は未確認。 [スクリプト](../hyperv_harness/hyperv_regression.ps1) · [実機回帰の前提](../README.md#hyper-v-lifecycle-regression) |
| 証跡監査テスト | Windows Python で 15 件合格 | サブディレクトリ内の未掲載ファイル、空のマニフェスト、未掲載ファイル追加時の索引の版更新を検証。既存の欠落・破損・帰属・原本参照・出力上限のテストも合格。 [テスト](../tests/test_evidence_audit.py) |
| 保存済みの受領マニフェスト付きアーカイブ | 1 件を再監査し、終了コード `0` | `job-20261229T152939Z-12ab1d` の記載ファイル 303 件すべてで記載ハッシュと一致。未掲載ファイル 0 件、診断 0 件。123 記録のうち帰属照合済みは 60 件、未確認は 63 件。要約は末尾改行を含め 386 バイト。原本への書き込みと索引作成は行っていない。 |

`hvlabctl` の入口は `PyYAML` が入っている WSL 環境で検証した。Windows Python では標準ライブラリで動作する個別モジュールを検証した。 [依存関係](../pyproject.toml)

## 実装済みの使用前確認項目

- **起動・復元の応答消失。** 操作エラーは失敗として保持し、後続のチェックをスキップする。終了処理では `--timeout` の範囲で対象 VM を読み取り専用で再照会し、結果を `cleanup.reconciliation` に記録する。専用 VM を排他的に使用する前提で、停止または保存済みからの `Running` への遷移、もしくは指定チェックポイントへの切り替わりを確認した場合、`Running` の VM を正常シャットダウンし `Off` を確認する。操作前から同じチェックポイントが有効だった場合や効果を確認できない場合は、最後の観測と `operation_outcome_unverified` を返す。 [実装](../hyperv_harness/regression.py) · [チェックポイントの照会仕様](https://learn.microsoft.com/powershell/module/hyper-v/get-vmsnapshot)
- **マニフェスト未掲載ファイル。** 実ファイルの棚卸しと受領一覧を突き合わせ、未掲載ファイルを `unlisted_member` と `counts.unlisted_files` に記録する。終了コードは `1`、網羅性は `partial` となる。未掲載ファイルの内容は読み取らず、整合性は一覧に記載されたファイルに対して判定する。空の一覧には `empty_manifest` を返す。受領一覧が作られる前の欠落を判定するには、別途裏付けのある期待一覧が必要になる。 [監査の出力仕様](artex-evidence-design.md#cliとマニフェスト)

## 未実装と残る受け入れ確認

| 優先度 | 領域 | 現状 | 完了条件 |
| --- | --- | --- | --- |
| 高 | 実機回帰の受け入れ | 実装済み。今回の確認はシミュレーション、モック、構文解析まで。 [実機回帰の前提](../README.md#hyper-v-lifecycle-regression) | 専用の停止済み VM と復元先を GUID で確定し、復元によるロールバックが許容されることを確認する。ゲストの停止統合と TCP 接続先を用意し、同一 VM を他のジョブや管理者が操作していない時間に実施する。6 項目すべてが `passed` で、最終状態が `Off` の JSON を保管する。 |
| 中 | 記録の帰属と出典 | 監査はハッシュと明示 ID の一致を検証する。今回のアーカイブでは 63 記録の帰属が未確認。ジョブ単位のエクスポートは、要件を満たす判定 JSON から `owner` を付ける。 [監査設計](artex-evidence-design.md#cliとマニフェスト) · [エクスポート](../hyperv_harness/manifest_export.py#L13) | 個別の試行へ帰属させる必要がある記録に、記録元で裏付けられたジョブ ID、ケース番号、試行 ID を付ける。確証がない旧資料は `unlinked` のまま原本の位置を引用する。 |
| 中 | 異なる出典の時刻の比較 | 監査は `source_time` に時刻キーと原値を保存し、ファイル内の行位置を保持する。出典ごとの時刻単位の正規化や時計差の確認は未実装。 [監査設計](artex-evidence-design.md#検証の順序) · [実装](../hyperv_harness/_evidence_files.py) | 出典をまたぐ厳密な時系列が必要な場合は、時刻の意味、単位、時計差を確認できる記録を揃えて照合する。それまでは出典内の観測順を使用する。 |

専用実機の受け入れでは、応答消失時の項目も確認対象とする。失敗や `skipped` が出た場合は受け入れを保留し、対象 VM の最終状態を照合してから再実行する。保存済み証跡では `ok` に加えて `completeness`、`integrity`、検査件数、未掲載ファイル数、帰属件数を確認する。

## 再確認コマンド

リポジトリ直下で実行する。最初の CLI とライフサイクル回帰テストは、依存関係が揃った WSL 環境で確認した。以下はすべて実機操作を伴わない。

```sh
bin/hvlabctl regression --sim
python3 -B -m unittest discover -s tests -p test_hyperv_regression.py -v
python3 -B -m unittest discover -s tests -p test_evidence_audit.py -v
python3 -B -m hyperv_harness.evidence /path/to/saved-archive
```

原本の詳細を確認する場合は `--full` を付ける。保存先を指定して SQLite に索引を作る場合は、アーカイブ外のパスを `--index` に与える。 [証跡監査の出力仕様](artex-evidence-design.md#cliとマニフェスト)
