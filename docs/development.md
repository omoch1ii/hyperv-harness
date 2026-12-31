# ローカル開発

WSL または Linux のリポジトリ直下で実行します。Python 3.11 以上を使用します。初回の依存関係の取得にはパッケージ配布元への接続が必要です。

## 初回セットアップ

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

Ruff と mypy のバージョンは [pyproject.toml](../pyproject.toml) の `dev` で固定しています。仮想環境を有効化せずに使えます。

## 確認する

```sh
.venv/bin/python scripts/check_offline.py
```

[チェック用スクリプト](../scripts/check_offline.py) が Ruff、mypy、監査テスト、VM 診断テストを順に実行します。いずれかが失敗するとその時点で停止し、そのコマンドの終了コードを返します。Git のリモートや実機への接続は不要です。

| 対象 | テスト | 検証すること |
| --- | --- | --- |
| 承認と応答 | [test_audit_review.py](../tests/test_audit_review.py) | [記録の照合](audit-review.md)、未確認の扱い、出力への転記防止 |
| 監査 | [test_evidence_audit.py](../tests/test_evidence_audit.py) | 記録の読み取り、受領一覧、原本参照、索引、ジョブ別レポート |
| 互換性 | [test_evidence_compatibility.py](../tests/test_evidence_compatibility.py) | v1 の出力と SQLite の再利用、旧形式、未対応の版 |
| 通常の VM 診断 | [test_hyperv_regression.py](../tests/test_hyperv_regression.py) | シミュレーション、モック応答、期限、操作結果が不明な場合の扱い |

個別に確認する場合は次のようにファイル名を指定します。

```sh
.venv/bin/python -B -m unittest discover -s tests -p test_evidence_compatibility.py -v
```

チェック対象は表の範囲です。その他のテストは含みません。ファイルを追加したらスクリプトの対象一覧とこの表を合わせて更新してください。

## 保存形式を変更するとき

[互換性テスト用データ](../tests/fixtures/evidence_v1.json) はコミット `a848f65` で合成した記録を読み込んだ結果です。入力は UTF-8 のバイト列に戻せるよう、改行を含む文字列で保存しています。過去の期待値は維持し、新しい版の入力と期待値は別ファイルに追加します。

[監査仕様](artex-evidence-design.md#cliとマニフェスト) と [型定義](../hyperv_harness/_evidence_types.py) を照合し、互換性に影響する変更は [変更履歴](../CHANGELOG.md) に記載します。
