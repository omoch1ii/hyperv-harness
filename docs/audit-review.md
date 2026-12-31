# 保存済みの承認と応答の照合

[監査コマンド](../hyperv_harness/audit_review.py) はローカルの JSON を読み、結果を標準出力に返す。サーバーへの接続、操作の実行、入力の書き換えは行わない。実行時の権限制御とログの収集は対象外。

## 手元で試す

[開発環境](development.md) のセットアップ後、リポジトリ直下から実行する。最初の例は架空の報告書を保管したときの[操作記録](../tests/fixtures/audit-review/records.json)と[承認台帳](../tests/fixtures/audit-review/approvals.json)を照合する。

```sh
.venv/bin/python -m hyperv_harness.audit_review tests/fixtures/audit-review/records.json \
  --approvals tests/fixtures/audit-review/approvals.json
```

次の例は保存済みの受け入れ記録を集計し直す。

```sh
.venv/bin/python -m hyperv_harness.audit_review docs/mcp-live-acceptance-2026-12-30.json
```

過去の形式は `checks[].ok` を数え、合計・合格・不合格の記載と照合する。`wall_ms` は記録された整数を表示する。この資料だけでは承認や副作用、応答の網羅性を確認できないため、全件合格でも `unverified` で終了する。

## 判定

| 終了値 | status | 意味 |
| --- | --- | --- |
| 0 | consistent | 提供された記録の範囲で整合している |
| 1 | inconsistent | 矛盾または規定違反がある |
| 1 | unverified | 判断に必要な情報が足りない |
| 2 | invalid_input | ファイルを読めない、重複キーや識別子がある、または入力形式を判定できない |

行ごとの `row` は `events` の先頭を 1 とした位置。矛盾と未確認が同時にあれば両方を残し、全体の判定は矛盾を優先する。元資料と承認台帳の SHA-256 で照合対象を区別する。出力には引数、応答本文、個人名、識別子の値を転記しない。

## 入力の範囲

以下は監査用のローカルファイル形式。既存の MCP 要求や応答に新しいフィールドを要求しない。

- `events` に要求ごとの記録を入れる。`request_id` は資料内で一意にし、`timestamp` にはタイムゾーンを付ける。`actor` は仮名を使い、`reason` は短い判断理由に限定する。秘密情報、引数全文、ログ本文を収録しない。
- `transport` は `stdio` または `http`、`category` は `READ`、`WAIT`、`MUTATE` のいずれか。`read_only` は利用者の制限を表す真偽値。`decision` は `allow` または `deny`、`outcome` は `success`、`failure`、`denied`、`unknown` のいずれか。
- `target`、`action`、`impact` は要求範囲。`impact` は `none`、`change`、`data_loss` を区別する。`observed` に同じ3項目で観測結果を残す。観測できなければ `null` とし、変更なしとは扱わない。
- 許可された変更の `approval_id` は、別資料の `approvals` にある承認済みの記録と照合する。要求 ID、主体、対象、操作、影響がすべて一致する必要がある。台帳の出所や承認者の真正性はこの検査だけでは保証できない。
- 任意の `responses` は同じ `request_id` の記録に対応する。機密情報を含まないサンプルだけを使い、`text` には内側の JSON 文字列をそのまま保存する。既定は UTF-8 で 2,048 バイト。`max_bytes` が既定を超える場合は 16,384 バイトまで測定するが、拡張上限の適用可否は未確認とする。
- 取得完了を `retrieved`、照合済みを `verified`、省略の有無を `omitted` に記録する。取得できなければ `not_retrieved`、省略時は `omitted`、根拠不足は `unverified` と表示する。成功した応答で取得・照合が完了し、省略がなく、明示的に `count` が 0 の場合だけ `empty` とする。これらの申告の正しさは原資料で確認する。
