# ドキュメント案内

[リポジトリの概要](../README.md) · [ローカル開発](development.md) · [変更履歴](../CHANGELOG.md)

## 仕様を確認する

| 知りたいこと | 参照先 |
| --- | --- |
| 全体の構成と v2 の変更点 | [v2 アーキテクチャ](harness-v2-architecture-2026-12-30.md) |
| 保存済み記録の形式、帰属、整合性 | [証跡の監査仕様](artex-evidence-design.md#cliとマニフェスト) |
| VM の通常の起動・停止・復元に関する診断 | [ライフサイクル診断](../README.md#hyper-v-lifecycle-regression) |
| 保存済みの承認・応答の照合 | [ローカル監査の使い方と判定基準](audit-review.md) |
| MCP のインターフェース | [MCP 仕様書と正本の区分](mcp-server-spec-2026-12-30.md#設計上の判断) |
| MCP の追加要件と検証状況 | [権限と監査](mcp-server-spec-2026-12-30.md#権限と監査の設計要件)・[応答の解釈](mcp-server-spec-2026-12-30.md#応答の解釈)・[確認できた範囲](mcp-server-spec-2026-12-30.md#確認できた範囲) |
| プラグインの定義 | [プラグイン資料](plugin-surfaces.md) |
| 比較結果の読み方 | [A/B 比較資料](sensitivity-ab.md) |

## 設計の経緯を調べる

[設計計画](design-2026-12-30.md) と [実装計画](implementation-plan-2026-12-30.md) には当初の目標も含まれます。実装済みかどうかは、該当する仕様書とテストで確認してください。

## 過去の確認結果を調べる

- [pi レビューの追跡結果](pi-review-follow-up.md) は修正済み、前提確認済み、未検証の項目を区別しています。2026-12-31 の追加監査・`.ko` 再ビルド・PowerShell/ARTEX検証の記録も同ファイルにあります。
- [利用前レビュー](pre-use-review-2026-12-30.md) のテスト件数は記録時点のものです。
- [VM 診断の受け入れ記録](live-regression-acceptance-2026-12-30.json) と [MCP の受け入れ記録](mcp-live-acceptance-2026-12-30.json) は当時の環境での実測値です。ローカルテストはこれらを更新しません。
