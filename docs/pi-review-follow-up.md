# pi のレビュー候補の追跡結果

pi の本体セッションと /tmp/acp-delegate の4件のレビュー出力を照合した。レビューは途中で終了しており、具体的な指摘が残っている項目を対象とした。実機の起動、設定変更、キャンペーン実行は行っていない。

## 今回修正した項目

| 候補 | 再現と修正 |
| --- | --- |
| SSH の事前チェックで時刻が欠落・非有限 | モック応答で nans / infs を再現した。計測不能を unavailable として報告する。 |
| ensure の未知の操作名 | SSH のチェックポイント作成に進むことをモックで確認した。SSH とシミュレーションで未知の操作を拒否し、明示的な checkpoint は従来どおり扱う。 |
| MOK の登録件数 | 非数値と負数で例外または不正な件数を再現した。取得不能と報告し、正常な件数は保持する。 |
| KD の状態取得失敗 | 失敗応答をモックで再現した。NTSTATUS を返し、取得できないカーネルフラグは null にする。 |
| スクリーンショットの空・破損応答 | 空のファイル作成と不正な Base64 での例外を再現した。空・不正な Base64 と PNG シグネチャがない応答を保存前に拒否する。ゲスト名は設定の一覧を使い、ビットマップとメモリストリームを finally で解放する。生成スクリプトは構文検査済み。 |
| ラボモード変更失敗後の再起動 | 失敗を表す終了コードでも再起動に進むことをモックで再現した。PowerShell のモックで終了コードが伝わること、Python のテストで再起動処理が呼ばれないことを確認した。 |
| Secure Boot の未知のモード | PowerShell の構文木で引数制約の欠落を確認した。受け付ける値を on と off に限定した。 |
| ライフサイクル診断の空の稼働状態 | PowerShell のモックで null 配列の参照エラーを再現した。統合サービスの準備待ちとして返す。 |
| ライフサイクル診断の接続期限と PowerShell の標準入力 | モックで無効な期限がソケットに渡ることと標準入力が継承されることを再現した。無効な期限では接続を開かず、PowerShell の標準入力は DEVNULL にする。 |
| ステージングのファイル名と Base64 | カレントディレクトリを指す名前やドライブ指定の名前が受理されることを再現した。名前の検証を MCP と SSH で共用し、SSH 直接呼び出し時の不正な Base64 も拒否する。 |
| 保存済み A/B 結果の一致判定 | 設定値が欠けた比較で一致が返ることを再現した。不一致を観測した場合は false、全件一致なら true、情報が不足していれば null を返す。 |

## 既に修正済みの項目

コミット bd802a3 で、コンテナ名・Verifier ドライバー名・感度プロファイルの入力検証、証跡ディレクトリの走査エラー、テレメトリーの書き込み・JSON・予約キーの問題を修正済み。サブプロセス警告の解消は MCP シミュレーションテストで確認済み。

## 仕様または前提を確認した項目

| 候補 | 確認結果 |
| --- | --- |
| 証跡マニフェストのパスの大文字小文字 | WSL で、綴りが異なる実ファイルを未掲載、マニフェストの指定ファイルを欠落として報告することを確認した。厳密な相対パス照合を維持した。大文字小文字を区別しないファイルシステムでの扱いは未検証。 |
| ライフサイクル診断の期限後の観測 | 模擬時計で、期限後の一致が失敗として扱われ、最後の観測値が失敗報告に残ることを確認した。期限の扱いを維持した。 |
| ライフサイクル診断での必須 CheckpointId | 現在の Python ラッパーは全操作で渡している。引数を操作ごとに変える互換性上の利点は確認できなかった。 |
| PageHeap の全体判定 | vmwp.exe を全体判定に使い、個別のプロセスの状態は targets に残ることを部分設定のモックで確認した。混在状態の判定を変えるには、既存のプロファイル定義と実機の適用条件の確認が必要。 |
| PageHeap だけを変更する場合の許可 | 現在の allow_reboot はラボ状態の変更を許すゲートでもある。許可なしで VM を再起動する挙動への変更は適用していない。 |
| Secure Boot 変更時の VM 状態 | 引数制約は確認済み。VM の状態による実機側の許容条件とエラー応答は未検証。 |

## 残った項目

| 領域 | 残っている候補 |
| --- | --- |
| 実機ランナー、実行セッション、復元 | spawn_runner の実機側の子プロセス回収、バッチのリモートコマンド生成、出力末尾と待機制御、通常のチェックポイント復元前の停止待ち。実機での脆弱性探索・再現を自動実行する経路は検証・改修の対象外。 |
| 探索時の文脈収集 | collect_fast のカーソル更新順、プロセス変化の検知、初回の差分処理。実機探索経路での動作と影響は未検証。 |
| ライブプローブ | 実行待ち時間、エラーの型と戻り値、コンパイル異常時やモジュール読み込み中断時の処理、直接実行ヘルパーの子プロセス・リソースとタイムアウト出力。入力検証以外の実行経路は未検証。 |
| ダンプ、記録、再現バンドル | パスの大小文字と同名ダンプ、転送エラー、対象 VM の選択、記録プロセスのタイムアウト、ケース選択、バンドルの収録範囲と破損データの扱い。実データを使った確認は行っていない。 |
| 探索時の判定・シード処理 | シグネチャレジストリの YAML 型、フレーム解析、型変換と重複判定、シード読み込み・変異とアーカイブ管理、最小化処理。自動探索・再現を改善する変更は対象外。 |
| 設計・性能 | backend / runner / MCP / CLI の処理分割、使われていない処理や import の整理、重複処理の統合、アーカイブの反復 I/O。再現を伴わない候補は今回の変更範囲から外した。 |
| 根拠が不足した領域 | runner / campaign / DB / config および MCP / CLI / maintenance の委任レビューは最終報告が残っていない。作業範囲の記録から追加の不具合を推定していない。 |

## 2026-12-31 追加監査・修正・検証

v3 設計の実装に対する敵対的レビューの残タスクとして、回帰テスト先行で以下を修正し、全体検証を実施した。

### 追加修正（テスト先行）

| 領域 | 不具合 | 回帰テスト |
| --- | --- | --- |
| `campaign.py` | `budget.wall_s`（秒）を `wall_min`（分）へ変換せず代入 | `test_wall_s_budget_converts_seconds_to_wall_min` |
| `mcp_server.py` | custom probe の `.ko` ファイル名をシェルへ直接埋め込み | `test_custom_probe_kmod_filename_shell_quoted` |
| `assets/l2/hvcall_fuzz.c` | ioctl 64-bit `fast_in1/fast_in2` の上位・下位ワード順が逆 | `test_hvcall_ioctl_hdr_64bit_word_order` |
| `bin/hvlab-l2run` + `vmbus_core_fuzz.c` | `write_shared_mem` の offset 無視、`mutate_and_resend` の未実装、`race_len` 検査漏れ、`gpadl_restore` の解放漏れ | `test_state_worker_write_offset_and_mutate`, `test_vmbus_core_write_shared_mem_uses_hdr_offset`, `test_vmbus_core_race_len_and_gpadl_restore_cleanup` |
| `session.py` | `hv_session_step(action="close")` が登録から削除されない | `test_session_close_action_removes_from_manager` |
| `oracle.py` | 文字列イベントIDのWER判定漏れ、非数値パラメータでの例外、非dictレジストリYAMLでの例外 | `test_wer_string_event_id_classified`, `test_classify_case_non_numeric_params_no_crash`, `test_registry_non_dict_yaml_returns_empty` |
| `sensitivity.py` / `maintenance.py` / `repro_bundle.py` / `backend.py` | 非dict JSON / status / None 値での例外、PowerShell単一引用符の未エスケープ、SimBackendの数値変換例外、CDB timeout引数 | `AuditRegressionTests` 各テスト |
| `assets/l2/netvsc_rndis.py` | IPv4/TCP の IP total length が12バイト不足 | `test_netvsc_tcp_ip_total_length` |
| `assets/l2/hvsocket.py` | `SO_VM_SOCKETS_BUFFER_SIZE` を誤った level（SOL_SOCKET）で設定 | `test_hvsocket_buf_size_uses_vsock_level` |
| `mutator.py` | `_ops` の sleep/thread 不正値で `TypeError` が漏れる | `test_validate_ops_invalid_sleep_threads_raise_valueerror` |

### ビルド・実機確認

- L2（`6.8.0-139-generic`、gcc 13.3.0）上で5モジュール（`hv_balloon_fuzz`, `hvcall_fuzz`, `synthvid_fuzz`, `unbound_vmbus_fuzz`, `vmbus_core_fuzz`）を再ビルドし、`.ko` を更新して `assets/l2/SHA256SUMS` を再計算（`sha256sum -c` 全件OK）。
- L2実機で `hvcall_fuzz.ko` をロードし、`/dev/hvlab_fuzz` 経由の ioctl で `fast_in1=0x5566778811223344` / `fast_in2=0xddeeff0099aabbcc` を確認、`/dev/hvlab_fuzz` の生成・削除と `vmbus_core_fuzz.ko` のロード/アンロードを確認。検証後は全モジュールをアンロードし一時ビルドディレクトリを削除。
- 付随して `mcphttp/client.go` のヘッダ `${ENV_VAR}` 展開エスケープ・CR/LF拒否、`db/finding_traffic.go` の `VerifyToolArtifactProof` 周辺（空パス・`.`パス・サブドメインの親ドメイン誤許可・存在しないfindingのUPDATE等）を ARTEX 側で修正し、Goテストを追加した（ARTEXのCHANGELOG参照）。

### 検証結果

- `hyperv-harness`: `unittest` **284 tests OK**、`mypy` 30ファイル成功、`ruff` 0件、`scripts/check_offline.py` rc=0、`assets/l2/sha256sum -c SHA256SUMS` rc=0。
- `ARTEX`: `go build ./mcphttp ./db ./agent` 成功、`go test ./mcphttp/...` 70 passed、ローカルPostgreSQLを起動した `go test ./db -count=1` が rc=0（99.559s）。`VerifyToolArtifactProof` 周辺のPostgreSQL必須テストもPASS。
- PowerShell: Windows PowerShell 5.1 のASTパーサーで全7スクリプトの構文エラー0件。`collect_fast.ps1` のカーソルリセット挙動を実機（L0 Windows PowerShell）で検証し、`PowerShellScriptTests` として自動テスト化（win-ps不在環境ではskip）。
- 未検証として残る範囲: 破壊的操作を含むPowerShellスクリプトの実機実行（`recover.ps1` 等）、L2以外のカーネル版での `.ko` ビルド。
