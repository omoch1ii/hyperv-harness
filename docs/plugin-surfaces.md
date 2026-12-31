# 面プラグインの追加手順（Slice 4）

新しい対象面は、ハーネス本体を変更せずに manifest で追加する。

## 手順

1. L2 モジュールを用意する。既存面と同じ形にする: module parameter で
   ケース入力を受け、`trigger` parameter への書き込みで実行し、状態は
   読み取り専用 parameter で返す。ソースは `assets/l2/<name>_fuzz.c`、
   ビルド済み `.ko` も同じ場所に置き、`assets/l2/SHA256SUMS` を更新する。
2. スキーマ `schemas/<name>.yaml` を書く。`target`、`defaults`、`fields`、
   `mutation_ops`、`resources` を宣言する。存在しないデバイス・チャネル・
   GPADL への参照は標準シード種別として含める。
3. コーパス `corpus/<name>/` に正常系シードを置く。陰性対照は
   `corpus/<name>/controls/negative.json` に置く（モジュールが拒否する
   入力。uint parameter への負値や未知 op など）。
4. manifest `plugins/<name>.yaml` を書く。

   ```yaml
   name: vmbus_core
   module: assets/l2/vmbus_core_fuzz.ko
   module_name: vmbus_core_fuzz
   schema: schemas/vmbus_core.yaml
   corpus: corpus/vmbus_core
   controls:
     positive: corpus/vmbus_core/0001_open.json
     negative: corpus/vmbus_core/controls/negative.json
     probe_field: op
   cleanup: channel_close
   resources: [channel, gpadl, ring]
   l2:
     unbind_driver: hyperv_drm   # insmod 前に unbind するドライバ（任意）
     insmod_params: []           # insmod 追加引数（任意）
     settle_s: 0.5               # insmod 後の待ち（任意）
     opened_param: opened        # 1 でなければ setup 失敗（任意）
     cleanup_trigger_op: 2       # cleanup で opened が 0 の時、再 open に使う trigger_op（任意）
     cleanup_each_case: true     # 各ケース後に schema 既定値へ reset する（任意）
     post_case_settle_s: 0.05    # ケース間の待ち秒（任意）
     status_keys: [opened, last_ret]  # ケースごとに読み戻す parameter
   ```

5. campaign YAML に `plugin: <name>` と `target: <name>` を書く。
   grammar、seeds、controls は manifest から補完される。明示した
   campaign 側の値が優先される。
6. 陽性対照を確認する。`hvlabctl go <campaign.yaml>` の controls が
   positive/negative/probe とも pass すれば、その面は campaign の
   target として使える。検証条件はこの3点だけであり、面の妥当性判断は
   エージェントに残る。

## Python ランナー（`l2.runner: python`）

カーネルモジュールを積めない面は、`assets/l2/<name>.py` を
`l2.runner: python` 付き manifest で登録する。

- `probe` サブコマンド: setup 時に実行され、`{"ok": true, "status": {"opened": "1", ...}}`
  を stdout に 1 行出力して exit 0 で成功。利用不可の場合は `ok: false` と明確な
  エラーを返し exit 非 0 とする。
- ケース実行: stdin に JSON params を渡し、stdout に JSON 結果（`ok`, `status`,
  `error`）を 1 行出力する。受理/実行は exit 0、拒否・不正入力は exit 22。
- 陰性対照は `_expect_reject` か、schema に無い `op`/`command` 等の不正値で拒否する。
- `status_keys` は status JSON のキー。manifest の `l2.opened_param` は probe の
  status で `1`/`"1"` を確認する。

実装済み Python 面: `storvsp`, `ic_services`, `netvsc_rndis`, `hvsocket`,
`uefi_vtpm`, `vpcivsp`, `vsmb_plan9`。vPCI/vSMB/vTPM/uio などハードウェア
依存の操作は capability 検出で fail closed する。

## .ko のビルド（L2 カーネル 6.8.0-139-generic 固定）

L2（`6.8.0-139-generic`）に `make` と `gcc`（13.3.0）およびカーネルヘッダがある場合は、L2 上の一時ディレクトリで直接ビルドできる（2026-12-31 確認）。コンパイラが無い環境では WSL へヘッダをコピーしてビルドする。

```sh
# L2 上でビルドする例（変更対象の .c/.h と Makefile を一時ディレクトリへ配置）
ssh hvlab-l2 'rm -rf /tmp/hvlab-ko-build && mkdir -p /tmp/hvlab-ko-build'
tar czf - -C assets/l2 hv_balloon_fuzz.c hvcall_fuzz.c synthvid_fuzz.c \
  unbound_vmbus_fuzz.c vmbus_core_fuzz.c hvlab_fuzz_dev.h hvlab_fuzz_ioctl.h \
  | ssh hvlab-l2 'tar xzf - -C /tmp/hvlab-ko-build'
ssh hvlab-l2 'cd /tmp/hvlab-ko-build && printf "obj-m += hv_balloon_fuzz.o\nobj-m += hvcall_fuzz.o\nobj-m += synthvid_fuzz.o\nobj-m += unbound_vmbus_fuzz.o\nobj-m += vmbus_core_fuzz.o\n" > Makefile && make -C /usr/src/linux-headers-6.8.0-139-generic M=/tmp/hvlab-ko-build modules'
ssh hvlab-l2 'tar czf - -C /tmp/hvlab-ko-build hv_balloon_fuzz.ko hvcall_fuzz.ko synthvid_fuzz.ko unbound_vmbus_fuzz.ko vmbus_core_fuzz.ko' | tar xzf - -C assets/l2
sha256sum assets/l2/*.ko
```

WSL へヘッダをコピーする場合は `ssh hvlab-l2 tar czf - -C /usr/src linux-headers-6.8.0-139-generic linux-headers-6.8.0-139 | tar xzf - -C /tmp/hvheaders` の後、`make -C /tmp/hvheaders/linux-headers-6.8.0-139-generic M=$PWD/assets/l2 modules` を実行する。いずれの場合も変更した `.c`/`.h`/`.ko` のハッシュを `assets/l2/SHA256SUMS` へ反映し、`cd assets/l2 && sha256sum -c SHA256SUMS` で検証する。モジュールは未署名であり、SecureBoot 有効時は L2 が拒否する。
