---
name: hyperv-blackbox
description: Run Hyper-V L2-to-L1 black-box experiments through the external hvlabctl job queue instead of direct SSH or shared-markdown coordination. Use when planning, submitting, monitoring, or triaging Hyper-V lab campaigns.
---

# Hyper-V Black-Box Harness (ARTEX integration)

The lab is controlled only through `./bin/hvlabctl`
(or the `hvlab` MCP server `bin/hvlab-mcp` when connected).
The harness owns SSH, multi-guest targeting (`--guest l2|l2-vtpm|l2-win`,
campaign `guest:`), SecureBoot/MOK/checkpoint state, per-guest concurrent
execution (`guest_lock`), recovery, and raw evidence. Do not drive the lab
from worker Bash/SSH.

> **When `hvlab` MCP is connected**: prefer the 10 `hv_*` MCP tools over CLI
> invocations — especially **`hv_run_probe`** for ad-hoc 1-shot checks on
> `l2`, `l2-vtpm`, `l2-win`, or `container:nanoserver|servercore` (with
> automatic L1 delta collection, artifact storage, and recovery) instead of
> SSH. See `docs/mcp-server-spec-2026-12-30.md`.

## Hard rules

1. **No direct lab access from the worker.** Do not call `ssh`, `scp`, `ssh hvlab-l1`,
   `ssh hvlab-l2`, `powershell`, `Restore-VMCheckpoint`, or `Stop-Process vmms`.
   Only the detached harness runner does that. Debug-only maintenance is
   `hvlabctl lock run -- <cmd>` and requires explicit justification.
2. **No shared-markdown coordination.** Never write or read time-slot windows
   ("SecureBoot Off window", "waiting for worker X", "shared memo says") in
   intents, facts, or scripts. Use `hvlabctl go <campaign.yaml>` for a full round, `hvlabctl status <job_id>` and `jobs --active`.
3. **One campaign = one hypothesis = one short intent.** The intent is a
   hypothesis plus a campaign ID. Do not put SSH procedure, checkpoint names,
   recovery steps, or secure-boot instructions in the intent; those belong to
   `hvlabctl` and the campaign YAML.
4. **Submit, do not run synchronously.** `hvlabctl submit campaign.yaml` returns
   a `job_id` immediately. The runner is detached from the worker; 401/429,
   planner goal-met, worker restart, or tool timeout must not kill the job.
5. **Keep stdout bounded.** `submit`, `status`, `wait`, `jobs`, and
   `batch-summary` return <= 2 KB JSON. Never `cat` raw dmesg, event JSON,
   dumps, disassembly, or hexdumps into context. Use `inspect <job> <case>
   --max-bytes N` only for a new signal.
6. **One `record_fact` per campaign, not per case and not per re-dispatch.**
   Include `job_id`/campaign_id, executed cases, seed/range, artifact path,
   verdict counts, new signals (or none), and SHA-256 of the artifact/summary.
   Job state stays in `hvlabctl`; do not add re-dispatch intents for provider
   outages (401/429) or planner restarts.

## Workflow

```bash
H=./bin

# 0. Fail closed if the lab/guest is not healthy (vmms/VM/SSH/build/secureboot/vTPM/time).
$H/hvlabctl preflight --guest l2          # or l2-vtpm / l2-win
$H/hvlabctl lab-status --full             # L1 host + all L2 VMs
$H/hvlabctl kd probe                      # live KDNET UDP 50000 probe (no UAC)
$H/hvlabctl containers smoke              # Hyper-V isolation container check

# 1. Run one idempotent precondition if the campaign needs it.
$H/hvlabctl ensure secureboot-off        # or secureboot-on / mok / <checkpoint>
$H/hvlabctl ensure pre-synthvid-01       # creates Standard checkpoint if absent

# 2. Submit or benchmark the campaign (independent guests run concurrently via guest_lock).
$H/hvlabctl submit examples/synthvid-valid-size-01.yaml
$H/hvlabctl bench examples/vtpm-live-01.yaml --cases 100 --batch 25 --storage compact --guest l2-vtpm

# 3. Poll without blocking for long; compact JSON only.
$H/hvlabctl status <JOB_ID>
$H/hvlabctl wait <JOB_ID> --timeout 60
$H/hvlabctl jobs --active

# 4. If the runner was killed or worker restarted: resume from progress, never resubmit.
$H/hvlabctl jobs --resume

# 5. Read the bounded summary; only inspect new signals (works for full & compact storage).
$H/hvlabctl batch-summary <JOB_ID>
$H/hvlabctl inspect <JOB_ID> <CASE_ID> --max-bytes 8192
$H/hvlabctl triage <CASE_DIR> --run-cdb  # falls back to L0 cdb.exe via win-ps on WSL

# 6. On-demand diagnostics & MSRC Complete Report bundle.
$H/hvlabctl live-dump --process vmwp --out DIR
$H/hvlabctl ttd capture --process vmwp --duration 10 --out DIR
$H/hvlabctl export-repro <JOB_ID> <CASE_ID> --out /path/to/bundle
```

- If `preflight` returns non-zero, stop and report the failing check. Do not
  manually repair the lab or write a recovery intent.
- If a job failed, read `status` and `jobs --results`; do not create a duplicate
  campaign for the same hypothesis. Only `jobs --resume` resumes queued/running
  jobs.
- A known Synthvid wedge (`signature=synthvid-wedge-msg0-size8`, msg_type=0,
  declared_size=8, wire_len=16) is classified and auto-recovered by the runner.
  It is not a new finding. Do not spend tokens re-triaging it.
- Guest kernel panics (`guest_crash`) are out of MSRC host scope; record and move on.
- New host signal (`host_bugcheck`, `host_wedge` with an unknown signature,
  `vmwp_crash`) -> one triage intent only, citing `inspect` verdict and dump
  path. Do not claim a finding from static analysis alone.

## Surfaces

Use `plugin: <name>` + `target: <name>` to select a surface; controls,
schema and seeds auto-fill from `plugins/<name>.yaml`:
- `synthvid` (valid-size VSP wedge), `hvcall` (hypercall boundary)
- `vmbus_core` (GPADL / ring lifecycle), `balloon` (Dynamic Memory DM messages)
- `vmbus_unbound` (unbound AVMA1/AVMA2/RDV channels)
- `netvsc_rndis` (AF_PACKET Ethernet / capability-gated NVSP ring)
- `storvsp` (read-only SG_IO SCSI CDB boundary), `ic_services` (KVP/VSS)
- `hvsocket` (hv_sock / AF_VSOCK family 40 lifecycle)
- `uefi_vtpm` (efivarfs / efi_test / capability-gated vTPM)
- `vpcivsp` (VPCI channel/PCI config; hardware-gated)
- `vsmb_plan9` (9p/vSMB mount; hardware-gated)

See `examples/*-01.yaml`
and `docs/plugin-surfaces.md` to add a surface.

## Campaign YAML

See `examples/synthvid-valid-size-01.yaml`:

```yaml
id: synthvid-valid-size-01
hypothesis: "H5 Synthvid valid-size field"
target: synthvid
guest: l2              # l2 | l2-vtpm | l2-win (default: l2)
storage: compact       # full (default) | compact (negatives.jsonl for clean negatives)
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {mode: structured, ops: [int_edge, int_arith, len_consistency, type_enum, bitflip, interesting_const, havoc], seed: 1337}
cases: 2000
batch: 200
per_case_timeout_s: 3
checkpoint: pre-campaign-synthvid-01
oracle: {known_signatures: [synthvid-wedge-msg0-size8], collect_dumps: true}
recovery: {on_wedge: vmms_restart_resume, on_known_signature: classify_and_continue, on_bugcheck: collect_then_restore}
```

## Fact template (one per completed campaign)

```
campaign_id: <id>, job_id: <job-id>
hypothesis: <one line>
scope: target=<target>, cases=<done>/<total>, seed=<seed>, batch=<batch>
result: negative | signals=<n> | known_signals=<n> | recoveries=<n>
new_signals: <signature> case=<case_id> verdict=<verdict> path=<artifact path> (or none)
artifacts: jobs/<job>/batch-summary.jsonl, jobs/<job>/manifest.json,
           runs/<campaign>/<case_sha>/verdict.json
sha256: <sha256 of batch-summary.jsonl or manifest.json>
notes: <known wedge auto-recovered / guest crash / etc.>
```

## Priorities (do not exhaust turns on background items)

- P0: Synthvid valid-size (`#649`), Hypercall (`#663`).
- P1: VMBus core (`#670/#629`), unbound channels (`#652`), hv_balloon (`#660`),
  UEFI/IC (`#656/#661/#630`), storvsp parallel SG_IO (`#641`).
- P2: hvsocket (`#651`), KVP (`#640`), patch-diff variants, isolation containers (`#657`).
- Background / do not block the queue: MOK/SecureBoot (`#655`), white-box
  continuation (`#650`), wedge duration (`#638`), vTPM (`#631`), report (`#665`).

Before marking a goal done, run `hvlabctl jobs --active` and leave a clear
handoff if a detached job is still running.
