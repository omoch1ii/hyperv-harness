<div align="center">

# hyperv-harness

**External Hyper-V black-box testing harness, durable job queue, and MCP server (`hvlab-mcp`).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![MCP: stdio / Streamable HTTP](https://img.shields.io/badge/MCP-stdio%20%7C%20HTTP-6E56CF.svg)](#mcp-server-hvlab-mcp)
[![Surfaces: 12](https://img.shields.io/badge/surfaces-12%20(5%20.ko%20%2B%207%20py)-2EA44F.svg)](#supported-surfaces)
[![Offline Tests: 292](https://img.shields.io/badge/offline%20tests-292%20passing-brightgreen.svg)](#tests-no-lab-access)

<p>
  <a href="#mcp-server-hvlab-mcp">MCP Server</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#supported-surfaces">Surfaces</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#offline-evidence-audit">Evidence Audit</a> ·
  <a href="docs/README.md">Docs</a>
</p>

</div>

---

`hyperv-harness` drives a nested Hyper-V test lab (`hvlab-l1` Windows host + multi-guest fleet: `l2`, `l2-vtpm`, `l2-win`, plus Hyper-V Isolation Containers) through a serialized control plane, durable SQLite job queue, bounded JSON outputs, and an MCP server (`hvlab-mcp`).

It replaces ad-hoc SSH access, manual recovery, and shared-markdown coordination with deterministic simulation support (`HVLAB_BACKEND=sim`), per-guest concurrency locks, crash/wedge triage, and reproducible evidence bundles.

> **Scope & Safety Notice:** This toolkit is intended strictly for isolated, self-owned Hyper-V research labs and authorized security testing. It ships with a full simulation backend (`HVLAB_BACKEND=sim`) so you can run tests, explore MCP tool flows, and audit saved archives without touching any live hypervisor.

## Architecture

```mermaid
flowchart LR
    A["AI Agent / Operator"] -->|"MCP (stdio / HTTP)"| M["hvlab-mcp (13 tools)"]
    A -->|"CLI"| C["hvlabctl / hvlabmut"]
    M --> Q["Durable Job Queue (SQLite) & Per-Guest Locks"]
    C --> Q
    Q -->|"HVLAB_BACKEND=sim"| S["Simulation Backend (Offline Tests)"]
    Q -->|"HVLAB_BACKEND=ssh"| L1["L1 Hyper-V Host (hvlab-l1, PowerShell)"]
    L1 --> L2["L2 Guests (l2 / l2-vtpm / l2-win)"]
    L1 --> IC["Hyper-V Isolation Containers"]
    L1 --> D["Diagnostics (KDNET / cdb / ProcDump / TTD)"]
    L2 --> E["Evidence Store (jobs / runs / archives)"]
    D --> E
```

## Key Highlights

- **MCP Server (`hvlab-mcp`)**: Exposes **13 bounded, coarse-grained MCP tools** over `stdio` or `Streamable HTTP` (with Bearer token auth and fail-closed startup guards), eliminating direct SSH exposure for agents.
- **Persistent Sessions (v2)**:
  - `L2Session` (`hvlab-l2run --serve --fast-io`) stages modules/scripts once per job and reuses a live session across controls, batches, and archive replay.
  - `PythonCaseWorker` (`--py-worker`) keeps userspace Python surface scripts loaded in-process with timeout isolation (`HVLAB_PY_WORKER=0` to disable).
  - `L1PsSession` reuses one sentinel-framed PowerShell process on `hvlab-l1`, paired with delta `collect_fast.ps1` `RecordId` cursors (`HVLAB_L1_PERSISTENT_PS=0` to disable).
- **Multi-Guest Concurrency**: Shared host lock (`LOCK_SH` on `.state/hvlab.lock`) + exclusive per-guest lock (`LOCK_EX` on `.state/guest-<id>.lock`) lets independent guests run concurrently while serializing same-guest jobs and host-wide maintenance (`HVLAB_MULTI_GUEST=0` to disable).
- **Tiered Evidence Storage & Batched SQLite**: `storage: compact` streams routine non-novel negatives to `negatives.jsonl` while preserving full 5-file bundles for signals, novel cases, and errors; SQLite verdicts flush in batched transactions.
- **Soft-First Recovery**: `ps/recover.ps1` attempts fast `vm_only` restart when `vmms` is healthy before escalating to `vmms_restart` or checkpoint restore.
- **MSRC Complete Report Bundles & Offline Audit**: `hvlabctl export-repro` packages `BuildLabEx`, guest/KDNET/container metadata, TTD `.run` trace support, and a checklist; `python -m hyperv_harness.evidence` audits saved archives offline.

## Quick Start

### Install

Requires **Python 3.11+**.

```bash
git clone https://github.com/omoch1ii/hyperv-harness.git
cd hyperv-harness
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Offline Smoke Test (No Lab Required)

```bash
# Run offline lint, type checks, audit & simulated lifecycle tests
python scripts/check_offline.py

# Run the full offline unit test suite (uses HVLAB_BACKEND=sim)
HVLAB_BACKEND=sim python -m unittest discover -s tests -q

# Run simulated Hyper-V lifecycle regression
./bin/hvlabctl regression --sim
```

### Live Lab CLI Commands

```bash
H=./bin

$H/hvlabctl preflight --guest l2-vtpm          # fails closed if lab/guest is unhealthy
$H/hvlabctl lab-status --full                 # L1 host + all L2 VMs
$H/hvlabctl kd probe                          # live KDNET UDP probe
$H/hvlabctl containers smoke                  # Hyper-V isolation container check
$H/hvlabctl bench examples/vtpm-live-01.yaml --cases 100 --batch 25 --storage compact --guest l2-vtpm
$H/hvlabctl ensure checkpoint pre-synthvid-01
$H/hvlabctl submit examples/synthvid-valid-size-01.yaml
$H/hvlabctl status <JOB_ID>                   # <= 2KB JSON
$H/hvlabctl wait <JOB_ID> --timeout 60        # <= 2KB JSON
$H/hvlabctl batch-summary <JOB_ID>            # <= 2KB JSON
$H/hvlabctl inspect <JOB_ID> <CASE_ID> --max-bytes 8192
$H/hvlabctl go examples/synthvid-valid-size-01.yaml   # submit + wait + summary
$H/hvlabctl go --batch a.yaml b.yaml                  # multiple campaigns in one call
$H/hvlabctl go campaign.yaml --unattended             # submit only, read summary later
$H/hvlabctl inspect --latest-signal                   # newest new-signal bundle
$H/hvlabctl export-repro <JOB_ID> <CASE_ID> --out DIR # repro/report bundle
```

`go` exit codes: `0` done/`budget_stop`, `2` controls failed, `3` lab failure, `4` input error.
Runner heartbeat: `.state/heartbeat.json`. Interrupted runners resume from `progress.jsonl` via `hvlabctl jobs --resume`.

## MCP Server (`hvlab-mcp`)

`hvlab-mcp` exposes L0 / L1 / L2 (`l2`, `l2-vtpm`, `l2-win`) / Hyper-V Isolation Containers / diagnostics / campaigns / stateful L2 sessions as **13 bounded MCP tools**.

### Launch

```bash
# stdio transport (stdout is strictly reserved for JSON-RPC frames)
./bin/hvlab-mcp --transport stdio

# Offline simulation mode over stdio
HVLAB_BACKEND=sim ./bin/hvlab-mcp --transport stdio

# Streamable HTTP transport (Bearer token required for non-loopback)
export HVLAB_MCP_TOKEN="$(cat ~/.config/hvlab/mcp_token)"  # chmod 600
./bin/hvlab-mcp --transport http --host 127.0.0.1 --port 8765 --path /mcp
# For local loopback dev without auth only: add --allow-insecure-local
```

### Example MCP Client Configuration

```json
{
  "mcpServers": {
    "hvlab": {
      "command": "/path/to/hyperv-harness/bin/hvlab-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "HVLAB_BACKEND": "sim"
      }
    }
  }
}
```

### Available Tools (13)

| Tool | Category | Access | Description |
| --- | --- | --- | --- |
| `hv_get_lab_state` | Read | Read-only | L1 host state (build, RAM, disk, KDNET, containers, sensitivity), all L2 VMs, optional preflight, active jobs, and session pool stats. |
| `hv_get_jobs` | Read | Read-only | List active or recent jobs, optionally resuming interrupted jobs (`resume: true`). |
| `hv_get_artifact` | Read | Read-only | Read bounded summaries or sliced log streams (with optional `grep` and byte `offset`) from probes, cases, or the latest host signal. |
| `hv_wait_job` | Wait | Read-only | Long-poll a running job until completion or state change (prevents busy polling). |
| `hv_run_probe` | Mutate | Non-destructive | Run one ad-hoc probe (`cmd`, `script`, `c_exec`, `c_kmod`) on `l2`, `l2-vtpm`, `l2-win`, or an isolation container with L1 delta collection and artifact storage. |
| `hv_run_campaign` | Mutate | Non-destructive | Submit an exploration campaign (YAML path/template or inline object) and optionally wait up to `sync_wait_s`. |
| `hv_triage` | Mutate | Non-destructive | Triage a probe artifact or campaign case (optional L0 `cdb.exe` analysis with `HVLAB_SYMBOL_PATH`), or run budgeted minimization. |
| `hv_capture_diag` | Mutate | Non-destructive | Capture L0/L1 diagnostics: `kd_status`, `kd_probe`, `live_dump`, `ttd_status`, `ttd_capture`, `screen`, `collect`, or `containers_smoke`. |
| `hv_set_env` | Mutate | Destructive | Manage lab state under `lab_lock`: checkpoints, `ensure` (SecureBoot/MOK/sensitivity/checkpoint), `Set-LabMode`, `recover`, `cancel_job`, or `prune`. |
| `hv_export_repro` | Mutate | Non-destructive | Export a self-contained MSRC Complete Report repro bundle for a job case. |
| `hv_session_open` | Session | Non-destructive | Open a short-lived stateful L2 exploration session (default idle TTL 120s) for interactive multi-step protocol testing. |
| `hv_session_step` | Session | Non-destructive | Execute one action inside a stateful `hv_session` (open channel, handshake, GPADL, shared memory, send/inspect, mutate, teardown). |
| `hv_session_close` | Session | Destructive | Close a stateful `hv_session` and run guaranteed worker cleanup. |

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `HVLAB_HARNESS_HOME` | Repository root | State/output root for `.state/`, `jobs/`, `runs/`, and `archive/`. |
| `HVLAB_BACKEND` | `ssh` | Backend selector: `ssh` (live lab) or `sim` (deterministic offline simulation). |
| `HVLAB_LAB_ROOT` | `C:\HyperV-Lab` | Windows-side lab root directory. |
| `HVLAB_SYMBOL_PATH` | `srv*<HVLAB_LAB_ROOT>\symbols*https://msdl.microsoft.com/download/symbols` | Symbol path passed to `cdb.exe` / `kd.exe`. |
| `HVLAB_MCP_TOKEN` | Unset (or `~/.config/hvlab/mcp_token`, `0600`) | Bearer token for `--transport http`. |
| `HVLAB_SSH_CONFIG` | `~/.ssh/hvlab-config` | SSH config file for `HVLAB_BACKEND=ssh`. |
| `HVLAB_GUEST` | `l2` | Default guest target (`l2`, `l2-vtpm`, `l2-win`). |
| `HVLAB_STORAGE` | `full` | Default artifact storage mode (`full` or `compact`). |
| `HVLAB_KDNET_PORT` | `50000` | KDNET UDP port used by `kd status`/`probe`. |
| `HVLAB_KDNET_KEY` | `1.2.3.4` (placeholder) | KDNET session key for live debugging. |

See the [MCP server specification](docs/mcp-server-spec-2026-12-30.md) for interface details and [confirmed scope](docs/mcp-server-spec-2026-12-30.md#確認できた範囲).

## Supported Surfaces

All 12 surfaces are defined declaratively via `plugins/<name>.yaml`, `schemas/<name>.yaml`, and `corpus/<name>/`:

| Surface | Runner | Asset | Scope |
| --- | --- | --- | --- |
| `synthvid` | Kernel `.ko` | `assets/l2/synthvid_fuzz.ko` | Synthvid VSP message boundaries & valid-size fuzzing |
| `hvcall` | Kernel `.ko` | `assets/l2/hvcall_fuzz.ko` | Hyper-V hypercall input/nested/rep boundary probes |
| `vmbus_core` | Kernel `.ko` | `assets/l2/vmbus_core_fuzz.ko` | GPADL create/teardown/restore, ring indices, channel lifecycle |
| `balloon` | Kernel `.ko` | `assets/l2/hv_balloon_fuzz.ko` | Dynamic Memory (DM) VSP message boundaries |
| `vmbus_unbound` | Kernel `.ko` | `assets/l2/unbound_vmbus_fuzz.ko` | Unbound VMBus channels (`AVMA1`, `AVMA2`, `RDV`) |
| `storvsp` | Python | `assets/l2/storvsp.py` | Read-only `SG_IO` SCSI CDB boundary probes |
| `ic_services` | Python | `assets/l2/ic_services.py` | Integration Components (`hv_kvp` / `hv_vss`) open/write boundaries |
| `netvsc_rndis` | Python | `assets/l2/netvsc_rndis.py` | `hv_netvsc` capabilities, `AF_PACKET` Ethernet, gated NVSP ring |
| `hvsocket` | Python | `assets/l2/hvsocket.py` | `hv_sock` / `AF_VSOCK` (family 40) lifecycle & connect probes |
| `uefi_vtpm` | Python | `assets/l2/uefi_vtpm.py` | `efivarfs`, `/dev/efi_test` ioctls, capability-gated vTPM |
| `vpcivsp` | Python | `assets/l2/vpcivsp.py` | VPCI channel / PCI config probing (hardware-gated) |
| `vsmb_plan9` | Python | `assets/l2/vsmb_plan9.py` | 9p/vSMB/v9fs share introspection & read-only VFS ops (hardware-gated) |

See [docs/plugin-surfaces.md](docs/plugin-surfaces.md) for adding new surfaces.

## Measured Live Lab Benchmarks

Measured with `sensitivity: both` and `storage: compact` prior to lab decommissioning:

| Run | Guest / Surface | Cases (Batches) | Wall (s) | Overall `cases/min` | Exec `cases/min` | `controls` (s) | `finalize_archive` (s) | Sessions (`starts`/`reuses`) | `l1_fast` hits | Novelty (`new`/`archived`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | `l2` / `vmbus_unbound` (`.ko`) | 5 (1) | 4.758 | 63.05 | — | 0.370 | — | N/A | N/A | 0 / 0 |
| Baseline | `l2` / `synthvid` (`.ko`, 2 wedges) | 60 (3) | 254.800 | 14.13 | — | 12.241 | 65.211 | N/A | N/A | 1 / 0 |
| v2 | `l2-vtpm` / `uefi_vtpm` (Python) | 100 (4) | 4.801 | **1,249.74** | **31,607.86** | **0.125** | **0.023** | 1 / 5 | 4 / 4 | 40 / 6 |
| v2 | `l2` / `vmbus_unbound` (`.ko`) | 60 (3) | 9.021 | **399.07** | **1,020.25** | **0.330** | **0.071** | 1 / 4 | 3 / 3 | 5 / 1 |
| v2 | `l2` / `balloon` (`.ko`, `budget_stop`) | 20/60 (1) | 5.033 | 238.43 | **13,482.00** | 0.113 | 0.016 | 1 / 2 | 1 / 1 | 18 / 0 |
| Concurrent | `l2` + `l2-vtpm` simultaneously | 30 + 50 | 8.018 / 5.718 | 224.50 / 524.66 | 1,021.78 / 23,901.15 | — | — | 1/3 & 1/4 | 3/3 & 3/3 | 1/0 & 19/1 |

## Repository Layout

```text
bin/
  hvlabctl               Control plane CLI (submit/status/wait/inspect/preflight/ensure/recover/triage/bench)
  hvlab-mcp              MCP server (stdio / Streamable HTTP, 13 tools)
  hvlab-l2run            On-guest root batch runner (--serve / --fast-io / --py-worker)
  hvlabmut               Deterministic case generator (schema + seeds -> cases.jsonl)
  hvlaboracle            Thin wrapper for triage and summary
hyperv_harness/          Core Python package (backend/runner/oracle/mcp_server/session/probe/win_debug/evidence)
hyperv_harness/ps/       L1 PowerShell scripts (preflight/collect/collect_fast/recover/ensure_*)
assets/l2/               L2 kernel modules (*.{c,ko}), Python runners (*.py), and SHA256SUMS
plugins/                 Surface plugin manifests (12 surfaces)
schemas/                 Parameter schemas (12 surfaces)
corpus/                  Seed JSON corpora and positive/negative controls
examples/                Ready-to-run campaign YAMLs
skills/hyperv-blackbox/  Agent-facing usage contract (SKILL.md)
docs/                    Specifications, architecture notes, reviews, and audit guides
scripts/                 Offline checks and smoke/benchmark scripts
tests/                   Simulation-backed unit & integration tests (292 tests)
```

Runtime state (`.state/`, `jobs/`, `runs/`, `dumps/`, `archive/`) is created lazily and gitignored.

## Campaign YAML & Pipeline

```yaml
id: synthvid-valid-size-01
hypothesis: "H5 Synthvid VSP valid-size field boundary"
target: synthvid
guest: l2              # l2 | l2-vtpm | l2-win (default: l2)
storage: compact       # full (default) | compact
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation:
  mode: structured
  ops: [int_edge, int_arith, len_consistency, type_enum, bitflip, interesting_const, havoc]
  seed: 1337
cases: 2000
batch: 200
per_case_timeout_s: 3
checkpoint: pre-campaign-synthvid-01
oracle: {known_signatures: [synthvid-wedge-msg0-size8], collect_dumps: true}
recovery:
  on_wedge: vmms_restart_resume
  on_known_signature: classify_and_continue
  on_bugcheck: collect_then_restore
```

**Execution pipeline:**
1. Acquire `guest_lock(guest_id)` (shared host lock + exclusive per-guest lock), generate/stream `cases.jsonl`, and write `manifest.json` with asset hashes.
2. Run `preflight` (fail closed if L1/L2 health, SecureBoot, vTPM, or clock checks fail).
3. Ensure checkpoint and verify measured sensitivity state (`none`, `pageheap`, `verifier`, or `both`).
4. Open persistent `L1PsSession` / `L2Session`, run mandatory `controls`, and capture the L1 baseline.
5. Stream batches over the live session; clean batches use `collect_fast.ps1` (`RecordId` cursors), escalating to full `collect()` when dirty.
6. On signal (`host_bugcheck`, `host_wedge`, `vmwp_crash`), collect L1 evidence, execute soft-first recovery (or checkpoint restore), re-baseline, and continue.
7. Replay archive candidates on the warm session (`finalize_archive`), then write bounded `batch-summary.jsonl`, `summary.json`, and `timings.jsonl`.

Verdicts: `host_bugcheck`, `host_wedge`, `vmwp_crash`, `guest_crash`, `negative`, `inconclusive`.

## Recovery Commands

```bash
hvlabctl collect [--since ISO] [--out DIR] [--copy-dumps]
hvlabctl recover --reason wedge|bugcheck|vmwp_crash [--checkpoint NAME] [--no-collect]
hvlabctl ensure secureboot-off|secureboot-on|mok|<checkpoint-name>
hvlabctl checkpoint save|restore <name>
hvlabctl triage <case_dir> [--max-bytes N] [--run-cdb]
hvlabctl validate-signatures [PATH]
hvlabctl prune --dry-run --full
hvlabctl lock run -- <cmd>        # debug-only serialized maintenance
```

## Offline Evidence Audit

Run from the repository root with Python 3.11 or newer:

```sh
python -m hyperv_harness.evidence /path/to/saved-archive
python -m hyperv_harness.evidence /path/to/saved-archive --full
python -B -m hyperv_harness.evidence /path/to/saved-job --job-report
```

- The default JSON summary fits in 2,048 UTF-8 bytes; `--full` exposes hashes, source locations, and validation diagnostics.
- `--job-report` prints a read-only JSON report grouped by verified job ID, case index, and attempt ID (`attempts`, `unconfirmed_evidence`, and `host_timeline` with JSON Pointers).
- See [evidence audit design](docs/artex-evidence-design.md#cliとマニフェスト) and [local audit review](docs/audit-review.md).

## Hyper-V lifecycle regression

See the [pre-use review](docs/pre-use-review-2026-12-30.md) for offline verification results and outstanding live acceptance checks.

```sh
bin/hvlabctl regression --sim
```

The standalone suite checks an initially stopped VM, starts it (`Running`), performs a graceful shutdown (`Off`), restores the selected checkpoint, verifies `Running` and TCP reachability to the configured guest endpoint, and verifies cleanup (`Off`).

For a live regression on Windows Python with the Hyper-V PowerShell module (using a dedicated stopped test VM; execution policy must permit `hyperv_regression.ps1`):

```powershell
python -m hyperv_harness.regression --backend hyperv --computer-name HOST --vm-id VM_GUID --checkpoint-id CHECKPOINT_GUID --guest-ip GUEST_IP --guest-port PORT
```

Exit codes: `0` all checks passed, `1` check failed, `2` invalid CLI options.

```sh
python -B -m unittest discover -s tests -p test_hyperv_regression.py -v
```

## Tests (no lab access)

All unit and integration tests run offline using `HVLAB_BACKEND=sim` and a temporary `HVLAB_HARNESS_HOME`:

```bash
.venv/bin/python scripts/check_offline.py
HVLAB_BACKEND=sim python3 -m unittest discover -s tests -v
```

<details>
<summary><b>Design Notes: Slices 2, 3 &amp; 4 (ops sequences, sensitivity A/B, signature v1, plugins)</b></summary>

### Slice 2: ops sequences, race kind, novelty archive

- Ops sequence cases carry `params._ops`: a list of `{op: open|send|close|rescind|sleep|thread, resource, params, ms, threads}`. Resource types must be declared in the schema (`resources:`).
- `kind: race` with `race: {repeats: N}` attempts each case `N` times and reports `attempts`/`successes`/`repro_rate` in the summary.
- Novelty archive (`archive/<target>/`, cap default `200`) keys strictly on discrete signals (rc, verdict, signature, status fields), never timing. Non-signal new keys are replayed once at job finalize and quarantined if non-recurring.

### Slice 3: sensitivity ensure, signature v1, triage, minimization

- Sensitivity profiles are exclusive: `none`, `pageheap`, `verifier`, or `both` (explicitly matching both-on without toggling). Changing Verifier/PageHeap requires explicit opt-in (`sensitivity_allow_reboot: true` or `--allow-reboot`).
- `hvlabctl ab-template <campaign.yaml> --cases 500 --out-dir examples/ab` generates matched A/B campaigns (`docs/sensitivity-ab.md`).
- Signature v1 (`sigv1-<hash>`) hashes `kind|module+offset|top3frames|host_impact` alongside human-readable legacy names in `signatures.yaml`.
- `hvlabctl minimize <job> <case> --max-trials 20 --wall-min 10` shrinks new host signals within a trial/wall-time budget and writes `minimize.json`.

### Slice 4: surface plugins

- Each surface is defined by `plugins/<name>.yaml` declaring module/runner, schema, corpus, controls (`positive`/`negative`/`probe_field`), cleanup, resources, and optional L2 hints.
- Built-in `.ko` modules (`synthvid`, `hvcall`, `vmbus_core`, `balloon`, `vmbus_unbound`) and Python userspace runners (`netvsc_rndis`, `storvsp`, `ic_services`, `hvsocket`, `uefi_vtpm`, `vpcivsp`, `vsmb_plan9`) share the same manifest contract.
- Hardware-gated probes fail closed with explicit errors when the device/channel is absent; `SimBackend` controls still run.

</details>

## Documentation

- [Documentation index](docs/README.md) — specs, architecture notes, plans, reviews, and acceptance records
- [Local development](docs/development.md) — offline checks for evidence archives and lifecycle diagnostics
- [MCP server specification](docs/mcp-server-spec-2026-12-30.md) — tool contracts, security model, and confirmed scope
- [v2 Architecture](docs/harness-v2-architecture-2026-12-30.md) — persistent sessions and concurrency redesign
- [Plugin surfaces](docs/plugin-surfaces.md) — how to add a new surface plugin
- [Sensitivity A/B guide](docs/sensitivity-ab.md) — comparing `none` / `pageheap` / `verifier`
- [Changelog](CHANGELOG.md) — release history

## Disclaimer

This repository is provided for educational and authorized security research in isolated lab environments. Only run tests against systems and hypervisors you own or have explicit written permission to test.

## License

Released under the [MIT License](LICENSE).
