# Hyper-V Harness v2 Architecture & Multi-Guest Upgrade (2026-12-30)

This document summarizes the 2026-12-30 upgrades to `hyperv-harness`
matching the upgraded `HVLAB_LAB_ROOT` environment and redesigning the test
runner for high throughput and higher exploration efficiency.

## 1. Multi-Guest & Upgraded Lab Integration

- **Guests (`config.py`, `campaign.py`, `backend.py`, `ps/*.ps1`)**:
  - `l2`: `HVLab-L2` (Ubuntu 24.04.5, `SecureBoot Off`, default)
  - `l2-vtpm`: `HVLab-L2-vTPM` (Ubuntu 24.04.5, `SecureBoot On`, `/dev/tpm0`, Dynamic Memory)
  - `l2-win`: `HVLab-L2-Win` (Windows Server 2025 Server Core, `SecureBoot On`, vTPM, Dynamic Memory)
- **Sensitivity (`sensitivity.py`)**: 8 Driver Verifier targets (`vmswitch.sys`, `storvsp.sys`, `vmbus.sys`, `vmbusr.sys`, `HyperVideo.sys`, `vid.sys`, `vpcivsp.sys`, `hvsocket.sys`) and 3 PageHeap targets (`vmwp.exe`, `vmms.exe`, `vmcompute.exe`).
- **Diagnostics & WinDbg (`win_debug.py`, `cli.py`, `repro_bundle.py`)**:
  - Added `lab-status`, `kd {status,probe}`, `containers {status,smoke}`, `live-dump`, `ttd {status,capture}`, and WSL `triage --run-cdb` fallback via L0 `cdb.exe`.
  - Live lifecycle regression acceptance archived in `docs/live-regression-acceptance-2026-12-30.json` (`6/6 passed`).
  - Added example campaigns: `examples/vtpm-live-01.yaml`, `examples/balloon-dynmem-01.yaml`.

## 2. v2 High-Efficiency Architecture Pillars

1. **Persistent L2 runner (`bin/hvlab-l2run --serve --fast-io`)**:
   - `L2Session` stages `hvlab-l2run`, module/script, and `plugin.json` once per job and keeps one session alive across `controls`, all exploration batches, and archive replay.
   - `--fast-io` skips per-case `dmesg.txt`/`result.json` writes and per-case `os.fsync()` for clean `rc=0` cases (still syncing on errors, timeouts, every 50 cases, and batch boundaries).
2. **Persistent Python surface worker (`bin/hvlab-l2run --py-worker`)**:
   - `PythonCaseWorker` keeps userspace Python surface scripts loaded in-process across cases with `selectors`-based timeout isolation, eliminating per-case Python interpreter spawn overhead.
3. **Persistent L1 PowerShell & delta collection (`backend.py`, `ps/collect_fast.ps1`)**:
   - `L1PsSession` keeps one sentinel-framed PowerShell session open to `hvlab-l1`.
   - `collect_fast.ps1` checks per-log `RecordId` cursors, `vmms`/`vmwp`/`vmcompute` PIDs, and dump counts, escalating to full `collect.ps1` only when dirty.
4. **Soft-first wedge recovery (`ps/recover.ps1`)**:
   - Attempts `vm_only` restart when `vmms` is running and responding before falling back to `vmms_restart`, avoiding unnecessary disruption to sibling L2 VMs.
5. **Tiered storage & batched SQLite (`db.py`, `campaign.py`, `runner.py`)**:
   - `BatchIOBuffer` buffers progress JSONL and flushes SQLite verdicts in single transactions via `db.record_verdicts_batch()`.
   - `storage: compact` writes routine non-novel negatives to `runs/<campaign>/<job_id>/negatives.jsonl` while preserving full 5-file directories for signals, novel keys, and error/inconclusive cases (`hvlabctl inspect` reads both). Default remains `full` for backward compatibility.
6. **Exploration engine v2 (`archive.py`, `mutator.py`, `adaptive.py`)**:
   - Expanded discrete `novelty_key()` covering all 12 surfaces, bucketed counts/lengths, and normalized dmesg warning tags (timing-free). Added `Archive.record_yield()`.
   - New active-field-aware mutators: `bitflip`, `interesting_const`, `havoc`, plus `exclude_sigs` and `havoc_prob`.
   - `AdaptiveExplorer` v2: archive warm-start seeds, rarity-weighted energy scheduling, accurate per-selection `uses` accounting, plateau detection with `havoc` escalation, known-wedge suppression, and streaming O(batch) `cases.jsonl` appends.
7. **Multi-guest concurrency (`runner.py`, `db.py`)**:
   - Added `jobs.guest` column with automatic legacy DB migration and per-guest dispatch helpers (`next_runnable_queued_jobs()`).
   - `guest_lock(guest_id)` takes `LOCK_SH` on `.state/hvlab.lock` and `LOCK_EX` on `.state/guest-<id>.lock`, allowing independent guests to run in parallel while serializing same-guest jobs and blocking on host-wide `lab_lock()`.

## 3. Environment Toggle Reference

| Env Var | Default | Purpose |
| --- | --- | --- |
| `HVLAB_L2_PERSISTENT` | `1` | Set `0` to disable `L2Session` (`--serve`) and fall back to per-batch tar |
| `HVLAB_PY_WORKER` | `1` | Set `0` to disable `PythonCaseWorker` (`--py-worker`) |
| `HVLAB_L1_PERSISTENT_PS` | `1` | Set `0` to disable `L1PsSession` |
| `HVLAB_MULTI_GUEST` | `1` | Set `0` to force strict global single-job serialization |
| `HVLAB_STORAGE` | `full` | Default campaign storage mode (`full` or `compact`) |

## 4. Measured Live Lab Benchmarks (`sensitivity: both`, `storage: compact`)

| Run | Guest / Surface | Cases (Batches) | Wall (s) | Overall `cases/min` | Exec `cases/min` | `controls` (s) | `finalize_archive` (s) | Sessions (`starts`/`reuses`) | `l1_fast` hits | Novelty (`new`/`archived`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (`12c3c0`) | `l2` / `vmbus_unbound` (`.ko`) | 5 (1) | 4.758 | 63.05 | — | 0.370 | — | N/A | N/A | 0 / 0 |
| Baseline (`77a849`) | `l2` / `synthvid` (`.ko`, 2 wedges) | 60 (3) | 254.800 | 14.13 | — | 12.241 | 65.211 | N/A | N/A | 1 / 0 |
| v2 (`2d88cf`) | `l2-vtpm` / `uefi_vtpm` (Python) | 100 (4) | 4.801 | **1,249.74** | **31,607.86** | 0.125 | 0.023 | 1 / 5 | 4 / 4 | 40 / 6 |
| v2 (`a24c22`) | `l2` / `vmbus_unbound` (`.ko`) | 60 (3) | 9.021 | **399.07** | **1,020.25** | 0.330 | 0.071 | 1 / 4 | 3 / 3 | 5 / 1 |
| v2 (`cbaa0e`) | `l2` / `balloon` (`.ko`, `budget_stop`) | 20/60 (1) | 5.033 | 238.43 | **13,482.00** | 0.113 | 0.016 | 1 / 2 | 1 / 1 | 18 / 0 |
| Concurrent (`f580e1` + `ba384d`) | `l2` + `l2-vtpm` | 30 + 50 | 8.018 / 5.718 | 224.50 / 524.66 | 1,021.78 / 23,901.15 | — | — | 1/3 & 1/4 | 3/3 & 3/3 | 1/0 & 19/1 |

Concurrent execution overlap confirmed: `l2` (`09:12:53.349Z–09:13:01.367Z`) and `l2-vtpm` (`09:12:53.355Z–09:12:59.073Z`).

## 5. Known Notes

- Single-shot `hvcall` benchmark (`job-20261230T091041Z-d2d07c`) stopped at `controls_failed` (`L2 session closed unexpectedly`, no remote job directory on `l2`). Subsequent `vmbus_unbound` and concurrent tests passed cleanly.
- Test coverage: `tests/test_env_upgrade.py` and `tests/test_harness_v2_perf.py` bring the suite to **187 tests OK**.
