# Sensitivity A/B procedure (Slice 3, not yet run)

Goal: same corpus/seed under none / pageheap / verifier, compare
cases/min, signal count, and sensitivity-off repro rate before any
default is chosen. Default scale: 500 cases x 3 profiles.

## Preconditions

- Lab preflight all ok, VM Running.
- Current measured state (2026-12-29): both PageHeap (vmwp) and
  Verifier Special Pool (5 drivers) are ON, i.e. profile `both`.
  The first A/B campaign (none) will therefore toggle both off and
  reboot L1. Expect the lab to be unavailable during each toggle.
- No other campaign running; the harness lock serializes jobs, but
  a reboot also drops any manual L1/L2 session.

## Procedure

1. `bin/hvlabctl ensure sensitivity-status` — record actual state.
2. `bin/hvlabctl ab-template examples/synthvid-valid-size-01.yaml
   --cases 500 --out-dir examples/ab`
3. `bin/hvlabctl go --batch examples/ab/*.yaml --wait 300`
   (repeat `wait`/`status` until all three finish; go returns state
   after the wait budget instead of blocking).
   Each campaign carries `sensitivity_allow_reboot: true`, so the
   runner toggles and reboots between profiles by itself. Order is
   none, pageheap, verifier as generated; the lab ends in the
   verifier profile. To restore the pre-A/B both-on state afterwards
   there is no single profile; re-enable PageHeap manually or accept
   verifier-only and record it.
4. Compare the three jobs with `ab-compare`:

   ```bash
   bin/hvlabctl ab-compare <job_none> <job_pageheap> <job_verifier>
   ```

   Each argument accepts either a job ID (resolved under `jobs/<job_id>/`)
   or a direct path to a job directory. The command outputs comparison JSON
   containing per-profile `cases_done`, `cases_per_min`, `new_signals`,
   `inconclusive_ratio`, `none_repro_rate`, and `deltas` (`pageheap_vs_none`,
   `verifier_vs_none`), plus `checks` verifying target/seed alignment.
   Sensitivity-on signals get sensitivity-off repro jobs automatically;
   those jobs toggle back to `none` (another reboot) and must finish
   before reading `none_repro_rate` as final. Note repro jobs queue behind
   the batch via the lock and can interleave profile toggles; check
   `actual_sensitivity` in each profile entry before comparing.

## Per-surface Driver Verifier targets (`verifier_drivers`)

By default, the `verifier` profile enables Driver Verifier Special Pool
(`verifier /flags 0x1 /driver ...`) on the fallback list in
`hyperv_harness/sensitivity.py` (`VERIFIER_DRIVERS`: `vmswitch.sys`,
`storvsp.sys`, `vmbus.sys`, `HyperVideo.sys`, `vpcivsp.sys`).

To scope Driver Verifier to the specific host drivers relevant to a
surface, add an optional `verifier_drivers` list to `plugins/<name>.yaml`:

```yaml
name: netvsc_rndis
verifier_drivers:
  - vmswitch.sys
  - vmbus.sys
```

`resolve_verifier_drivers(plugin)` (used by `assess(...)` and
`ps_sensitivity_apply(...)`) resolves drivers in this order:
1. Explicit `drivers`/`verifier_drivers` argument, if provided.
2. `verifier_drivers` from a passed plugin manifest dict.
3. `verifier_drivers` from `plugins/<name>.yaml` when a plugin name is given.
4. Fallback to `VERIFIER_DRIVERS` when absent or empty.

## Time estimate (from measured numbers, not a promise)

- Execution: 500 cases at the measured 57.47 cases/min (both-on,
  wedge rate 3/100) is about 9 min per profile if the wedge rate
  holds; sensitivity-off may be faster or slower, that is what the
  A/B measures. Three profiles: about 27 min of case execution.
- Toggles: verifier change = L1 reboot + preflight return, budget
  5-10 min each; pageheap-only change = VM restart, about 1 min.
  Worst case toggles: both->none (reboot), none->pageheap (VM
  restart), pageheap->verifier (reboot), plus repro-job toggles.
  Budget 20-30 min for toggles.
- Total: roughly 45-60 min wall, unattended except for reading
  summaries. Recovery budget per campaign should stay >= 15 at the
  observed wedge rate (500 cases x 3% = ~15 wedges); the template
  keeps the source campaign budget, check `budget.recoveries`
  before running.

## Not done yet

The 500x3 A/B and any reboot-inclusive toggle were not run in
Slice 3 implementation. Only read-only state measurement,
preflight match reporting, registry migration, and triage bundle
output were verified on the real lab.
