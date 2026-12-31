"""Self-contained MSRC repro/report evidence bundle export (Phase 5.2).

The bundle is built from job/case artifacts already captured by the
harness and is sealed with an archive-manifest.json that passes
hyperv_harness.evidence.audit().
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml

from . import __version__, config, db
from .evidence import MANIFEST, audit
from .oracle import parse_cdb_analyze, repro_assessment
from .util import atomic_write_json, ensure_dir, file_sha256, iso


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _read_json_dict(path: Path) -> dict[str, Any]:
    obj = _read_json(path)
    return obj if isinstance(obj, dict) else {}


def _find_case(job_id: str, case_ref: str, job: dict[str, Any]) -> tuple[dict[str, Any] | None, Path | None, str | None]:
    cases_path = config.job_dir(job_id) / "cases.jsonl"
    if not cases_path.exists():
        return None, None, "cases.jsonl not found"
    cases: list[dict[str, Any]] = []
    for line in cases_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                cases.append(obj)
    chosen = None
    for c in cases:
        sha = str(c.get("case_sha256", ""))
        cid = str(c.get("case_id", ""))
        if (
            case_ref == sha
            or (case_ref and sha.startswith(case_ref))
            or case_ref == cid
            or (case_ref and cid.startswith(case_ref))
            or case_ref == str(c.get("index"))
        ):
            chosen = c
            break
    if chosen is None:
        return None, None, "case not found"
    campaign_id = str(job.get("campaign_id"))
    base = config.runs_dir() / campaign_id / job_id
    index = chosen.get("index")
    prefix = f"{int(index):05d}-" if isinstance(index, int) and index >= 0 else ""
    cdir = base / f"{prefix}{chosen.get('case_sha256')}"
    if not (cdir / "verdict.json").exists():
        legacy_candidates = [
            config.runs_dir() / campaign_id / f"{prefix}{chosen.get('case_sha256')}",
            config.runs_dir() / campaign_id / str(chosen.get("case_sha256")),
        ]
        for legacy in legacy_candidates:
            v = _read_json(legacy / "verdict.json")
            if isinstance(v, dict):
                if str(v.get("job_id") or job_id) != str(job_id):
                    return None, None, "ownership_conflict"
                cdir = legacy
                break
    if not (cdir / "verdict.json").exists():
        return chosen, None, "case has no verdict yet"
    return chosen, cdir, None


def _load_verdict(case_dir: Path | None) -> dict[str, Any]:
    if case_dir is None:
        return {}
    verdict_path = case_dir / "verdict.json"
    refined = sorted(case_dir.glob("verdict-refined-*.json")) if case_dir.exists() else []
    if refined:
        verdict_path = refined[-1]
    obj = _read_json(verdict_path)
    return obj if isinstance(obj, dict) else {}


def _check_detail(preflight: dict[str, Any], name: str) -> Any:
    for check in preflight.get("checks") or []:
        if isinstance(check, dict) and check.get("name") == name:
            return check.get("detail")
    return None


def _module_info(campaign: dict[str, Any], job_manifest: dict[str, Any], target: str) -> dict[str, Any]:
    module_name = ""
    module_file = ""
    module_sha = None
    plugin_name = campaign.get("plugin")
    try:
        from .plugin import find_manifest

        m = find_manifest(str(plugin_name or target))
        if m:
            module_file = Path(m["_module_path"]).name
            module_name = m["module_name"]
            raw_assets = job_manifest.get("assets")
            assets = raw_assets if isinstance(raw_assets, dict) else {}
            if module_file in assets:
                module_sha = assets[module_file]
            elif Path(m["_module_path"]).exists():
                module_sha = file_sha256(m["_module_path"])
    except Exception:
        pass
    if not module_file:
        legacy = {"synthvid": "synthvid_fuzz.ko", "hvcall": "hvcall_fuzz.ko"}
        module_file = legacy.get(target, "")
        module_name = module_file.removesuffix(".ko")
        raw_assets = job_manifest.get("assets")
        assets = raw_assets if isinstance(raw_assets, dict) else {}
        module_sha = assets.get(module_file) if module_file else None
    return {
        "module_name": module_name or None,
        "module_file": module_file or None,
        "module_sha256": module_sha,
        "plugin": plugin_name or (target if module_file else None),
    }


def _build_environment(
    job_id: str,
    job: dict[str, Any],
    job_dir: Path,
    campaign: dict[str, Any],
    verdict: dict[str, Any],
) -> dict[str, Any]:
    preflight = _read_json_dict(job_dir / "preflight.json")
    manifest = _read_json_dict(job_dir / "manifest.json")
    sensitivity = _read_json_dict(job_dir / "sensitivity.json")
    raw_details = preflight.get("details")
    details = raw_details if isinstance(raw_details, dict) else {}
    raw_l1 = details.get("l1")
    l1 = raw_l1 if isinstance(raw_l1, dict) else {}
    raw_l2 = details.get("l2")
    l2 = raw_l2 if isinstance(raw_l2, dict) else {}
    raw_sens = details.get("sensitivity")
    sens_details = raw_sens if isinstance(raw_sens, dict) else {}
    sens_actual = sens_details.get("profile")
    if not sens_actual:
        sens_actual = verdict.get("sensitivity_actual")
    if not sens_actual and isinstance(sensitivity.get("actual_state"), dict):
        sens_actual = sensitivity["actual_state"].get("profile")
    target = str(job_manifest_target(job, campaign))
    return {
        "schema_version": 1,
        "job_id": job_id,
        "campaign_id": job.get("campaign_id"),
        "target": target,
        "harness_version": __version__,
        "captured_at": iso(),
        "guest": str(campaign.get("guest") or preflight.get("guest") or "l2"),
        "l1": {
            "windows_build": l1.get("build") or _check_detail(preflight, "l1_build"),
            "build_lab_ex": l1.get("build_lab_ex"),
            "vm_name": l1.get("vm_name"),
            "vm_state": l1.get("vm_state"),
            "secureboot": l1.get("secureboot") or _check_detail(preflight, "secureboot_off"),
            "disk_free_gb": l1.get("disk_free_gb"),
            "data_disk_free_gb": l1.get("data_disk_free_gb"),
            "pagefile_mb": l1.get("pagefile_mb"),
            "kernel_debug": l1.get("kernel_debug"),
            "containers": l1.get("containers"),
        },
        "l2": {
            "kernel": l2.get("kernel") or _check_detail(preflight, "l2_kernel"),
            "secureboot": l2.get("sb"),
            "modules": l2.get("modules"),
        },
        "sensitivity": {
            "requested": (sensitivity.get("requested")
                          or verdict.get("sensitivity")
                          or campaign.get("sensitivity")),
            "actual": sens_actual,
            "match": sensitivity.get("match"),
        },
        "module": _module_info(campaign, manifest, target),
        "assets_sha256": manifest.get("assets") if isinstance(manifest.get("assets"), dict) else {},
        "schema_sha256": manifest.get("schema_sha256"),
        "yaml_sha256": manifest.get("yaml_sha256"),
        "cases_sha256": manifest.get("cases_sha256"),
        "cases_total": manifest.get("cases_total"),
        "preflight": {
            "ok": preflight.get("ok"),
            "backend": preflight.get("backend"),
            "checks": preflight.get("checks") or [],
        },
        "lab_restore_note": "The lab was left at the measured sensitivity profile shown above; see sensitivity.json in the job.",
    }


def job_manifest_target(job: dict[str, Any], campaign: dict[str, Any]) -> str:
    return str(campaign.get("target") or job.get("target") or "")


def _build_triage(
    job_id: str,
    job: dict[str, Any],
    state: dict[str, Any],
    case: dict[str, Any],
    case_dir: Path | None,
    verdict: dict[str, Any],
) -> dict[str, Any]:
    campaign_id = str(job.get("campaign_id"))
    triage_file = _read_json(case_dir / "triage.json") if case_dir else None
    cdb_text = ""
    if case_dir and (case_dir / "cdb.txt").exists():
        try:
            cdb_text = (case_dir / "cdb.txt").read_text(encoding="utf-8", errors="replace")
        except OSError:
            cdb_text = ""
    analysis = None
    if isinstance(triage_file, dict) and isinstance(triage_file.get("analysis"), dict):
        analysis = triage_file["analysis"]
    elif cdb_text:
        analysis = parse_cdb_analyze(cdb_text, verdict=verdict.get("verdict"))
    sig = verdict.get("signature")
    entry = ((state.get("signal_repro") or {}).get(str(sig)) if sig else None) or {}
    repro = repro_assessment(int(entry.get("attempts", 0)), int(entry.get("successes", 0)))
    sens_off = [
        r for r in (state.get("repro_results") or [])
        if isinstance(r, dict) and (sig is None or r.get("signature") == sig)
    ]
    dumps: dict[str, Any] = {}
    has_dump_or_ttd = False
    if case_dir and (case_dir / "dumps").exists():
        for p in sorted((case_dir / "dumps").iterdir()):
            if p.is_file():
                dumps[p.name] = {"size": p.stat().st_size, "sha256": file_sha256(p)}
                if p.suffix.lower() in (".dmp", ".hdmp", ".mdmp", ".run"):
                    has_dump_or_ttd = True
    preflight_env = _read_json_dict(config.job_dir(job_id) / "preflight.json")
    raw_details_env = preflight_env.get("details")
    details_env = raw_details_env if isinstance(raw_details_env, dict) else {}
    raw_l1_env = details_env.get("l1")
    l1_env = raw_l1_env if isinstance(raw_l1_env, dict) else {}
    has_build_lab_ex = bool(l1_env.get("build_lab_ex"))
    has_poc_params = isinstance(case.get("params"), dict) and len(case.get("params") or {}) > 0
    has_sym_stack = bool(cdb_text and ("!" in cdb_text and ("Call Site" in cdb_text or "STACK_TEXT" in cdb_text)))
    has_clean_repro = any(
        isinstance(r, dict) and r.get("reproduced_sensitivity_off") for r in sens_off
    )
    missing_items: list[str] = []
    if not has_build_lab_ex:
        missing_items.append("build_lab_ex")
    if not has_poc_params:
        missing_items.append("poc_params")
    if not has_dump_or_ttd:
        missing_items.append("dump_or_ttd_trace")
    if not has_sym_stack:
        missing_items.append("symbol_resolved_stack")
    if not has_clean_repro:
        missing_items.append("sensitivity_off_repro")
    msrc_checklist = {
        "has_build_lab_ex": has_build_lab_ex,
        "has_poc_params": has_poc_params,
        "has_dump_or_ttd": has_dump_or_ttd,
        "has_symbol_resolved_stack": has_sym_stack,
        "has_clean_repro": has_clean_repro,
        "complete_ready": len(missing_items) == 0,
        "missing_items": missing_items,
    }
    return {
        "schema_version": 1,
        "job_id": job_id,
        "campaign_id": campaign_id,
        "case_id": case.get("case_id"),
        "case_sha256": case.get("case_sha256"),
        "case_index": case.get("index"),
        "target": case.get("target") or verdict.get("target"),
        "verdict": verdict.get("verdict"),
        "signature": sig,
        "signature_v1": verdict.get("signature_v1") or (analysis or {}).get("signature_v1"),
        "known": verdict.get("known"),
        "new_signal": verdict.get("new_signal"),
        "reason": verdict.get("reason"),
        "sensitivity": {
            "requested": verdict.get("sensitivity"),
            "actual": verdict.get("sensitivity_actual"),
        },
        "repro": repro,
        "sensitivity_off_repro_results": sens_off,
        "signal_repro": entry,
        "cdb_analysis": analysis,
        "triage_artifact": triage_file,
        "dumps": dumps,
        "msrc_complete_checklist": msrc_checklist,
        "generated_at": iso(),
    }


def _report_markdown(
    job_id: str,
    case: dict[str, Any],
    verdict: dict[str, Any],
    environment: dict[str, Any],
    triage: dict[str, Any],
) -> str:
    l1 = environment.get("l1") or {}
    l2 = environment.get("l2") or {}
    sens = environment.get("sensitivity") or {}
    mod = environment.get("module") or {}
    repro = triage.get("repro") or {}
    sig = triage.get("signature") or "(no signature)"
    verdict_name = triage.get("verdict") or "(unknown)"
    try:
        params_pretty = json.dumps(case.get("params", {}), indent=2, ensure_ascii=False, sort_keys=True)
    except Exception:
        params_pretty = str(case.get("params"))
    sens_off = triage.get("sensitivity_off_repro_results") or []
    sens_lines = ""
    if sens_off:
        for r in sens_off:
            sens_lines += (
                f"- Repro job `{r.get('repro_job_id')}`: state={r.get('state')}, "
                f"verdicts={json.dumps(r.get('verdicts'), sort_keys=True)}, "
                f"reproduced_sensitivity_off={r.get('reproduced_sensitivity_off')}\n"
            )
    else:
        sens_lines = "- No sensitivity-off reproduction result is attached to this case.\n"
    return f"""# MSRC Candidate Report — {sig}

> Auto-generated fact sheet from harness artifacts. Fill in the narrative
> sections (impact, root cause, suggested fix) before submission; do not
> invent facts that are not present in this bundle.

## Summary
- Target: `{triage.get('target') or environment.get('target')}`
- Verdict: `{verdict_name}`
- Signature: `{sig}`
- Signature v1: `{triage.get('signature_v1') or verdict.get('signature_v1')}`
- New signal: `{triage.get('new_signal')}` (known={triage.get('known')})
- Case: `{case.get('case_id')}` (`{case.get('case_sha256')}`), index `{case.get('index')}`
- Job: `{job_id}` (campaign `{environment.get('campaign_id')}`)

## Environment
- Guest target: `{environment.get('guest')}` (`{l1.get('vm_name')}`)
- L1 Windows build: `{l1.get('windows_build')}`
- L1 BuildLabEx: `{l1.get('build_lab_ex')}`
- L1 Kernel Debug: `{json.dumps(l1.get('kernel_debug'))}`
- L1 Containers: `{json.dumps(l1.get('containers'))}`
- L1 VM state at preflight: `{l1.get('vm_state')}`
- L1 SecureBoot: `{l1.get('secureboot')}`
- L2 kernel: `{l2.get('kernel')}`
- L2 SecureBoot: `{l2.get('secureboot')}`
- Sensitivity requested/actual: `{sens.get('requested')}` / `{sens.get('actual')}`
- Surface/module: `{mod.get('plugin')}` / `{mod.get('module_file')}`
- Module SHA-256: `{mod.get('module_sha256')}`
- Harness version: `{environment.get('harness_version')}`

## MSRC Complete Report Checklist (`aka.ms/complete-report`)
- Complete ready: `{(triage.get('msrc_complete_checklist') or {}).get('complete_ready')}`
- Missing items: `{json.dumps((triage.get('msrc_complete_checklist') or {}).get('missing_items') or [])}`

## Reproduction input
The exact single-case input is in `case.json` (and `minimized_case.json` if
minimization was run). Submit a one-case campaign for the same target/plugin
using the `params` below, or replay the case through the harness.

```json
{params_pretty}
```

Steps:
1. Verify the lab with `bin/hvlabctl preflight` and set the sensitivity
   profile shown above (`bin/hvlabctl ensure sensitivity-<profile> --allow-reboot`
   if needed).
2. Create a one-case campaign (`cases_from` pointing at this input, target
   `{triage.get('target') or environment.get('target')}`) and submit with
   `bin/hvlabctl submit <campaign.yaml>`.
3. Observe the host (L1) events and guest (L2) log; compare with
   `l1_events.json` and `l2.log` in this bundle.

## Observed result
- Verdict: `{verdict_name}`
- Reason: `{verdict.get('reason')}`
- Sensitivity-off reproduction: attempts={repro.get('attempts')},
  successes={repro.get('successes')}, rate={repro.get('rate')},
  quarantined={repro.get('quarantined')}, finding_candidate={repro.get('finding_candidate')}
{sens_lines}
## Evidence files
- `case.json` — single-case reproduction input
- `environment.json` — measured host/guest environment and module hashes
- `triage.json` — verdict, signature, repro and CDB summary
- `l1_events.json` — host events collected for the case (or empty note)
- `l2.log` — guest L2 log excerpt for the case
- `archive-manifest.json` — SHA-256 inventory for every file in this bundle

Verify integrity with:
`python3 -m hyperv_harness.evidence <bundle_dir>`
"""


def export_repro(job_id: str, case_ref: str, out_dir: str | Path) -> dict[str, Any]:
    job = db.get_job(job_id)
    if not job:
        return {"ok": False, "error": "job not found", "job_id": job_id}
    job_dir = config.job_dir(job_id)
    case, case_dir, err = _find_case(job_id, case_ref, job)
    if err:
        return {"ok": False, "error": err, "job_id": job_id, "case": case_ref}
    assert case is not None
    out = Path(out_dir).expanduser().resolve()
    if out.exists() and any(out.iterdir()):
        return {"ok": False, "error": "output directory is not empty", "out_dir": str(out)}
    ensure_dir(out)

    campaign: dict[str, Any] = {}
    snap = job_dir / "campaign.yaml"
    if snap.exists():
        try:
            loaded = yaml.safe_load(snap.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                campaign = loaded
        except Exception:
            campaign = {}
    state = _read_json(job_dir / "state.json")
    if not isinstance(state, dict):
        state = {}
    verdict = _load_verdict(case_dir)
    environment = _build_environment(job_id, job, job_dir, campaign, verdict)
    triage = _build_triage(job_id, job, state, case, case_dir, verdict)

    attempt_id = str(verdict.get("attempt_id") or f"{job_id}:{case.get('index')}:1")
    case_index = int(case.get("index", 0)) if isinstance(case.get("index"), int) else 0
    case_doc = {
        "job_id": job_id,
        "case_index": case_index,
        "attempt_id": attempt_id,
        "schema_version": 1,
        "campaign_id": job.get("campaign_id"),
        "target": case.get("target") or verdict.get("target") or campaign.get("target"),
        "case_id": case.get("case_id"),
        "case_sha256": case.get("case_sha256"),
        "params": case.get("params", {}),
        "source_verdict": "verdict.json",
        "exported_at": iso(),
    }
    atomic_write_json(out / "case.json", case_doc)

    minimized = _read_json(case_dir / "minimize.json") if case_dir else None
    if isinstance(minimized, dict) and isinstance(minimized.get("params"), dict):
        atomic_write_json(out / "minimized_case.json", {
            "job_id": job_id,
            "case_index": case_index,
            "attempt_id": attempt_id,
            "schema_version": 1,
            "campaign_id": job.get("campaign_id"),
            "target": case_doc["target"],
            "case_id": case.get("case_id"),
            "case_sha256": case.get("case_sha256"),
            "params": minimized["params"],
            "minimization": {
                k: minimized.get(k)
                for k in ("trials", "accepted", "stopped", "wall_s", "max_trials", "est_trial_s")
            },
            "source": "minimize.json",
            "exported_at": iso(),
        })

    atomic_write_json(out / "environment.json", environment)
    atomic_write_json(out / "triage.json", triage)
    l1_path = case_dir / "l1_events.json" if case_dir else None
    l1_obj = _read_json(l1_path) if l1_path else None
    if l1_obj is None:
        l1_obj = {"events": [], "note": "no per-case l1_events.json artifact was recorded"}
    atomic_write_json(out / "l1_events.json", l1_obj)
    l2_src = case_dir / "l2.log" if case_dir else None
    if l2_src and l2_src.exists():
        shutil.copyfile(l2_src, out / "l2.log")
    else:
        (out / "l2.log").write_text("(no l2.log artifact recorded for this case)\n", encoding="utf-8")
    shutil.copyfile(
        case_dir / "cdb.txt", out / "cdb.txt"
    ) if case_dir and (case_dir / "cdb.txt").exists() else None
    (out / "REPORT_TEMPLATE.md").write_text(
        _report_markdown(job_id, case, verdict, environment, triage), encoding="utf-8"
    )

    files: list[dict[str, Any]] = []
    for path in sorted(out.rglob("*")):
        if not path.is_file() or path.name == MANIFEST:
            continue
        rel = path.relative_to(out).as_posix()
        fmt = "json" if path.suffix.lower() == ".json" else "opaque"
        entry: dict[str, Any] = {
            "path": rel,
            "size": path.stat().st_size,
            "sha256": file_sha256(path),
            "format": fmt,
        }
        if rel == "case.json":
            entry["owner"] = {
                "job_id": job_id,
                "case_index": case_index,
                "attempt_id": attempt_id,
            }
        files.append(entry)
    atomic_write_json(out / MANIFEST, {
        "schema_version": 1,
        "archive_id": f"repro-{job_id}-{case.get('case_id')}",
        "source": "hyperv_harness",
        "observed_at": iso(),
        "files": files,
    })
    report = audit(out)
    if not report.get("ok") or report.get("integrity") != "verified":
        return {
            "ok": False,
            "error": "bundle audit failed",
            "out_dir": str(out),
            "audit": {
                "ok": report.get("ok"),
                "integrity": report.get("integrity"),
                "completeness": report.get("completeness"),
                "diagnostics": report.get("diagnostics", [])[:10],
            },
        }
    return {
        "ok": True,
        "job_id": job_id,
        "case_id": case.get("case_id"),
        "case_sha256": case.get("case_sha256"),
        "out_dir": str(out),
        "files": [f["path"] for f in files] + [MANIFEST],
        "integrity": report.get("integrity"),
        "audit_ok": True,
    }
