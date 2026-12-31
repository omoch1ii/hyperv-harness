from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from . import __version__, config, db
from .backend import CONTAINER_SMOKE_IMAGES, BackendError, get_backend
from .campaign import CampaignError, load_campaign, make_ab_campaigns
from .maintenance import prune_artifacts
from .minimize import MinimizeAbort
from .minimize import minimize as _minimize
from .oracle import classify_case, parse_cdb_analyze, registry_path, validate_signatures_registry
from .regression import SIM_CHECKPOINT_ID, SimBackend, run_suite
from .runner import (
    cancel_job,
    clear_lab_anomaly,
    create_job,
    estimate_total,
    go_result,
    inspect_case,
    inspect_latest_signal,
    jobs_summary,
    l1_delta,
    lab_anomaly,
    lab_lock,
    resume_jobs,
    run_job,
    status_obj,
    summary_json,
)
from .util import compact_json, ensure_dir, file_sha256, iso, now_utc

_LAST_OUTPUT_BYTES = 0


def _print(obj: Any, max_bytes: int = 2048) -> None:
    global _LAST_OUTPUT_BYTES
    text = compact_json(obj, max(1, max_bytes - 1))
    _LAST_OUTPUT_BYTES += len(text.encode("utf-8")) + 1
    print(text, flush=True)


def _emit_json(obj: Any) -> None:
    global _LAST_OUTPUT_BYTES
    text = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    _LAST_OUTPUT_BYTES += len(text.encode("utf-8")) + 1
    print(text, flush=True)


def _guard(fn):
    try:
        return fn()
    except KeyboardInterrupt:
        _print({"ok": False, "error": "interrupted"})
        return None
    except Exception as e:
        _print({"ok": False, "error": f"{type(e).__name__}: {e}"})
        return None


def cmd_submit(args: argparse.Namespace) -> int:
    job = create_job(args.yaml, detach=True)
    out = {
        "ok": True,
        "job_id": job.get("job_id"),
        "campaign": job.get("campaign_id"),
        "state": job.get("state"),
        "cases_total": job.get("cases_total"),
        "created_at": job.get("created_at"),
        "run_dir": f"runs/{job.get('campaign_id')}",
    }
    _print(out)
    return 0


def cmd_campaign(args: argparse.Namespace) -> int:
    if args.action == "run":
        if args.detach:
            return cmd_submit(args)
        job = create_job(args.yaml, detach=False, run_inline=True)
        rc = run_job(job["job_id"])
        _print(status_obj(job["job_id"]))
        return rc
    _print({"ok": False, "error": "unknown campaign action"})
    return 2


def cmd_status(args: argparse.Namespace) -> int:
    if not args.job:
        out = jobs_summary(all_jobs=False, limit=args.limit)
        _print(out)
        return 0
    out = status_obj(args.job)
    _print(out)
    return 0 if out.get("ok") else 2


def _poll_sleep(step: int) -> None:
    time.sleep(min(1.0, 0.1 * (1.5 ** min(step, 8))))


def cmd_wait(args: argparse.Namespace) -> int:
    timeout = max(0.0, min(float(args.timeout), 300.0))
    deadline = time.monotonic() + timeout
    step = 0
    while True:
        job = db.get_job(args.job)
        if not job:
            _print({"ok": False, "error": "job not found", "job_id": args.job})
            return 2
        if job["state"] in ("done", "failed", "cancelled", "budget_stop", "controls_failed"):
            _print(status_obj(args.job))
            return 0
        if time.monotonic() >= deadline:
            _print(status_obj(args.job))
            return 0
        _poll_sleep(step)
        step += 1


def cmd_jobs(args: argparse.Namespace) -> int:
    extra: dict[str, Any] = {}
    if args.resume:
        extra["resume"] = resume_jobs()
    out = jobs_summary(
        all_jobs=args.all,
        active=args.active,
        results=args.results,
        limit=args.limit,
        campaign=getattr(args, "campaign", None),
        state=getattr(args, "state", None),
    )
    out.update(extra)
    _print(out)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    budget = max(1, int(args.max_bytes) - 1)
    if getattr(args, "latest_signal", False):
        out = inspect_latest_signal(max_bytes=budget)
        _emit_json(out)
        return 0 if out.get("ok") else 2
    if not args.job or not args.case:
        _print({"ok": False, "error": "inspect requires job and case, or --latest-signal",
                "next": "hvlabctl inspect --latest-signal"})
        return 4
    out = inspect_case(args.job, args.case, max_bytes=budget)
    _emit_json(out)
    return 0 if out.get("ok") else 2


def cmd_cancel(args: argparse.Namespace) -> int:
    out = cancel_job(args.job)
    _print(out)
    return 0 if out.get("ok") else 2


def cmd_preflight(args: argparse.Namespace) -> int:
    try:
        backend = get_backend(guest=getattr(args, "guest", None))
        res = backend.preflight()
    except (BackendError, ValueError) as e:
        res = {"ok": False, "backend": "ssh", "error": str(e), "checks": []}
    out = {
        "ok": bool(res.get("ok")),
        "backend": res.get("backend"),
        "guest": res.get("guest"),
        "checks": res.get("checks", []),
        "error": res.get("error"),
        "ts": res.get("ts"),
    }
    if isinstance(res.get("details"), dict):
        out["details"] = res["details"]
    anomaly = lab_anomaly()
    if anomaly:
        out["ok"] = False
        out["lab_anomaly"] = anomaly
        out["next"] = "hvlabctl recover"
    _print(out, 2048)
    return 0 if out["ok"] else 2


def cmd_ensure(args: argparse.Namespace) -> int:
    if args.target == "sensitivity-status":
        return _cmd_ensure_locked(args)
    with lab_lock():
        return _cmd_ensure_locked(args)


def _cmd_ensure_locked(args: argparse.Namespace) -> int:
    target = args.target
    try:
        backend = get_backend(guest=getattr(args, "guest", None))
        if target == "sensitivity-status":
            res = {"ok": True, "resource": target,
                   "actual_state": backend.sensitivity_state()}
        elif target.startswith("sensitivity-"):
            profile = target.removeprefix("sensitivity-")
            if profile not in ("none", "pageheap", "verifier", "both"):
                _print({"ok": False, "error": f"unknown sensitivity profile: {profile}",
                        "next": "hvlabctl ensure sensitivity-status"})
                return 4
            res = backend.ensure_sensitivity(
                profile,
                allow_reboot=bool(getattr(args, "allow_reboot", False)),
                plugin=getattr(args, "plugin", None),
            )
        elif target in ("secureboot-off", "secureboot-on", "mok"):
            res = backend.ensure(target)
        else:
            res = backend.ensure("checkpoint", target)
    except BackendError as e:
        res = {"ok": False, "resource": target, "error": str(e)}
    _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_ab_template(args: argparse.Namespace) -> int:
    try:
        written = make_ab_campaigns(
            _resolve_campaign_arg(args.yaml), args.out_dir, cases=int(args.cases)
        )
    except (CampaignError, OSError) as e:
        _print({"ok": False, "error": str(e), "next": "fix campaign yaml and retry"})
        return 4
    _print({
        "ok": True,
        "campaigns": [str(p) for p in written],
        "cases_each": int(args.cases),
        "next": "hvlabctl go --batch " + " ".join(str(p) for p in written),
        "note": "generated campaigns allow reboot-inclusive sensitivity toggles; "
                "generating them did not change the lab",
    }, 2048)
    return 0


def cmd_minimize(args: argparse.Namespace) -> int:
    """Budgeted minimization; new host signals only (Slice 3)."""
    with lab_lock():
        return _cmd_minimize_locked(args)


def _cmd_minimize_locked(args: argparse.Namespace) -> int:
    anomaly = lab_anomaly()
    if anomaly:
        _print({
            "ok": False,
            "error": f"lab anomaly recorded: {anomaly.get('reason')}",
            "next": "hvlabctl recover",
        }, 2048)
        return 3
    from .runner import inspect_case as _inspect
    from .runner import set_lab_anomaly

    bundle_out = _inspect(args.job, args.case, max_bytes=262144)
    if not bundle_out.get("ok"):
        _print(bundle_out)
        return 2
    bundle = bundle_out.get("triage_bundle") or {}
    if not bundle.get("new_signal"):
        _print({"ok": False, "error": "minimization is for new host signals only",
                "signature": bundle.get("signature"),
                "next": "hvlabctl inspect --latest-signal"})
        return 2
    cfg = load_campaign(config.job_dir(args.job) / "campaign.yaml")
    backend = get_backend(cfg)
    sens = backend.ensure_sensitivity(
        str(cfg.get("sensitivity", "none")),
        allow_reboot=bool(cfg.get("sensitivity_allow_reboot", False)),
        plugin=cfg.get("_plugin") or cfg.get("target"),
    )
    if not sens.get("ok"):
        _print({"ok": False, "error": "sensitivity mismatch; minimization not started",
                "sensitivity": sens, "next": sens.get("next")}, 2048)
        return 3
    case0 = bundle.get("case") or {}
    target_verdict = str(bundle.get("verdict") or "")
    target_sig_v1 = bundle.get("signature_v1")
    l1_driven = target_verdict in ("host_bugcheck", "vmwp_crash")
    last_collect = backend.collect(
        since=iso(now_utc()), include_l2=False, include_threads=False
    )
    trials_run = {"n": 0}

    def is_signal(params: dict) -> tuple[str, str] | bool:
        nonlocal last_collect
        trials_run["n"] += 1
        case = {
            "index": trials_run["n"],
            "case_id": f"minimize-{trials_run['n']}",
            "case_sha256": f"minimize-{args.job}-{trials_run['n']}",
            "target": cfg["target"],
            "params": params,
        }
        trial_start = iso(now_utc())
        result = None
        for r in backend.iter_execute_batch(args.job, cfg, [case], 9000 + trials_run["n"]):
            result = r
            break
        if result is None:
            return False
        delta = None
        ev = None
        if l1_driven or result.get("timed_out") or result.get("host_signal"):
            ev = backend.collect(
                since=trial_start, include_l2=False, include_threads=False
            )
            delta = l1_delta(last_collect, ev)
        verdict = classify_case(case, result, delta, cfg)
        if verdict.get("is_signal"):
            v = verdict.get("verdict")
            reason = (
                "bugcheck" if v == "host_bugcheck"
                else ("vmwp_crash" if v == "vmwp_crash" else "wedge")
            )
            checkpoint = cfg.get("checkpoint") if reason == "bugcheck" else None
            try:
                rec = backend.recover(
                    reason=reason, checkpoint=checkpoint,
                    allow_host_wide_recovery=(
                        (cfg.get("recovery") or {}).get("allow_host_wide_recovery")
                        if isinstance(cfg.get("recovery"), dict) else None
                    ),
                )
                if not rec.get("ok"):
                    set_lab_anomaly("minimize recovery failed", {"result": rec})
                    raise MinimizeAbort("recovery_failed")
            except BackendError as e:
                set_lab_anomaly("minimize recovery failed", {"error": str(e)})
                raise MinimizeAbort("recovery_failed") from e
            last_collect = backend.collect(
                since=iso(now_utc()), include_l2=False, include_threads=False
            )
            return (str(verdict.get("verdict") or ""), str(verdict.get("signature_v1") or ""))
        if ev is not None:
            last_collect = ev
        return False

    out = _minimize(
        dict(case0.get("params") or {}),
        is_signal,
        max_trials=int(args.max_trials),
        wall_s=float(args.wall_min) * 60.0,
        est_trial_s=float(args.est_trial_s),
        schema=cfg.get("_schema"),
        expected=(target_verdict, str(target_sig_v1 or "")),
    )
    result_doc = {
        "ok": True,
        "job_id": args.job,
        "signature": bundle.get("signature"),
        "signature_v1": bundle.get("signature_v1"),
        **out,
    }
    cdir = Path(bundle.get("evidence", {}).get("case_dir", ""))
    if not cdir.is_absolute():
        cdir = config.harness_home() / cdir
    if cdir.exists():
        (cdir / "minimize.json").write_text(
            json.dumps(result_doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        result_doc["artifact"] = str(cdir / "minimize.json")
    _print(result_doc, 2048)
    return 0


def cmd_checkpoint(args: argparse.Namespace) -> int:
    with lab_lock():
        return _cmd_checkpoint_locked(args)


def _cmd_checkpoint_locked(args: argparse.Namespace) -> int:
    try:
        res = get_backend(guest=getattr(args, "guest", None)).checkpoint(args.action, args.name)
    except BackendError as e:
        res = {"ok": False, "action": args.action, "name": args.name, "error": str(e)}
    _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_collect(args: argparse.Namespace) -> int:
    try:
        backend = get_backend(guest=getattr(args, "guest", None))
        out_dir = Path(args.out).expanduser().resolve() if args.out else (
            config.state_dir() / "collect" / now_utc().strftime("%Y%m%dT%H%M%SZ")
        )
        ensure_dir(out_dir)
        since = args.since or iso(now_utc())
        data = backend.collect(since=since, case_dir=out_dir, copy_dumps=args.copy_dumps)
        (out_dir / "collect.json").write_text(
            json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        l1 = data.get("l1", {})
        events = l1.get("events") or []
        out = {
            "ok": True,
            "dir": str(out_dir),
            "since": since,
            "vm_state": l1.get("vm_state"),
            "event_count": len(events),
            "recent_events": [
                {"id": e.get("id"), "time": e.get("time"), "log": e.get("log")}
                for e in events[:8]
                if isinstance(e, dict)
            ],
            "dump_count": len(l1.get("dump_files") or []),
            "l1_error": l1.get("error"),
            "l2_ok": bool((data.get("l2") or {}).get("ok")),
        }
        _print(out, 2048)
        return 0
    except BackendError as e:
        _print({"ok": False, "error": str(e)})
        return 2


def cmd_recover(args: argparse.Namespace) -> int:
    with lab_lock():
        return _cmd_recover_locked(args)


def _cmd_recover_locked(args: argparse.Namespace) -> int:
    try:
        backend = get_backend(guest=getattr(args, "guest", None))
        evidence_dir = config.state_dir() / "recovery" / now_utc().strftime("%Y%m%dT%H%M%SZ")
        collect_out: dict[str, Any] | None = None
        if not args.no_collect:
            ensure_dir(evidence_dir)
            data = backend.collect(
                since=args.since or iso(now_utc()),
                case_dir=evidence_dir,
                copy_dumps=args.copy_dumps,
            )
            (evidence_dir / "collect.json").write_text(
                json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            collect_out = {"dir": str(evidence_dir), "l1_events": len((data.get("l1") or {}).get("events") or [])}
        res = backend.recover(
            reason=args.reason, checkpoint=args.checkpoint,
            allow_host_wide_recovery=(
                bool(getattr(args, "allow_host_wide_recovery", False))
                if getattr(args, "allow_host_wide_recovery", False) else None
            ),
        )
        if res.get("ok"):
            clear_lab_anomaly()
        res["evidence"] = collect_out
        db.add_event("cli_recover", {"reason": args.reason, "ok": bool(res.get("ok"))})
        _print(res, 2048)
        return 0 if res.get("ok") else 2
    except BackendError as e:
        _print({"ok": False, "error": str(e)})
        return 2


def cmd_triage(args: argparse.Namespace) -> int:
    cdir = Path(args.case_dir).expanduser().resolve()
    if not cdir.exists():
        _print({"ok": False, "error": "case_dir not found"})
        return 2
    verdict: dict[str, Any] = {}
    if (cdir / "verdict.json").exists():
        try:
            verdict = json.loads((cdir / "verdict.json").read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            verdict = {}
    dumps_dir = cdir / "dumps"
    dumps: dict[str, Any] = {}
    if dumps_dir.exists():
        for p in sorted(dumps_dir.iterdir()):
            if p.suffix.lower() in (".dmp", ".hdmp", ".mdmp", ".run") and p.is_file():
                dumps[p.name] = {"size": p.stat().st_size, "sha256": file_sha256(p)}
    cdb_out: str | None = None
    cdb = shutil.which("cdb") or shutil.which("cdb.exe")
    from . import win_debug

    if cdb:
        cdb_mode = "native"
    elif win_debug.find_win_ps() and win_debug.find_windbg_tool("cdb.exe"):
        cdb_mode = "wsl_win_ps"
    else:
        cdb_mode = "unavailable"
    cdb_available = cdb_mode != "unavailable"
    first_dmp = next((n for n in dumps if not n.lower().endswith(".run")), None)
    if args.run_cdb and first_dmp and cdb_available:
        if cdb_mode == "native" and cdb:
            try:
                r = subprocess.run(
                    [cdb, "-z", str(dumps_dir / first_dmp), "-y", config.symbol_path(), "-c", "!analyze -v; q"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                cdb_out = (r.stdout + "\n" + r.stderr)[-65536:]
                (cdir / "cdb.txt").write_text(cdb_out, encoding="utf-8")
            except Exception as e:
                cdb_out = f"cdb failed: {e}"
        elif cdb_mode == "wsl_win_ps":
            _, cdb_out = win_debug.run_cdb_analyze(
                dumps_dir / first_dmp, symbol_path=config.symbol_path()
            )
            (cdir / "cdb.txt").write_text(cdb_out, encoding="utf-8")
    elif cdb_out is None and (cdir / "cdb.txt").exists():
        try:
            raw = (cdir / "cdb.txt").read_bytes()
            cdb_out = raw[-65536:].decode("utf-8", errors="replace")
        except OSError:
            cdb_out = None
    analysis = parse_cdb_analyze(cdb_out, verdict=verdict.get("verdict")) if cdb_out else None
    out: dict[str, Any] = {
        "ok": True,
        "case_dir": str(cdir),
        "verdict": verdict.get("verdict"),
        "signature": verdict.get("signature"),
        "signature_v1": (analysis.get("signature_v1") if analysis else None) or verdict.get("signature_v1"),
        "known": verdict.get("known"),
        "new_signal": verdict.get("new_signal"),
        "dumps": dumps,
        "cdb_available": cdb_available,
        "cdb_mode": cdb_mode,
        "cdb_excerpt": (cdb_out[-args.max_bytes:] if cdb_out else None),
        "triage_written": str(cdir / "triage.json"),
    }
    if analysis is not None:
        out["analysis"] = analysis
    (cdir / "triage.json").write_text(
        json.dumps(out, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    # Trim to requested bytes (including newline) if needed.
    budget = max(1, int(args.max_bytes) - 1)
    while len(json.dumps(out, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")) > budget and out.get("cdb_excerpt"):
        if len(out["cdb_excerpt"]) > 256:
            out["cdb_excerpt"] = out["cdb_excerpt"][-max(256, len(out["cdb_excerpt"]) // 2):]
        else:
            out["cdb_excerpt"] = ""
    if len(json.dumps(out, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")) > budget:
        out["cdb_excerpt"] = None
    if len(json.dumps(out, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")) > budget:
        out = json.loads(compact_json(out, budget))
    _emit_json(out)
    return 0


def cmd_export_repro(args: argparse.Namespace) -> int:
    from .repro_bundle import export_repro

    out = export_repro(args.job, args.case, args.out)
    _print(out, 4096)
    return 0 if out.get("ok") else 2


def cmd_lab_status(args: argparse.Namespace) -> int:
    try:
        res = get_backend().lab_status()
    except BackendError as e:
        res = {"ok": False, "error": str(e)}
    if getattr(args, "full", False):
        _emit_json(res)
    else:
        _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_kd(args: argparse.Namespace) -> int:
    if args.action == "status":
        try:
            res = get_backend().kd_status()
        except BackendError as e:
            res = {"ok": False, "error": str(e)}
        _print(res, 2048)
        return 0 if res.get("ok") else 2
    from . import win_debug

    res = win_debug.probe_kdnet(timeout=float(args.timeout))
    _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_containers(args: argparse.Namespace) -> int:
    try:
        backend = get_backend()
        if args.action == "status":
            res = backend.containers_status()
        else:
            res = backend.containers_smoke(image=args.image)
    except BackendError as e:
        res = {"ok": False, "error": str(e)}
    _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_live_dump(args: argparse.Namespace) -> int:
    try:
        out_dir = Path(args.out).expanduser().resolve() if args.out else None
        res = get_backend().live_dump(process=args.process, out_dir=out_dir)
    except BackendError as e:
        res = {"ok": False, "error": str(e)}
    _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_ttd(args: argparse.Namespace) -> int:
    try:
        backend = get_backend()
        if args.action == "status":
            res = backend.ttd_status()
        else:
            out_dir = Path(args.out).expanduser().resolve() if args.out else None
            res = backend.ttd_capture(
                process=args.process, duration_s=int(args.duration), out_dir=out_dir
            )
    except BackendError as e:
        res = {"ok": False, "error": str(e)}
    _print(res, 2048)
    return 0 if res.get("ok") else 2


def cmd_metrics(args: argparse.Namespace) -> int:
    _print(db.metrics_summary(limit=args.limit), 2048)
    return 0


def cmd_regression(_args: argparse.Namespace) -> int:
    report = run_suite(SimBackend(), SIM_CHECKPOINT_ID)
    _emit_json(report)
    return 0 if report["ok"] else 1


def cmd_validate_signatures(args: argparse.Namespace) -> int:
    path = args.path if args.path is not None else registry_path()
    try:
        entries = validate_signatures_registry(path)
    except ValueError as exc:
        _print({"ok": False, "path": str(path), "error": str(exc)})
        return 4
    _print({"ok": True, "path": str(path), "entries": len(entries)})
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        cfg = load_campaign(_resolve_campaign_arg(args.yaml))
        total = estimate_total(cfg)
    except (CampaignError, OSError, ValueError) as e:
        _print({"ok": False, "error": str(e), "yaml": args.yaml}, 2048)
        return 4
    controls = cfg.get("controls") or {}
    _print({
        "ok": True,
        "campaign": cfg["id"],
        "target": cfg["target"],
        "plugin": cfg.get("plugin"),
        "cases_total": total,
        "batch": cfg["batch"],
        "sensitivity": cfg["sensitivity"],
        "controls": {
            k: bool(controls.get(k)) if k != "probe_field" else controls.get(k)
            for k in ("positive", "negative", "probe_field")
        },
    }, 2048)
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    res = prune_artifacts(
        keep_jobs=args.keep,
        max_age_days=args.max_age_days,
        dry_run=bool(args.dry_run),
    )
    if args.full:
        _emit_json(res)
    else:
        size = len(json.dumps(res, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if size >= 2048:
            res.pop("pruned_jobs")
            res["roots"] = {
                name: {key: value for key, value in root.items() if key in (
                    "scanned", "removed_count", "kept_count", "freed_bytes"
                )}
                for name, root in res["roots"].items()
            }
            res["truncated"] = True
        _print(res)
    return 0


def cmd_lock(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        _print({"ok": False, "error": "lock run requires a command"})
        return 2
    with lab_lock():
        db.add_event("lock_run", {"cmd": " ".join(cmd)[:300]})
        rc = subprocess.run(cmd).returncode
    return int(rc)


def cmd_summary(args: argparse.Namespace) -> int:
    out = summary_json(args.job, max_bytes=args.max_bytes)
    _print(out, args.max_bytes)
    return 0 if out.get("ok") else 2


_TERMINAL = ("done", "failed", "cancelled", "budget_stop", "controls_failed")


def _resolve_campaign_arg(arg: str) -> str:
    p = Path(arg).expanduser()
    if p.exists():
        return str(p)
    for cand in (config.ROOT / "examples" / f"{arg}.yaml", config.ROOT / f"{arg}.yaml"):
        if cand.exists():
            return str(cand)
    return arg


def cmd_go(args: argparse.Namespace) -> int:
    yamls = list(args.yaml or [])
    if not yamls:
        _print({"ok": False, "error": "go requires a campaign yaml or template name",
                "next": "hvlabctl go examples/synthvid-valid-size-01.yaml"})
        return 4
    job_ids: list[str] = []
    try:
        for y in yamls:
            job = create_job(_resolve_campaign_arg(y), detach=True)
            job_ids.append(str(job["job_id"]))
    except CampaignError as e:
        _print({"ok": False, "error": f"input: {e}", "submitted": job_ids,
                "next": "fix campaign yaml and retry"})
        return 4
    except Exception as e:
        _print({"ok": False, "error": f"{type(e).__name__}: {e}", "submitted": job_ids,
                "next": "hvlabctl preflight"})
        return 3
    if not args.unattended:
        deadline = time.monotonic() + max(0.0, float(args.wait))
        step = 0
        while time.monotonic() < deadline:
            states = [(db.get_job(j) or {}).get("state") for j in job_ids]
            if all(s in _TERMINAL for s in states):
                break
            _poll_sleep(step)
            step += 1
    results = [go_result(j) for j in job_ids]
    rc = 0
    for r in results:
        if r.get("state") == "controls_failed":
            rc = max(rc, 2)
        elif r.get("state") == "failed":
            rc = max(rc, 3)
    if len(results) == 1 and not args.batch:
        _print(results[0], 2048)
    else:
        _print({"ok": rc == 0, "results": results}, 2048)
    return rc


def cmd_bench(args: argparse.Namespace) -> int:
    """Run an inline benchmark campaign with optional overrides and emit phase telemetry."""
    import tempfile

    import yaml

    src = Path(_resolve_campaign_arg(args.yaml))
    raw = yaml.safe_load(src.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        _print({"ok": False, "error": "campaign yaml must be a mapping"})
        return 4
    base_id = str(raw.get("id", "bench"))
    raw["id"] = f"{base_id}-bench"
    if args.cases is not None:
        raw["cases"] = int(args.cases)
        budget = dict(raw.get("budget") or {})
        budget["cases"] = int(args.cases)
        raw["budget"] = budget
    if args.batch is not None:
        raw["batch"] = int(args.batch)
    if args.storage is not None:
        raw["storage"] = str(args.storage)
    if args.guest is not None:
        raw["guest"] = str(args.guest)
    # Preserve relative asset paths when writing temp YAML outside campaign dir.
    for key in ("grammar", "seeds", "cases_from"):
        if raw.get(key) and not Path(str(raw[key])).is_absolute():
            cand = (src.parent / str(raw[key])).resolve()
            if cand.exists():
                raw[key] = str(cand)
    if isinstance(raw.get("controls"), dict):
        ctrls = dict(raw["controls"])
        for ck in ("positive", "negative"):
            if ctrls.get(ck) and not Path(str(ctrls[ck])).is_absolute():
                cand = (src.parent / str(ctrls[ck])).resolve()
                if cand.exists():
                    ctrls[ck] = str(cand)
        raw["controls"] = ctrls

    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
        yaml.safe_dump(raw, tf, allow_unicode=True, sort_keys=False)
        tmp_yaml = Path(tf.name)
    try:
        job = create_job(tmp_yaml, detach=False, run_inline=True)
        jid = str(job["job_id"])
        rc = run_job(jid)
    finally:
        try:
            tmp_yaml.unlink()
        except OSError:
            pass
    summary_p = config.job_dir(jid) / "summary.json"
    summary = json.loads(summary_p.read_text(encoding="utf-8")) if summary_p.exists() else {}
    timings_p = config.job_dir(jid) / "timings.jsonl"
    phases: dict[str, dict[str, Any]] = {}
    if timings_p.exists():
        for line in timings_p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ph = str(rec.get("phase", "?"))
            entry = phases.setdefault(ph, {"count": 0, "total_s": 0.0})
            entry["count"] += 1
            entry["total_s"] = round(entry["total_s"] + float(rec.get("duration_s", 0.0)), 4)
    out = {
        "ok": rc == 0 and summary.get("state") in ("done", "budget_stop"),
        "job_id": jid,
        "campaign": summary.get("campaign", raw["id"]),
        "guest": raw.get("guest", "l2"),
        "state": summary.get("state"),
        "cases_done": summary.get("cases_done", 0),
        "cases_total": summary.get("cases_total", 0),
        "metrics": summary.get("metrics", {}),
        "novelty": summary.get("novelty", {}),
        "counts": summary.get("counts", {}),
        "phases": phases,
    }
    _emit_json(out)
    return rc


def cmd_mcp_config(args: argparse.Namespace) -> int:
    """Print a copy-paste ARTEX MCP snippet without ever embedding the token."""
    host = str(args.host or "127.0.0.1")
    port = int(args.port or 8765)
    path = "/" + str(args.path or "/mcp").strip("/")
    url = f"http://{host}:{port}{path}"
    snippet = {
        "ok": True,
        "format": "artex",
        "mcp_url": url,
        "headers": {"Authorization": "Bearer ${HVLAB_MCP_TOKEN}"},
        "env": {"ARTEX_MCP_ALLOW_LOCAL": "1"},
        "token_file": "~/.config/hvlab/mcp_token",
        "note": "export HVLAB_MCP_TOKEN or chmod 600 ~/.config/hvlab/mcp_token; never store the plaintext token on disk",
    }
    _print(snippet)
    return 0


def cmd_maintenance(args: argparse.Namespace) -> int:
    from .maintenance import run_maintenance

    backend = None
    try:
        backend = get_backend()
    except Exception:
        backend = None
    res = run_maintenance(
        backend,
        dry_run=bool(getattr(args, "dry_run", False)),
        storage_threshold_gb=float(getattr(args, "storage_threshold_gb", 15.0)),
        container_ttl_s=int(getattr(args, "container_ttl_s", 3600)),
        heartbeat_ttl_s=float(getattr(args, "heartbeat_ttl_s", 300.0)),
    )
    _print(res, 4096)
    return 0 if res.get("ok") else 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hvlabctl", description="Hyper-V black-box harness control plane")
    p.add_argument("--version", action="version", version=f"hvlabctl {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("submit")
    sp.add_argument("yaml")
    sp.set_defaults(func=cmd_submit)

    sp = sub.add_parser("campaign")
    sp.add_argument("action", choices=["run"])
    sp.add_argument("yaml")
    sp.add_argument("--detach", action="store_true")
    sp.set_defaults(func=cmd_campaign)

    sp = sub.add_parser("status")
    sp.add_argument("job", nargs="?")
    sp.add_argument("--limit", type=int, default=10)
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("wait")
    sp.add_argument("job")
    sp.add_argument("--timeout", type=float, default=60.0)
    sp.set_defaults(func=cmd_wait)

    sp = sub.add_parser("jobs")
    sp.add_argument("--all", action="store_true")
    sp.add_argument("--active", action="store_true")
    sp.add_argument("--results", action="store_true")
    sp.add_argument("--resume", action="store_true")
    sp.add_argument("--campaign", help="filter by campaign id prefix")
    sp.add_argument("--state", help="filter by comma-separated states")
    sp.add_argument("--limit", type=int, default=10)
    sp.set_defaults(func=cmd_jobs)

    sp = sub.add_parser("inspect")
    sp.add_argument("job", nargs="?")
    sp.add_argument("case", nargs="?")
    sp.add_argument("--latest-signal", action="store_true")
    sp.add_argument("--max-bytes", type=int, default=8192)
    sp.set_defaults(func=cmd_inspect)

    sp = sub.add_parser("cancel")
    sp.add_argument("job")
    sp.set_defaults(func=cmd_cancel)

    guest_choices = list(config.GUESTS.keys())

    sp = sub.add_parser("preflight")
    sp.add_argument("--guest", choices=guest_choices, default=None)
    sp.set_defaults(func=cmd_preflight)

    sp = sub.add_parser("ensure")
    sp.add_argument("target", help="secureboot-off | secureboot-on | mok | "
                                   "sensitivity-status | sensitivity-none|pageheap|verifier|both | "
                                   "<checkpoint-name>")
    sp.add_argument("--guest", choices=guest_choices, default=None)
    sp.add_argument("--allow-reboot", action="store_true",
                    help="allow reboot-inclusive sensitivity toggle")
    sp.add_argument("--plugin", help="plugin manifest name for verifier/pageheap targets")
    sp.set_defaults(func=cmd_ensure)

    sp = sub.add_parser("ab-template", help="generate 3 sensitivity A/B campaigns")
    sp.add_argument("yaml")
    sp.add_argument("--cases", type=int, default=500)
    sp.add_argument("--out-dir", default="examples/ab")
    sp.set_defaults(func=cmd_ab_template)

    sp = sub.add_parser("minimize", help="budgeted minimization of a new host signal")
    sp.add_argument("job")
    sp.add_argument("case")
    sp.add_argument("--max-trials", type=int, default=20)
    sp.add_argument("--wall-min", type=float, default=10.0)
    sp.add_argument("--est-trial-s", type=float, default=25.0)
    sp.set_defaults(func=cmd_minimize)

    sp = sub.add_parser("checkpoint")
    sp.add_argument("action", choices=["save", "restore"])
    sp.add_argument("name")
    sp.add_argument("--guest", choices=guest_choices, default=None)
    sp.set_defaults(func=cmd_checkpoint)

    sp = sub.add_parser("collect")
    sp.add_argument("--guest", choices=guest_choices, default=None)
    sp.add_argument("--since")
    sp.add_argument("--out")
    sp.add_argument("--copy-dumps", action="store_true")
    sp.set_defaults(func=cmd_collect)

    sp = sub.add_parser("recover")
    sp.add_argument("--guest", choices=guest_choices, default=None)
    sp.add_argument("--reason", choices=["wedge", "bugcheck", "vmwp_crash"], default="wedge")
    sp.add_argument("--checkpoint")
    sp.add_argument("--allow-host-wide-recovery", action="store_true")
    sp.add_argument("--since")
    sp.add_argument("--copy-dumps", action="store_true")
    sp.add_argument("--no-collect", action="store_true")
    sp.set_defaults(func=cmd_recover)

    sp = sub.add_parser("lab-status", help="full L1 host and L2 fleet status")
    sp.add_argument("--full", action="store_true")
    sp.set_defaults(func=cmd_lab_status)

    sp = sub.add_parser("kd", help="KDNET status and live probe")
    sp.add_argument("action", choices=["status", "probe"])
    sp.add_argument("--timeout", type=float, default=15.0)
    sp.set_defaults(func=cmd_kd)

    sp = sub.add_parser("containers", help="Hyper-V isolation container status and smoke test")
    sp.add_argument("action", choices=["status", "smoke"])
    sp.add_argument("--image", choices=CONTAINER_SMOKE_IMAGES, default="nanoserver")
    sp.set_defaults(func=cmd_containers)

    sp = sub.add_parser("live-dump", help="capture a live user-mode full dump on L1 via ProcDump")
    sp.add_argument("--process", choices=["vmwp", "vmms", "vmcompute"], default="vmwp")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_live_dump)

    sp = sub.add_parser("ttd", help="Time Travel Debugging status and capture on L1")
    sp.add_argument("action", choices=["status", "capture"])
    sp.add_argument("--process", choices=["vmwp", "vmms", "vmcompute"], default="vmwp")
    sp.add_argument("--duration", type=int, default=10)
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_ttd)

    sp = sub.add_parser("triage")
    sp.add_argument("case_dir")
    sp.add_argument("--max-bytes", type=int, default=8192)
    sp.add_argument("--run-cdb", action="store_true")
    sp.set_defaults(func=cmd_triage)

    sp = sub.add_parser("export-repro", help="export a self-contained MSRC repro/report bundle for a case")
    sp.add_argument("job")
    sp.add_argument("case", help="case index, case_id, or case_sha256 (prefix ok)")
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_export_repro)

    sp = sub.add_parser("lock")
    sp.add_argument("action", choices=["run"])
    sp.add_argument("cmd", nargs=argparse.REMAINDER)
    sp.set_defaults(func=cmd_lock)

    sp = sub.add_parser("batch-summary")
    sp.add_argument("job")
    sp.add_argument("--max-bytes", type=int, default=2048)
    sp.set_defaults(func=cmd_summary)

    sp = sub.add_parser("metrics", help="aggregate operational metrics across jobs and CLI calls")
    sp.add_argument("--limit", type=int, default=8)
    sp.set_defaults(func=cmd_metrics)

    sp = sub.add_parser("mcp-config", help="print ARTEX MCP connection snippet with env placeholder")
    sp.add_argument("--format", choices=["artex"], default="artex")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8765)
    sp.add_argument("--path", default="/mcp")
    sp.set_defaults(func=cmd_mcp_config)

    sp = sub.add_parser("regression", help="check the simulated VM lifecycle")
    sp.add_argument("--sim", action="store_true", help="use the simulated Hyper-V backend (default)")
    sp.set_defaults(func=cmd_regression)

    sp = sub.add_parser("validate-signatures", help="validate the host event signature registry")
    sp.add_argument("path", nargs="?", type=Path, help="signature YAML file (defaults to signatures.yaml)")
    sp.set_defaults(func=cmd_validate_signatures)

    sp = sub.add_parser("validate", help="validate campaign YAML without touching the lab")
    sp.add_argument("yaml")
    sp.set_defaults(func=cmd_validate)

    sp = sub.add_parser("maintenance", help="recover stale running jobs/anomaly, reap containers, prune L1 storage")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--storage-threshold-gb", type=float, default=15.0)
    sp.add_argument("--container-ttl-s", type=int, default=3600)
    sp.add_argument("--heartbeat-ttl-s", type=float, default=300.0)
    sp.set_defaults(func=cmd_maintenance)

    sp = sub.add_parser("prune", help="prune staging and run artifacts for old terminal jobs")
    sp.add_argument("--keep", type=int, default=20)
    sp.add_argument("--max-age-days", type=float, default=None)
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--full", action="store_true", help="show the complete list of artifact paths")
    sp.set_defaults(func=cmd_prune)

    sp = sub.add_parser("go", help="submit + wait + summary in one call (design 6.2)")
    sp.add_argument("yaml", nargs="*")
    sp.add_argument("--batch", action="store_true", help="submit all yamls, wait for all")
    sp.add_argument("--wait", type=float, default=300.0)
    sp.add_argument("--unattended", action="store_true", help="submit and return immediately")
    sp.set_defaults(func=cmd_go)

    sp = sub.add_parser("bench", help="run an inline benchmark campaign and emit phase timings")
    sp.add_argument("yaml")
    sp.add_argument("--cases", type=int, default=None)
    sp.add_argument("--batch", type=int, default=None)
    sp.add_argument("--storage", choices=["full", "compact"], default=None)
    sp.add_argument("--guest", choices=guest_choices, default=None)
    sp.set_defaults(func=cmd_bench)

    sp = sub.add_parser("_run-job", help=argparse.SUPPRESS)
    sp.add_argument("job")
    sp.set_defaults(func=lambda a: run_job(a.job))

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "_run-job":
        return int(args.func(args))
    try:
        rc = int(args.func(args) or 0)
        if args.command in ("regression", "validate-signatures") or (args.command == "prune" and args.dry_run):
            return rc
        try:
            db.record_cli_call(args.command, _LAST_OUTPUT_BYTES, rc,
                               job_id=getattr(args, "job", None))
        except Exception:
            pass
        return rc
    except (KeyboardInterrupt, BackendError) as e:
        _print({"ok": False, "error": str(e)})
        return 2
    except Exception as e:
        _print({"ok": False, "error": f"{type(e).__name__}: {e}"})
        return 2
