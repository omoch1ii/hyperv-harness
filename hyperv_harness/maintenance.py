"""Disk/staging retention and stale-socket maintenance helpers."""
from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config
from .backend import cleanup_stale_mux
from .util import atomic_write_json, iso, now_utc, parse_iso

TERMINAL_STATES = ["done", "failed", "cancelled", "budget_stop", "controls_failed"]
_TERMINAL_SET = set(TERMINAL_STATES)
_JOB_METADATA_FILES = {
    "summary.json",
    "manifest.json",
    "state.json",
    "batch-summary.jsonl",
    "timings.jsonl",
    "preflight.json",
    "checkpoint.json",
    "progress.jsonl",
    "cases.jsonl",
}


def _dir_size(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file() or path.is_symlink():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for p in path.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def _remove_path(path: Path, root: Path) -> None:
    if not path.parent.is_relative_to(root) or path.parent.resolve() != path.parent:
        raise ValueError(f"refusing to prune outside the expected directory: {path}")
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _mtime_utc(path: Path) -> datetime:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        return now_utc()


def _parse_stamp_or_mtime(stamp: Any, fallback_path: Path) -> datetime:
    if stamp:
        try:
            return parse_iso(str(stamp))
        except ValueError:
            pass
    return _mtime_utc(fallback_path)


def _disk_job_is_active(job_dir: Path) -> bool:
    """Protect a job unless its state is terminal or the state file is absent."""
    sf = job_dir / "state.json"
    try:
        data = json.loads(sf.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict):
        return True
    st = data.get("state") or data.get("status")
    return str(st) not in _TERMINAL_SET


def _collect_db_jobs() -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Return (jobs_by_id, active_job_ids) from the harness SQLite DB."""
    path = config.db_path()
    try:
        path.stat()
    except FileNotFoundError:
        if path.is_symlink():
            raise
        return {}, set()
    # Read-write connection: maintenance now also repairs stale running rows and
    # stale lab_anomaly state (the old ?mode=ro connection could never do so).
    by_id: dict[str, dict[str, Any]] = {}
    active: set[str] = set()
    with closing(sqlite3.connect(str(path), timeout=30.0)) as conn:
        conn.row_factory = sqlite3.Row
        for row in conn.execute("SELECT job_id, state, finished_at, updated_at FROM jobs"):
            jid = str(row["job_id"])
            by_id[jid] = dict(row)
            if str(row["state"]) not in _TERMINAL_SET:
                active.add(jid)
    return by_id, active


def _rel_label(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return path.name


def _prune_jobs_root(
    jobs_root: Path,
    db_jobs: dict[str, dict[str, Any]],
    active_ids: set[str],
    *,
    keep: int,
    now: datetime,
    cutoff_s: float | None,
    dry_run: bool,
) -> tuple[dict[str, Any], list[str]]:
    removed: list[str] = []
    kept: list[str] = []
    skipped_active: list[str] = []
    pruned_job_ids: list[str] = []
    freed_bytes = 0

    if not jobs_root.exists():
        return {
            "path": str(jobs_root),
            "scanned": 0,
            "removed": [],
            "removed_count": 0,
            "kept": [],
            "kept_count": 0,
            "skipped_active": [],
            "freed_bytes": 0,
        }, []

    entries = sorted(jobs_root.iterdir(), key=lambda p: p.name)
    candidates: list[tuple[datetime, str, Path]] = []
    for p in entries:
        jid = p.name
        if jid in active_ids or (p.is_dir() and _disk_job_is_active(p)):
            active_ids.add(jid)
            skipped_active.append(jid)
            kept.append(jid)
            continue
        row = db_jobs.get(jid)
        stamp = (row.get("finished_at") or row.get("updated_at")) if row else None
        ts = _parse_stamp_or_mtime(stamp, p)
        candidates.append((ts, jid, p))

    # Newest first so index < keep retains the most recent entries.
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)

    for idx, (ts, jid, p) in enumerate(candidates):
        beyond_keep = idx >= keep
        too_old = cutoff_s is not None and (now - ts).total_seconds() > cutoff_s
        if not (beyond_keep or too_old):
            kept.append(jid)
            continue

        if p.is_file() or p.is_symlink():
            size = _dir_size(p)
            if not dry_run:
                _remove_path(p, jobs_root)
            freed_bytes += size
            removed.append(jid)
            pruned_job_ids.append(jid)
            continue

        # Directory under jobs/: preserve metadata files when present and prune staging/.
        has_metadata = any((p / name).exists() for name in _JOB_METADATA_FILES)
        if has_metadata:
            staging = p / "staging"
            if staging.exists():
                size = _dir_size(staging)
                if not dry_run:
                    _remove_path(staging, jobs_root)
                freed_bytes += size
                removed.append(_rel_label(staging, jobs_root))
                pruned_job_ids.append(jid)
            else:
                kept.append(jid)
        else:
            size = _dir_size(p)
            if not dry_run:
                _remove_path(p, jobs_root)
            freed_bytes += size
            removed.append(jid)
            pruned_job_ids.append(jid)

    return {
        "path": str(jobs_root),
        "scanned": len(entries),
        "removed": removed,
        "removed_count": len(removed),
        "kept": kept,
        "kept_count": len(kept),
        "skipped_active": skipped_active,
        "freed_bytes": freed_bytes,
    }, pruned_job_ids


def _iter_run_entries(runs_root: Path) -> list[tuple[str, Path]]:
    """Return (job_id_hint, path) items under runs/ (handles runs/<campaign>/<job_id> and flat items)."""
    items: list[tuple[str, Path]] = []
    if not runs_root.exists():
        return items
    for child in sorted(runs_root.iterdir(), key=lambda p: p.name):
        if child.name == "_probes":
            # Probe bundles are pruned separately via _prune_probes_root.
            continue
        if child.is_file() or child.is_symlink():
            items.append((child.name, child))
            continue
        sub_dirs = [sub for sub in sorted(child.iterdir(), key=lambda p: p.name) if sub.is_dir()]
        is_leaf_run = (child / "archive-manifest.json").exists() or not sub_dirs
        if is_leaf_run:
            items.append((child.name, child))
        else:
            for sub in sorted(child.iterdir(), key=lambda p: p.name):
                items.append((sub.name, sub))
    return items


def _prune_runs_root(
    runs_root: Path,
    db_jobs: dict[str, dict[str, Any]],
    active_ids: set[str],
    *,
    keep: int,
    now: datetime,
    cutoff_s: float | None,
    dry_run: bool,
) -> tuple[dict[str, Any], list[str]]:
    removed: list[str] = []
    kept: list[str] = []
    skipped_active: list[str] = []
    pruned_job_ids: list[str] = []
    freed_bytes = 0

    entries = _iter_run_entries(runs_root)
    if not entries:
        return {
            "path": str(runs_root),
            "scanned": 0,
            "removed": [],
            "removed_count": 0,
            "kept": [],
            "kept_count": 0,
            "skipped_active": [],
            "freed_bytes": 0,
        }, []

    candidates: list[tuple[datetime, str, str, Path]] = []
    for jid, p in entries:
        rel = _rel_label(p, runs_root)
        if jid in active_ids:
            skipped_active.append(rel)
            kept.append(rel)
            continue
        row = db_jobs.get(jid)
        stamp = (row.get("finished_at") or row.get("updated_at")) if row else None
        ts = _parse_stamp_or_mtime(stamp, p)
        candidates.append((ts, rel, jid, p))

    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)

    for idx, (ts, rel, jid, p) in enumerate(candidates):
        beyond_keep = idx >= keep
        too_old = cutoff_s is not None and (now - ts).total_seconds() > cutoff_s
        if not (beyond_keep or too_old):
            kept.append(rel)
            continue
        size = _dir_size(p)
        if not dry_run:
            _remove_path(p, runs_root)
            parent = p.parent
            if parent != runs_root and parent.is_dir():
                try:
                    if not any(parent.iterdir()):
                        parent.rmdir()
                except OSError:
                    pass
        freed_bytes += size
        removed.append(rel)
        pruned_job_ids.append(jid)

    return {
        "path": str(runs_root),
        "scanned": len(entries),
        "removed": removed,
        "removed_count": len(removed),
        "kept": kept,
        "kept_count": len(kept),
        "skipped_active": skipped_active,
        "freed_bytes": freed_bytes,
    }, pruned_job_ids


def _prune_collect_root(
    collect_root: Path,
    *,
    keep: int,
    now: datetime,
    cutoff_s: float | None,
    dry_run: bool,
) -> dict[str, Any]:
    removed: list[str] = []
    kept: list[str] = []
    freed_bytes = 0

    if not collect_root.exists():
        return {
            "path": str(collect_root),
            "scanned": 0,
            "removed": [],
            "removed_count": 0,
            "kept": [],
            "kept_count": 0,
            "skipped_active": [],
            "freed_bytes": 0,
        }

    entries = list(collect_root.iterdir())
    candidates: list[tuple[datetime, str, Path]] = [
        (_mtime_utc(p), p.name, p) for p in entries
    ]
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)

    for idx, (ts, name, p) in enumerate(candidates):
        beyond_keep = idx >= keep
        too_old = cutoff_s is not None and (now - ts).total_seconds() > cutoff_s
        if not (beyond_keep or too_old):
            kept.append(name)
            continue
        size = _dir_size(p)
        if not dry_run:
            _remove_path(p, collect_root)
        freed_bytes += size
        removed.append(name)

    return {
        "path": str(collect_root),
        "scanned": len(entries),
        "removed": removed,
        "removed_count": len(removed),
        "kept": kept,
        "kept_count": len(kept),
        "skipped_active": [],
        "freed_bytes": freed_bytes,
    }


def _prune_probes_root(
    probes_root: Path,
    *,
    keep: int,
    now: datetime,
    cutoff_s: float | None,
    dry_run: bool,
) -> dict[str, Any]:
    removed: list[str] = []
    kept: list[str] = []
    freed_bytes = 0
    if not probes_root.exists():
        return {
            "path": str(probes_root),
            "scanned": 0,
            "removed": [],
            "removed_count": 0,
            "kept": [],
            "kept_count": 0,
            "skipped_active": [],
            "freed_bytes": 0,
        }
    entries = sorted(
        [p for p in probes_root.iterdir() if p.is_dir() or p.is_file()],
        key=lambda p: (_mtime_utc(p), p.name),
        reverse=True,
    )
    for idx, p in enumerate(entries):
        ts = _mtime_utc(p)
        beyond_keep = idx >= keep
        too_old = cutoff_s is not None and (now - ts).total_seconds() > cutoff_s
        if not (beyond_keep or too_old):
            kept.append(p.name)
            continue
        size = _dir_size(p)
        if not dry_run:
            _remove_path(p, probes_root)
        freed_bytes += size
        removed.append(p.name)
    return {
        "path": str(probes_root),
        "scanned": len(entries),
        "removed": removed,
        "removed_count": len(removed),
        "kept": kept,
        "kept_count": len(kept),
        "skipped_active": [],
        "freed_bytes": freed_bytes,
    }


def prune_artifacts(
    keep_jobs: int = 20,
    max_age_days: float | None = None,
    dry_run: bool = False,
    *,
    keep_runs: int | None = None,
    keep_collect: int | None = None,
    keep_probes: int | None = None,
    include_jobs: bool = True,
    include_runs: bool = True,
    include_collect: bool = True,
    include_probes: bool = True,
) -> dict[str, Any]:
    """Safely prune old artifacts under jobs/, runs/, runs/_probes/, and .state/collect/.

    Summary metadata under jobs/<job_id>/ (summary.json, manifest.json,
    state.json, batch-summary.jsonl, timings.jsonl, etc.) is preserved while
    staging/ and old runs/ or .state/collect/ entries are pruned.
    Active/running jobs (in SQLite or state.json on disk) are never deleted.
    """
    keep_jobs = max(0, int(keep_jobs))
    eff_keep_runs = keep_jobs if keep_runs is None else max(0, int(keep_runs))
    eff_keep_collect = keep_jobs if keep_collect is None else max(0, int(keep_collect))
    eff_keep_probes = keep_jobs if keep_probes is None else max(0, int(keep_probes))
    now = now_utc()
    cutoff_s = float(max_age_days) * 86400.0 if max_age_days is not None else None

    jobs_root = config.jobs_dir()
    runs_root = config.runs_dir()
    probes_root = runs_root / "_probes"
    collect_root = config.state_dir() / "collect"
    for root, include in (
        (jobs_root, include_jobs or include_runs),
        (runs_root, include_runs),
        (probes_root, include_probes),
        (collect_root, include_collect),
    ):
        if include and root.resolve() != root:
            raise ValueError(f"refusing to prune a redirected directory: {root}")

    db_jobs, active_ids = _collect_db_jobs() if include_jobs or include_runs else ({}, set())
    # Protect jobs found on disk as well as those in SQLite.
    if (include_jobs or include_runs) and jobs_root.exists():
        for p in jobs_root.iterdir():
            if p.is_dir() and _disk_job_is_active(p):
                active_ids.add(p.name)

    def empty_root(p: Path) -> dict[str, Any]:
        return {
            "path": str(p),
            "scanned": 0,
            "removed": [],
            "removed_count": 0,
            "kept": [],
            "kept_count": 0,
            "skipped_active": [],
            "freed_bytes": 0,
        }

    pruned_job_set: list[str] = []
    seen_pruned: set[str] = set()

    if include_jobs:
        jobs_summary, jobs_pruned = _prune_jobs_root(
            jobs_root,
            db_jobs,
            active_ids,
            keep=keep_jobs,
            now=now,
            cutoff_s=cutoff_s,
            dry_run=bool(dry_run),
        )
        for jid in jobs_pruned:
            if jid not in seen_pruned:
                seen_pruned.add(jid)
                pruned_job_set.append(jid)
    else:
        jobs_summary = empty_root(jobs_root)

    if include_runs:
        runs_summary, runs_pruned = _prune_runs_root(
            runs_root,
            db_jobs,
            active_ids,
            keep=eff_keep_runs,
            now=now,
            cutoff_s=cutoff_s,
            dry_run=bool(dry_run),
        )
        for jid in runs_pruned:
            if jid not in seen_pruned:
                seen_pruned.add(jid)
                pruned_job_set.append(jid)
    else:
        runs_summary = empty_root(runs_root)

    if include_collect:
        collect_summary = _prune_collect_root(
            collect_root,
            keep=eff_keep_collect,
            now=now,
            cutoff_s=cutoff_s,
            dry_run=bool(dry_run),
        )
    else:
        collect_summary = empty_root(collect_root)

    if include_probes:
        probes_summary = _prune_probes_root(
            probes_root,
            keep=eff_keep_probes,
            now=now,
            cutoff_s=cutoff_s,
            dry_run=bool(dry_run),
        )
    else:
        probes_summary = empty_root(probes_root)

    freed_bytes = (
        jobs_summary["freed_bytes"]
        + runs_summary["freed_bytes"]
        + collect_summary["freed_bytes"]
        + probes_summary["freed_bytes"]
    )
    mux_cleaned = 0 if dry_run else cleanup_stale_mux()

    return {
        "ok": True,
        "dry_run": bool(dry_run),
        "keep_jobs": keep_jobs,
        "keep_runs": eff_keep_runs,
        "keep_collect": eff_keep_collect,
        "keep_probes": eff_keep_probes,
        "max_age_days": max_age_days,
        "pruned_jobs": pruned_job_set,
        "pruned_count": len(pruned_job_set),
        "freed_bytes": freed_bytes,
        "mux_cleaned": mux_cleaned,
        "roots": {
            "jobs": jobs_summary,
            "runs": runs_summary,
            "probes": probes_summary,
            "collect": collect_summary,
        },
    }


# ---------------------------------------------------------------------------
# Phase D-4: automated maintenance / recovery
# ---------------------------------------------------------------------------
def _db_connect_rw():
    init_db = None
    try:
        from . import db as _db
        init_db = _db.init_db
    except Exception:
        pass
    path = config.db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if init_db is not None:
        try:
            init_db()
        except Exception:
            pass
    conn = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _record_maintenance_event(conn: sqlite3.Connection, kind: str, detail: dict[str, Any], job_id: str | None = None) -> None:
    try:
        conn.execute(
            "INSERT INTO events(ts, job_id, kind, detail) VALUES (?,?,?,?)",
            (now_utc().isoformat().replace("+00:00", "Z"), job_id, kind,
             json.dumps(detail, ensure_ascii=False, sort_keys=True)),
        )
    except Exception:
        pass


def recover_stale_running(
    heartbeat_ttl_s: float = 300.0,
    *,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Mark dead-runner running jobs as failed (runner_died).

    A row is stale only when (a) its runner_pid is no longer alive AND
    (b) its updated_at/heartbeat is older than heartbeat_ttl_s.  This avoids
    racing a freshly starting runner.
    """
    from . import db as _db

    now_dt = now or now_utc()
    fixed: list[dict[str, Any]] = []
    checked = 0
    skipped: list[str] = []
    if not config.db_path().exists():
        return {"ok": True, "checked": 0, "fixed": [], "skipped": [], "dry_run": dry_run, "ts": iso()}
    conn = _db_connect_rw()
    try:
        rows = list(conn.execute(
            "SELECT job_id, state, runner_pid, updated_at, error FROM jobs WHERE state='running'"
        ))
        for row in rows:
            checked += 1
            jid = str(row["job_id"])
            pid = row["runner_pid"]
            alive = False
            try:
                alive = _db.runner_alive_for(int(pid) if pid is not None else None, jid)
            except Exception:
                alive = False
            age_s: float | None = None
            if row["updated_at"]:
                try:
                    age_s = (now_dt - parse_iso(str(row["updated_at"]))).total_seconds()
                except Exception:
                    age_s = None
            # Also consider heartbeat.json if it names this job.
            hb = config.state_dir() / "heartbeat.json"
            if age_s is None and hb.exists():
                try:
                    hbd = json.loads(hb.read_text(encoding="utf-8"))
                    if hbd.get("job_id") == jid and hbd.get("ts"):
                        age_s = (now_dt - parse_iso(str(hbd["ts"]))).total_seconds()
                except Exception:
                    pass
            if alive or age_s is None or age_s <= max(1.0, float(heartbeat_ttl_s)):
                skipped.append(jid)
                continue
            entry = {"job_id": jid, "runner_pid": pid, "age_s": round(float(age_s), 3),
                     "old_error": row["error"]}
            fixed.append(entry)
            if dry_run:
                continue
            finished = iso(now_dt)
            conn.execute(
                "UPDATE jobs SET state='failed', finished_at=?, updated_at=?, error=?, runner_pid=NULL WHERE job_id=? AND state='running'",
                (finished, finished, "runner_died", jid),
            )
            _record_maintenance_event(conn, "stale_runner_reaped", entry, jid)
            # Keep job state.json in sync.
            try:
                sp = config.job_dir(jid) / "state.json"
                if sp.exists():
                    st = json.loads(sp.read_text(encoding="utf-8"))
                    if isinstance(st, dict):
                        st["status"] = "failed"
                        st["state"] = "failed"
                        st["error"] = "runner_died"
                        st["finished_at"] = finished
                        atomic_write_json(sp, st)
            except Exception:
                pass
    finally:
        conn.close()
    return {"ok": True, "checked": checked, "fixed": fixed, "fixed_count": len(fixed),
            "skipped": skipped, "dry_run": dry_run, "ts": iso()}


def recover_stale_lab_anomaly(
    backend: Any = None,
    *,
    check_health: Any = None,
    stale_after_s: float = 300.0,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Clear a stale .state/lab_anomaly.json only after L1/L2 health passes."""
    p = config.state_dir() / "lab_anomaly.json"
    if not p.exists():
        return {"ok": True, "cleared": False, "reason": "no_anomaly_file", "ts": iso()}
    now_dt = now or now_utc()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        data = {"reason": "unreadable anomaly record"}
    age_s: float | None = None
    if isinstance(data, dict) and data.get("ts"):
        try:
            age_s = (now_dt - parse_iso(str(data["ts"]))).total_seconds()
        except Exception:
            age_s = None
    if age_s is None:
        try:
            age_s = (now_dt - _mtime_utc(p)).total_seconds()
        except Exception:
            age_s = None
    if age_s is not None and age_s <= max(0.0, float(stale_after_s)):
        return {"ok": True, "cleared": False, "reason": "not_stale",
                "age_s": round(float(age_s), 3), "ts": iso()}
    health_ok = False
    health_detail: dict[str, Any] = {}
    if callable(check_health):
        try:
            hv = check_health()
            health_ok = bool(hv.get("ok")) if isinstance(hv, dict) else bool(hv)
            health_detail = hv if isinstance(hv, dict) else {"ok": health_ok}
        except Exception as exc:
            health_detail = {"ok": False, "error": str(exc)}
    elif backend is not None:
        try:
            hv = backend.preflight()
            health_ok = bool(hv.get("ok"))
            health_detail = {"ok": health_ok, "error": hv.get("error")}
        except Exception as exc:
            health_detail = {"ok": False, "error": str(exc)}
    if not health_ok:
        return {"ok": False, "cleared": False, "reason": "health_check_failed",
                "anomaly": data, "health": health_detail, "ts": iso()}
    if not dry_run:
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        try:
            from . import db as _db
            _db.add_event("maintenance_cleared_lab_anomaly", {"anomaly": data})
        except Exception:
            pass
    return {"ok": True, "cleared": True, "dry_run": dry_run,
            "anomaly": data, "health": health_detail, "ts": iso()}


def reap_orphan_containers(
    backend: Any,
    *,
    label_prefix: str = "hvlab-",
    ttl_s: int = 3600,
    dry_run: bool = False,
) -> dict[str, Any]:
    if backend is None or not hasattr(backend, "reap_orphan_containers"):
        return {"ok": False, "removed": [], "removed_count": 0, "reason": "backend_unavailable", "ts": iso()}
    try:
        res = backend.reap_orphan_containers(
            label_prefix=label_prefix, ttl_s=int(ttl_s), dry_run=bool(dry_run)
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc), "removed": [], "removed_count": 0, "ts": iso()}
    return res if isinstance(res, dict) else {"ok": True, "removed": [], "removed_count": 0}


def check_l1_storage(
    backend: Any,
    *,
    threshold_gb: float = 15.0,
    auto_prune: bool = True,
    keep_days: float = 7.0,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Monitor L1 minidump/WER/AVHDX and prune or pause campaigns below threshold."""
    if backend is None or not hasattr(backend, "l1_storage_status"):
        return {"ok": False, "free_gb": None, "paused": False, "reason": "backend_unavailable", "ts": iso()}
    try:
        status = backend.l1_storage_status()
    except Exception as exc:
        return {"ok": False, "error": str(exc), "paused": False, "ts": iso()}
    if not isinstance(status, dict):
        return {"ok": False, "error": "invalid l1 storage status", "free_gb": None,
                "paused": False, "ts": iso()}
    raw_free = status.get("free_gb")
    try:
        free_gb = float(raw_free) if raw_free is not None else -1.0
    except (TypeError, ValueError):
        free_gb = -1.0
    low = free_gb >= 0 and free_gb < float(threshold_gb)
    pruned = None
    if low and auto_prune and not dry_run:
        try:
            pruned = backend.prune_l1_storage(keep_days=keep_days, dry_run=False)
            # AVHDX / old checkpoint merge (D-2 + D-4 storage remediation).
            try:
                if hasattr(backend, "checkpoint_prune"):
                    pruned["checkpoint_prune"] = backend.checkpoint_prune(
                        max_snapshots=1, max_avhdx_gb=float(threshold_gb)
                    )
            except Exception as exc:
                pruned["checkpoint_prune_error"] = str(exc)
            try:
                status_obj = backend.l1_storage_status()
                raw_free = status_obj.get("free_gb") if isinstance(status_obj, dict) else None
                if raw_free is not None:
                    free_gb = float(raw_free)
            except Exception:
                pass
        except Exception as exc:
            pruned = {"ok": False, "error": str(exc)}
    paused = free_gb >= 0 and free_gb < float(threshold_gb)
    return {
        "ok": not paused,
        "free_gb": free_gb,
        "threshold_gb": float(threshold_gb),
        "paused": paused,
        "low_disk": low,
        "auto_pruned": pruned,
        "status": status,
        "ts": iso(),
    }


def run_maintenance(
    backend: Any = None,
    *,
    heartbeat_ttl_s: float = 300.0,
    anomaly_stale_after_s: float = 300.0,
    storage_threshold_gb: float = 15.0,
    container_ttl_s: int = 3600,
    dry_run: bool = False,
    check_health: Any = None,
) -> dict[str, Any]:
    """One-shot operational maintenance tick used by cron/unattended runs."""
    stale = recover_stale_running(heartbeat_ttl_s=heartbeat_ttl_s, dry_run=dry_run)
    anomaly = recover_stale_lab_anomaly(
        backend, check_health=check_health, stale_after_s=anomaly_stale_after_s, dry_run=dry_run
    )
    containers = reap_orphan_containers(backend, ttl_s=container_ttl_s, dry_run=dry_run)
    storage = check_l1_storage(
        backend, threshold_gb=storage_threshold_gb, auto_prune=not dry_run, dry_run=dry_run
    )
    cp_prune: dict[str, Any] = {"ok": True, "skipped": True}
    if backend is None:
        cp_prune = {"ok": False, "reason": "backend_unavailable"}
    elif hasattr(backend, "checkpoint_prune") and not dry_run:
        # Only prune checkpoints when AVHDX growth or low disk warrants it —
        # never unconditionally delete the lab's curated checkpoints.
        raw_status = storage.get("status")
        status = raw_status if isinstance(raw_status, dict) else {}
        try:
            raw_avhdx = status.get("avhdx_bytes")
            avhdx_gb = (float(raw_avhdx) if raw_avhdx is not None else 0.0) / (1024 ** 3)
        except (TypeError, ValueError):
            avhdx_gb = 0.0
        if storage.get("low_disk") or avhdx_gb > storage_threshold_gb:
            try:
                cp_prune = backend.checkpoint_prune(
                    max_snapshots=1, max_avhdx_gb=storage_threshold_gb
                )
            except Exception as exc:
                cp_prune = {"ok": False, "error": str(exc)}
    ok = bool(
        stale.get("ok") and anomaly.get("ok") and containers.get("ok")
        and storage.get("ok") and cp_prune.get("ok", True)
    )
    return {
        "ok": ok,
        "stale_running": stale,
        "lab_anomaly": anomaly,
        "orphan_containers": containers,
        "l1_storage": storage,
        "checkpoint_prune": cp_prune,
        "ts": iso(),
    }
