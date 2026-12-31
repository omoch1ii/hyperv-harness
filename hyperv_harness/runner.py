from __future__ import annotations

import contextlib
import copy
import fcntl
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, TextIO

from . import config, db
from .adaptive import AdaptiveExplorer
from .backend import BackendError, BaseBackend, as_list, cleanup_stale_mux, get_backend
from .campaign import CampaignError, build_cases, load_campaign, load_cases
from .mutator import effective_param_sig, load_seeds, write_cases_jsonl

try:
    import yaml as _yaml
except Exception:  # pragma: no cover
    _yaml = None
from .archive import Archive, novelty_key
from .manifest_export import export_job_audit_manifest
from .oracle import (
    DEFAULT_KNOWN_SIGNATURES,
    classify_case,
    load_registry,
    repro_assessment,
)
from .telemetry import record_phase
from .util import (
    append_jsonl_fsync,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    canonical_bytes_for_case,
    compact_json,
    ensure_dir,
    file_sha256,
    iso,
    last_progress_by_index,
    now_utc,
    parse_iso,
    sha256_bytes,
)


def new_job_id() -> str:
    stamp = now_utc().strftime("%Y%m%dT%H%M%SZ")
    return f"job-{stamp}-{secrets.token_hex(3)}"


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(config.harness_home()))
    except ValueError:
        return str(path)


_HEARTBEAT_LAST: dict[str, float] = {}


def write_heartbeat(job_id: str, state: dict[str, Any], force: bool = False) -> None:
    """Slice 1: .state/heartbeat.json, refreshed at most every 10s unless forced."""
    now = time.monotonic()
    if not force and now - _HEARTBEAT_LAST.get(job_id, 0.0) < 10.0:
        return
    _HEARTBEAT_LAST[job_id] = now
    ensure_dir(config.state_dir())
    atomic_write_json(
        config.state_dir() / "heartbeat.json",
        {
            "job_id": job_id,
            "state": state.get("status", "running"),
            "cases_done": int(state.get("cases_done", 0)),
            "cases_total": int(state.get("cases_total", 0)),
            "last_op_index": state.get("resume_cursor"),
            "recoveries": int(state.get("recoveries", 0)),
            "pid": os.getpid(),
            "ts": iso(),
        },
    )


@contextlib.contextmanager
def lab_lock():
    """Single-lab exclusive flock. Every host-wide lab-mutating operation
    (ensure, recover, checkpoint, reboot, minimize) must hold this;
    read-only status/inspect do not."""
    ensure_dir(config.state_dir())
    lock_f = open(config.lock_path(), "a+")
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
        finally:
            lock_f.close()


@contextlib.contextmanager
def guest_lock(guest_id: str):
    """Multi-guest lock: shared on host lab.lock + exclusive on per-guest lock.

    Blocks when a host-wide exclusive lab_lock() is held; allows independent
    guests (e.g. l2 and l2-vtpm) to run concurrently while strictly
    serializing jobs targeting the same guest.
    """
    ensure_dir(config.state_dir())
    safe_gid = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in str(guest_id or "l2"))
    multi = os.environ.get("HVLAB_MULTI_GUEST", "1") != "0"
    host_f = open(config.lock_path(), "a+")
    guest_f = None
    try:
        fcntl.flock(host_f.fileno(), fcntl.LOCK_SH if multi else fcntl.LOCK_EX)
        guest_f = open(config.state_dir() / f"guest-{safe_gid}.lock", "a+")
        fcntl.flock(guest_f.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        if guest_f is not None:
            try:
                fcntl.flock(guest_f.fileno(), fcntl.LOCK_UN)
            finally:
                guest_f.close()
        try:
            fcntl.flock(host_f.fileno(), fcntl.LOCK_UN)
        finally:
            host_f.close()


class BatchIOBuffer:
    """Buffers progress JSONL, compact negative records, and SQLite verdicts per batch."""

    def __init__(self, job_id: str, campaign_id: str, storage: str = "full", flush_every: int = 50) -> None:
        self.job_id = job_id
        self.campaign_id = campaign_id
        self.storage = storage
        self.flush_every = max(1, int(flush_every))
        self.progress_path = config.job_dir(job_id) / "progress.jsonl"
        self.negatives_path = config.runs_dir() / campaign_id / job_id / "negatives.jsonl"
        self._progress_fh: TextIO | None = None
        self._negatives_fh: TextIO | None = None
        self._pending_db: list[dict[str, Any]] = []
        self._since_fsync = 0
        self.io_s = 0.0

    def __enter__(self) -> "BatchIOBuffer":
        ensure_dir(self.progress_path.parent)
        self._progress_fh = open(self.progress_path, "a", encoding="utf-8")
        if self.storage == "compact":
            ensure_dir(self.negatives_path.parent)
            self._negatives_fh = open(self.negatives_path, "a", encoding="utf-8")
        return self

    def append_progress(self, rec: dict[str, Any], *, force_fsync: bool = False) -> None:
        assert self._progress_fh is not None
        line = json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        self._progress_fh.write(line)
        self._since_fsync += 1
        if force_fsync:
            self.flush(fsync=True)

    def append_negative(self, rec: dict[str, Any]) -> None:
        if self._negatives_fh is None:
            ensure_dir(self.negatives_path.parent)
            self._negatives_fh = open(self.negatives_path, "a", encoding="utf-8")
        line = json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        self._negatives_fh.write(line)

    def queue_verdict(self, row: dict[str, Any], *, force_flush: bool = False) -> None:
        self._pending_db.append(row)
        if force_flush or len(self._pending_db) >= self.flush_every:
            self.flush(fsync=True)

    def flush(self, *, fsync: bool = True) -> None:
        t0 = time.monotonic()
        if self._progress_fh is not None:
            self._progress_fh.flush()
            if fsync:
                try:
                    os.fsync(self._progress_fh.fileno())
                except OSError:
                    pass
        if self._negatives_fh is not None:
            self._negatives_fh.flush()
            if fsync:
                try:
                    os.fsync(self._negatives_fh.fileno())
                except OSError:
                    pass
        if self._pending_db:
            rows = self._pending_db
            self._pending_db = []
            db.record_verdicts_batch(self.job_id, rows)
        if fsync:
            self._since_fsync = 0
        self.io_s += time.monotonic() - t0

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.flush(fsync=True)
        finally:
            if self._progress_fh is not None:
                try:
                    self._progress_fh.close()
                except OSError:
                    pass
                self._progress_fh = None
            if self._negatives_fh is not None:
                try:
                    self._negatives_fh.close()
                except OSError:
                    pass
                self._negatives_fh = None


@contextlib.contextmanager
def _dispatch_lock():
    """Short flock serializing runner check-and-spawn to prevent missed wakeups."""
    ensure_dir(config.state_dir())
    lock_f = open(config.state_dir() / "dispatch.lock", "a+")
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
        finally:
            lock_f.close()


def _dispatch_next_queued(exclude_job_id: str | None = None) -> dict[str, Any] | None:
    """Spawn runners for queued jobs on idle guests (or 1 global when multi-guest off)."""
    with _dispatch_lock():
        runnable = db.next_runnable_queued_jobs(exclude_job_id=exclude_job_id)
        if not runnable:
            return None
        first: dict[str, Any] | None = None
        for nxt in runnable:
            jid = str(nxt["job_id"])
            pid = spawn_runner(jid)
            info = {"job_id": jid, "pid": pid, "campaign": nxt["campaign_id"], "guest": nxt.get("guest", "l2")}
            if first is None:
                first = info
        return first


def lab_anomaly() -> dict[str, Any] | None:
    """Persisted lab-abnormality record. While present, new jobs do
    not start; only an explicit successful recover clears it."""
    p = config.state_dir() / "lab_anomaly.json"
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"reason": "unreadable anomaly record"}
    except (json.JSONDecodeError, OSError):
        return {"reason": "unreadable anomaly record"}


def set_lab_anomaly(reason: str, detail: dict[str, Any] | None = None) -> None:
    ensure_dir(config.state_dir())
    atomic_write_json(
        config.state_dir() / "lab_anomaly.json",
        {"reason": reason, "detail": detail or {}, "ts": iso()},
    )
    db.add_event("lab_anomaly_set", {"reason": reason})


def clear_lab_anomaly() -> None:
    p = config.state_dir() / "lab_anomaly.json"
    try:
        p.unlink()
        db.add_event("lab_anomaly_cleared", {})
    except FileNotFoundError:
        pass


def compute_metrics(job_id: str, state: dict[str, Any]) -> dict[str, Any]:
    counts = db.verdict_counts(job_id)
    done = sum(counts.values())
    started = state.get("run_started_monotonic")
    wall_s: float | None = None
    now_m = time.monotonic()
    if started is not None and now_m >= float(started):
        wall_s = round(max(0.0, now_m - float(started)), 3)
    elif state.get("started_at"):
        try:
            wall_s = round(max(0.0, (now_utc() - parse_iso(str(state["started_at"]))).total_seconds()), 3)
        except Exception:
            wall_s = None
    recovery_s = float(state.get("recovery_s", 0.0))
    l2_exec_s = float(state.get("l2_exec_s", 0.0))
    l1_collect_s = float(state.get("l1_collect_s", 0.0))
    io_s = float(state.get("io_s", 0.0))
    exec_s = l2_exec_s if l2_exec_s > 0.0 else (max(0.0, wall_s - recovery_s) if wall_s is not None else 0.0)
    novelty = state.get("novelty") or {}
    new_keys = int(novelty.get("new_keys", 0))
    return {
        "cases": done,
        "wall_s": wall_s,
        "cases_per_min": round(done * 60.0 / wall_s, 3) if wall_s else None,
        "exec_cases_per_min": round(done * 60.0 / exec_s, 3) if exec_s > 0 else None,
        "novelty_per_100_cases": round(new_keys * 100.0 / done, 3) if done else 0.0,
        "recoveries": int(state.get("recoveries", 0)),
        "recovery_s": round(recovery_s, 3),
        "l2_exec_s": round(l2_exec_s, 3),
        "l1_collect_s": round(l1_collect_s, 3),
        "io_s": round(io_s, 3),
        "session_stats": state.get("session_stats") or {},
        "storage_mode": state.get("storage_mode", "full"),
        "inconclusive_rate": round(counts.get("inconclusive", 0) / done, 6) if done else 0.0,
    }


def _load_control_params(path: str) -> dict[str, Any]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        data = _yaml.safe_load(text) if _yaml else None
    elif p.suffix.lower() == ".jsonl":
        data = json.loads(text.splitlines()[0]) if text.splitlines() else {}
    else:
        data = json.loads(text)
    if isinstance(data, dict) and isinstance(data.get("params"), dict):
        return dict(data["params"])
    if isinstance(data, dict):
        return dict(data)
    raise CampaignError(f"control case must be a mapping: {p}")


def _control_case(cfg: dict[str, Any], params: dict[str, Any], label: str) -> dict[str, Any]:
    return {
        "index": -1,
        "case_id": f"control-{label}",
        "case_sha256": "control-" + label,
        "target": cfg.get("target"),
        "params": params,
    }


def _run_one(backend: BaseBackend, job_id: str, cfg: dict[str, Any],
             case: dict[str, Any]) -> dict[str, Any]:
    for result in backend.iter_execute_batch(job_id, cfg, [case], -1):
        return result
    return {"rc": None, "error": "no result from backend"}


def run_controls(job_id: str, cfg: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    """Positive/negative/probe controls.

    The positive control is mandatory: without it (or when it does
    not demonstrably reach the target) exploration does not start,
    because an unreached negative is indistinguishable from a
    reached one. Negative/probe are enforced when specified.

    All configured controls are built up front and executed in a
    single batch call to avoid redundant SSH/tar/insmod roundtrips.
    If a backend yields fewer results than cases without a signal or
    transport failure (e.g., single-yield test doubles), remaining
    controls fall back to individual execution.
    """
    controls = cfg.get("controls") or {}
    out: dict[str, Any] = {"positive": "skipped", "negative": "skipped", "probe": "skipped"}
    detail: dict[str, Any] = {}

    def _detail(label: str, r: dict[str, Any]) -> None:
        detail[label] = {
            k: (str(r[k])[:300] if k == "error" and r.get(k) else r.get(k))
            for k in ("rc", "timed_out", "host_signal", "guest_signal", "error")
        }

    def _aborted(r: dict[str, Any]) -> bool:
        return bool(
            r.get("timed_out")
            or r.get("host_signal")
            or r.get("guest_signal")
            or r.get("connection_lost")
        )

    defaults = copy.deepcopy((cfg.get("_schema") or {}).get("defaults") or {})
    plan: list[tuple[str, dict[str, Any]]] = []
    pos_params: dict[str, Any] | None = None
    if controls.get("positive"):
        pos_params = _load_control_params(controls["positive"])
        pos_case = _control_case(cfg, pos_params, "positive")
        pos_case["params"] = dict(pos_case["params"])
        pos_case["params"]["_reset_defaults"] = defaults
        plan.append(("positive", pos_case))
    if controls.get("negative"):
        neg_params = _load_control_params(controls["negative"])
        neg_case = _control_case(cfg, neg_params, "negative")
        neg_case["params"] = dict(neg_case["params"])
        neg_case["params"]["_reset_defaults"] = defaults
        plan.append(("negative", neg_case))
    if controls.get("probe_field") and pos_params is not None:
        field = str(controls["probe_field"])
        probe_params = dict(pos_params)
        val = probe_params.get(field)
        if isinstance(val, bool):
            probe_params[field] = not val
        elif isinstance(val, (int, float)):
            probe_params[field] = val + 1
        else:
            probe_params[field] = (str(val) + "x") if val is not None else 1
        probe_case = _control_case(cfg, probe_params, "probe")
        probe_case["params"] = dict(probe_case["params"])
        probe_case["params"]["_reset_defaults"] = defaults
        plan.append(("probe", probe_case))

    results: dict[str, dict[str, Any]] = {}
    if plan:
        expected_by_sha = {c["case_sha256"]: label for label, c in plan}
        ordered_labels = [label for label, _ in plan]
        batch_cases = [c for _, c in plan]
        aborted = False
        next_pos = 0
        gen = backend.iter_execute_batch(job_id, cfg, batch_cases, -1)
        try:
            for r in gen:
                sha = r.get("case_sha256")
                label = expected_by_sha.get(sha) if sha else None
                if label is None:
                    while next_pos < len(ordered_labels) and ordered_labels[next_pos] in results:
                        next_pos += 1
                    if next_pos < len(ordered_labels):
                        label = ordered_labels[next_pos]
                        next_pos += 1
                if label is not None:
                    results[label] = r
                if _aborted(r):
                    aborted = True
                    break
        finally:
            try:
                close_fn = getattr(gen, "close", None)
                if callable(close_fn):
                    close_fn()
            except Exception:
                pass
        if not aborted and len(results) < len(plan):
            # Single-yield backends (e.g. test doubles) get remaining controls one by one.
            for label, c in plan:
                if label in results:
                    continue
                r = _run_one(backend, job_id, cfg, c)
                results[label] = r
                if _aborted(r):
                    break

    pos_result = results.get("positive")
    if controls.get("positive"):
        if pos_result is None:
            pos_result = {"rc": None, "error": "no result from backend"}
        _detail("positive", pos_result)
        ok = (
            pos_result.get("rc") == 0
            and not pos_result.get("error")
            and not pos_result.get("host_signal")
            and not pos_result.get("guest_signal")
            and not pos_result.get("timed_out")
            and not pos_result.get("connection_lost")
        )
        out["positive"] = "pass" if ok else "fail"
    if controls.get("negative"):
        neg = results.get("negative")
        if neg is None:
            neg = {"rc": None, "error": "skipped after earlier control abort"}
        _detail("negative", neg)
        # Rejected means the target refused the input. A host/guest
        # signal or a timeout is a failure, not a rejection.
        rejected = (
            neg.get("rc") not in (0, None)
            and not neg.get("host_signal")
            and not neg.get("guest_signal")
            and not neg.get("timed_out")
            and not neg.get("connection_lost")
        )
        out["negative"] = "pass" if rejected else "fail"
    if controls.get("probe_field") and pos_params is not None and pos_result is not None:
        probe = results.get("probe")
        if probe is None:
            probe = {"rc": None, "error": "skipped after earlier control abort"}
            _detail("probe", probe)
            out["probe"] = "fail"
        else:
            _detail("probe", probe)

            def _resp(r: dict[str, Any]) -> tuple:
                return (r.get("rc"), r.get("host_signal"), r.get("guest_signal"),
                        bool(r.get("timed_out")), bool(r.get("error")),
                        json.dumps(r.get("status") or {}, sort_keys=True, default=str))

            out["probe"] = "pass" if _resp(probe) != _resp(pos_result) else "fail"
    if out["positive"] == "skipped":
        out["positive"] = "fail"
        detail["positive"] = {"error": "positive control not specified"}
    out["ok"] = all(v != "fail" for v in out.values() if isinstance(v, str))
    if detail:
        out["detail"] = detail
    return out


def estimate_total(cfg: dict[str, Any]) -> int:
    if not cfg.get("_cases_from"):
        return int(cfg.get("cases_total", 0))
    p = Path(cfg["_cases_from"])
    if p.suffix.lower() == ".jsonl":
        n = sum(1 for line in p.read_text(encoding="utf-8").splitlines() if line.strip())
    else:
        data = json.loads(p.read_text(encoding="utf-8"))
        n = len(data) if isinstance(data, list) else 1
    if cfg.get("cases"):
        n = min(n, int(cfg["cases"]))
    return n


def spawn_runner(job_id: str) -> int:
    jd = ensure_dir(config.job_dir(job_id))
    log_path = jd / "runner.log"
    env = os.environ.copy()
    env["HVLAB_HARNESS_HOME"] = str(config.harness_home())
    pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(config.ROOT) + (os.pathsep + pp if pp else "")
    cmd = [sys.executable, str(config.ROOT / "bin" / "hvlabctl"), "_run-job", job_id]
    with open(log_path, "ab") as logf:
        p = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=subprocess.STDOUT,
            cwd=str(config.ROOT),
            env=env,
            start_new_session=True,
            close_fds=True,
        )
    db.update_job(job_id, runner_pid=int(p.pid))
    db.add_event("runner_spawned", {"pid": p.pid}, job_id)
    return int(p.pid)


def create_job(yaml_path: str | Path, detach: bool = True, run_inline: bool = False) -> dict[str, Any]:
    cfg = load_campaign(yaml_path)
    guest_id = str(cfg.get("guest") or "l2")
    total = estimate_total(cfg)
    job_id = new_job_id()
    jd = ensure_dir(config.job_dir(job_id))
    run_dir = config.runs_dir() / cfg["id"] / job_id
    ensure_dir(run_dir)
    # Archive the exact campaign definition. Original path is used for execution
    # so relative schema/corpus paths keep resolving.
    raw = Path(cfg["_path"]).read_bytes()
    (jd / "campaign.yaml").write_bytes(raw)
    db.create_job(
        job_id=job_id,
        campaign_id=cfg["id"],
        yaml_path=cfg["_path"],
        yaml_sha256=cfg["_raw_sha256"],
        cases_total=total,
        run_dir=str(run_dir),
        guest=guest_id,
    )
    state = {
        "job_id": job_id,
        "campaign": cfg["id"],
        "guest": guest_id,
        "status": "queued",
        "created_at": iso(),
        "cases_total": total,
        "cases_done": 0,
        "recoveries": 0,
        "next_batch": 0,
        "summary_signals": [],
        "summary_written": False,
        "warnings": [],
    }
    atomic_write_json(jd / "state.json", state)
    db.update_job(job_id, state_json=state)
    if not run_inline:
        with _dispatch_lock():
            if not db.has_active_runner(exclude_job_id=job_id, guest=guest_id):
                spawn_runner(job_id)
    return db.get_job(job_id) or {}


def save_job_state(job_id: str, state: dict[str, Any], db_fields: dict[str, Any] | None = None) -> None:
    jd = ensure_dir(config.job_dir(job_id))
    state["updated_at"] = iso()
    jd = if_exists_dir(jd)
    persisted = {k: v for k, v in state.items() if not k.startswith("_")}
    atomic_write_json(jd / "state.json", persisted)
    fields = dict(db_fields or {})
    fields["state_json"] = persisted
    db.update_job(job_id, **fields)


def if_exists_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def _load_job_state(job: dict[str, Any]) -> dict[str, Any]:
    detail = dict(job.get("state_detail") or {})
    jd = config.job_dir(job["job_id"])
    sf = jd / "state.json"
    if sf.exists():
        try:
            disk = json.loads(sf.read_text(encoding="utf-8"))
            if isinstance(disk, dict):
                detail.update(disk)
        except (json.JSONDecodeError, OSError):
            pass
    detail.setdefault("summary_signals", [])
    detail.setdefault("summary_written", False)
    detail.setdefault("warnings", [])
    detail.setdefault("next_batch", 0)
    detail.setdefault("recoveries", int(job.get("recoveries", 0)))
    detail["job_id"] = job["job_id"]
    detail["campaign"] = job["campaign_id"]
    detail["cases_total"] = int(job.get("cases_total", 0))
    detail["cases_done"] = int(job.get("cases_done", 0))
    return detail


def _event_key(e: dict[str, Any]) -> tuple:
    return (
        str(e.get("log", "")),
        str(e.get("time", "")),
        e.get("id"),
        str(e.get("message", ""))[:200],
    )


def match_result_case(batch_cases, result):
    """Match an L2 result to its batch case.

    Exact index wins over case_sha256: duplicate-parameter cases
    (replicates, repeated mutations) share one sha, and sha-first
    matching attributed every replicate result to the first duplicate.
    The later indexes then never completed, so remaining-case logic
    re-ran them in shrinking batches and progress indexes were wrong
    (observed 2026-12-29 wedge-state/baseline jobs). Sha is only a
    fallback for results without an index.
    """
    idx = result.get("index")
    if idx is not None:
        for c in batch_cases:
            if int(c.get("index", -1)) == int(idx):
                return c
    sha = result.get("case_sha256")
    if sha:
        for c in batch_cases:
            if c.get("case_sha256") == sha:
                return c
    return None


def _dump_sig(d: dict[str, Any]) -> tuple[Any, ...]:
    return (d.get("path"), d.get("length"), d.get("last_write"), d.get("sha256_head"))


def _proc_resource_delta(before_procs: list[Any], after_procs: list[Any]) -> dict[str, int]:
    def _totals(procs: list[Any]) -> tuple[int, int, int]:
        ws = handles = threads = 0
        for p in procs:
            if not isinstance(p, dict):
                continue
            ws += int(p.get("working_set64") or 0)
            handles += int(p.get("handle_count") or 0)
            threads += int(p.get("thread_count") or 0)
        return ws, handles, threads

    b_ws, b_h, b_t = _totals(before_procs)
    a_ws, a_h, a_t = _totals(after_procs)
    return {
        "working_set64_delta": a_ws - b_ws,
        "handle_count_delta": a_h - b_h,
        "thread_count_delta": a_t - b_t,
    }


def l1_delta(before: dict[str, Any] | None, after: dict[str, Any] | None) -> dict[str, Any]:
    b = (before or {}).get("l1", {}) if before else {}
    a = (after or {}).get("l1", {}) if after else {}
    before_events = {_event_key(e) for e in as_list(b.get("events")) if isinstance(e, dict)}
    new_events = [
        e
        for e in as_list(a.get("events"))
        if isinstance(e, dict) and _event_key(e) not in before_events
    ]
    b_vmms = set(as_list(b.get("vmms_pids")))
    a_vmms = set(as_list(a.get("vmms_pids")))
    b_vmwp = set(as_list(b.get("vmwp_pids")))
    a_vmwp = set(as_list(a.get("vmwp_pids")))
    vm_state = str(a.get("vm_state", "unknown"))
    vmwp_crashed = bool(b_vmwp) and (not a_vmwp or (a_vmwp != b_vmwp and b_vmwp))
    if vm_state not in ("Running", "unknown"):
        # VM down while it was running before is crash/wedge evidence.
        vmwp_crashed = vmwp_crashed or bool(b_vmwp)
    before_dumps = {
        _dump_sig(x) for x in as_list(b.get("dump_files")) if isinstance(x, dict)
    }
    new_dumps = [
        d for d in as_list(a.get("dump_files"))
        if isinstance(d, dict) and _dump_sig(d) not in before_dumps
    ]
    return {
        "new_events": new_events,
        "vmms_restarted": bool(b_vmms) and a_vmms != b_vmms,
        "vmwp_crashed": vmwp_crashed,
        "vm_not_running": vm_state not in ("Running", "unknown"),
        "vm_state": vm_state,
        "new_dump_files": new_dumps,
        "truncated": bool(a.get("truncated", False)),
        "truncated_logs": as_list(a.get("truncated_logs")),
        "vmms_resource_delta": _proc_resource_delta(
            as_list(b.get("vmms_procs")), as_list(a.get("vmms_procs"))
        ),
        "vmwp_resource_delta": _proc_resource_delta(
            as_list(b.get("vmwp_procs")), as_list(a.get("vmwp_procs"))
        ),
    }


def _case_dir(campaign_id: str, case: dict[str, Any],
              job_id: str | None = None) -> Path:
    # Evidence is per job and per case index: re-running a campaign,
    # duplicate-parameter replicates, and L1 refinement must never
    # overwrite an earlier signal's evidence (audit 2026-12-29).
    base = config.runs_dir() / campaign_id
    if job_id:
        base = base / job_id
    index = case.get("index")
    prefix = f"{int(index):05d}-" if isinstance(index, int) and index >= 0 else ""
    return base / f"{prefix}{case['case_sha256']}"


def record_case(
    job_id: str,
    cfg: dict[str, Any],
    case: dict[str, Any],
    result: dict[str, Any],
    verdict: dict[str, Any],
    state: dict[str, Any],
    l1_evidence: dict[str, Any] | None = None,
    *,
    storage: str = "full",
    io_buf: BatchIOBuffer | None = None,
    is_novel: bool = False,
) -> Path:
    campaign_id = str(cfg["id"])
    case_dir = _case_dir(campaign_id, case, job_id)
    need_fsync = bool(verdict.get("is_signal"))
    is_compact_neg = (
        storage == "compact"
        and not need_fsync
        and not is_novel
        and verdict.get("verdict") == "negative"
        and l1_evidence is None
    )
    input_bytes = canonical_bytes_for_case(str(case.get("target", cfg["target"])), case.get("params", {}))
    input_sha = sha256_bytes(input_bytes)
    l2_lines = list(result.get("l2_dmesg") or [])
    l2_log = "\n".join(l2_lines)
    if result.get("error"):
        l2_log = (l2_log + "\n" if l2_log else "") + f"harness_error: {result['error']}\n"
    l2_sha = sha256_bytes(l2_log.encode("utf-8"))
    ts_now = iso()

    # Verdict document with provenance and hashes.
    verdict_doc = {
        "job_id": job_id,
        "campaign_id": campaign_id,
        "case_index": case.get("index"),
        "case_id": case.get("case_id"),
        "case_sha256": case.get("case_sha256"),
        "target": case.get("target") or cfg.get("target"),
        "verdict": verdict.get("verdict"),
        "signature": verdict.get("signature"),
        "signature_v1": verdict.get("signature_v1"),
        "known": bool(verdict.get("known")),
        "new_signal": bool(verdict.get("new_signal")),
        "reason": verdict.get("reason"),
        "last_op_index": result.get("last_op_index", verdict.get("last_op_index")),
        "op_rcs": result.get("op_rcs", verdict.get("op_rcs")),
        "cleanup_ok": result.get("cleanup_ok", verdict.get("cleanup_ok")),
        "last_op_attribution": (
            "timeout_op" if result.get("timed_out")
            else "last_executed_op_causal_unknown"
        ) if result.get("last_op_index") is not None else None,
        "timestamp": ts_now,
        "sensitivity": cfg.get("sensitivity", "none"),
        "sensitivity_actual": (state.get("sensitivity") or {}).get("actual"),
        "result_meta": {
            "rc": result.get("rc"),
            "timed_out": bool(result.get("timed_out")),
            "connection_lost": bool(result.get("connection_lost")),
            "duration_ms": result.get("duration_ms"),
            "l2_dmesg_count": result.get("l2_dmesg_count"),
            "l2_dmesg_sha256": result.get("l2_dmesg_sha256"),
            "status": result.get("status", {}),
        },
        "artifact_hashes": {
            "input.bin": input_sha,
            "l2.log": l2_sha,
        },
    }

    if is_compact_neg:
        neg_rec = {
            "job_id": job_id,
            "campaign_id": campaign_id,
            "case": case,
            "verdict": verdict_doc,
            "l2_log_excerpt": l2_log[-1024:],
        }
        if io_buf is not None:
            io_buf.append_negative(neg_rec)
        else:
            neg_path = config.runs_dir() / campaign_id / job_id / "negatives.jsonl"
            ensure_dir(neg_path.parent)
            with open(neg_path, "a", encoding="utf-8") as nf:
                nf.write(json.dumps(neg_rec, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
        rel_path = _rel(config.runs_dir() / campaign_id / job_id / "negatives.jsonl")
    else:
        ensure_dir(case_dir)
        input_path = case_dir / "input.bin"
        if not input_path.exists():
            if need_fsync:
                atomic_write_bytes(input_path, input_bytes, fsync=True)
            else:
                input_path.write_bytes(input_bytes)
        else:
            input_sha = file_sha256(input_path)
            verdict_doc["artifact_hashes"]["input.bin"] = input_sha
        case_payload = json.dumps(
            {"job_id": job_id, "campaign_id": campaign_id, "case": case},
            ensure_ascii=False, sort_keys=True, indent=2,
        ) + "\n"
        if need_fsync:
            atomic_write_text(case_dir / "case.json", case_payload, fsync=True)
            atomic_write_text(case_dir / "l2.log", l2_log, fsync=True)
        else:
            (case_dir / "case.json").write_text(case_payload, encoding="utf-8")
            (case_dir / "l2.log").write_text(l2_log, encoding="utf-8")
        if l1_evidence is not None:
            if need_fsync:
                atomic_write_json(case_dir / "l1_events.json", l1_evidence.get("l1", {}), fsync=True)
            else:
                (case_dir / "l1_events.json").write_text(
                    json.dumps(l1_evidence.get("l1", {}), ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                    encoding="utf-8",
                )
        dumps = case_dir / "dumps"
        if dumps.exists():
            verdict_doc["artifact_hashes"]["dumps"] = {
                p.name: file_sha256(p) for p in sorted(dumps.iterdir()) if p.is_file() and p.name != "manifest.json"
            }
        verdict_path = case_dir / "verdict.json"
        refined = sorted(case_dir.glob("verdict-refined-*.json")) if verdict_path.exists() else []
        attempt_num = (len(refined) + 2) if verdict_path.exists() else 1
        verdict_doc["attempt_id"] = f"{job_id}:{case.get('index', 0)}:{attempt_num}"
        v_text = json.dumps(verdict_doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        if verdict_path.exists():
            # L1 refinement appends; the first verdict stays as recorded.
            target_v = case_dir / f"verdict-refined-{len(refined) + 1:02d}.json"
            atomic_write_text(target_v, v_text, fsync=True)
        elif need_fsync:
            atomic_write_text(verdict_path, v_text, fsync=True)
        else:
            verdict_path.write_text(v_text, encoding="utf-8")
        summary_md = (
            f"# {case.get('case_id')}\n\n"
            f"- job: {job_id}\n- campaign: {campaign_id}\n- verdict: {verdict.get('verdict')}\n"
            f"- signature: {verdict.get('signature')}\n- known: {bool(verdict.get('known'))}\n"
            f"- new_signal: {bool(verdict.get('new_signal'))}\n"
            f"- case_sha256: {case.get('case_sha256')}\n- timestamp: {verdict_doc['timestamp']}\n"
            f"- reason: {verdict.get('reason')}\n"
        )
        if need_fsync:
            atomic_write_text(case_dir / "summary.md", summary_md, fsync=True)
        else:
            (case_dir / "summary.md").write_text(summary_md, encoding="utf-8")
        rel_path = _rel(case_dir)

    rec = {
        "phase": "done",
        "index": case.get("index"),
        "case_sha256": case.get("case_sha256"),
        "case_id": case.get("case_id"),
        "verdict": verdict.get("verdict"),
        "signature": verdict.get("signature"),
        "known": bool(verdict.get("known")),
        "new_signal": bool(verdict.get("new_signal")),
        "last_op_index": result.get("last_op_index"),
        "cleanup_ok": result.get("cleanup_ok"),
        "path": rel_path,
        "ts": ts_now,
    }
    if io_buf is not None:
        io_buf.append_progress(rec, force_fsync=need_fsync)
        io_buf.queue_verdict(
            {
                "case_index": int(case.get("index", 0)),
                "case_sha256": str(case.get("case_sha256", "")),
                "case_id": str(case.get("case_id", "")),
                "verdict": str(verdict.get("verdict", "inconclusive")),
                "signature": verdict.get("signature"),
                "known": bool(verdict.get("known")),
                "new_signal": bool(verdict.get("new_signal")),
                "path": rel_path,
            },
            force_flush=need_fsync,
        )
    else:
        progress = config.job_dir(job_id) / "progress.jsonl"
        append_jsonl_fsync(progress, rec)
        db.record_verdict(
            job_id=job_id,
            case_index=int(case.get("index", 0)),
            case_sha256=str(case.get("case_sha256", "")),
            case_id=str(case.get("case_id", "")),
            verdict=str(verdict.get("verdict", "inconclusive")),
            signature=verdict.get("signature"),
            known=bool(verdict.get("known")),
            new_signal=bool(verdict.get("new_signal")),
            path=rel_path,
        )
    # Repro accounting (audit 2026-12-29): attempts count every
    # execution of the same case parameters, signal or not, so the
    # rate is not structurally 1.0. Deduped by case index via in-memory
    # sets (prefixed with '_' so they are not persisted into state.json).
    sha = str(case.get("case_sha256", ""))
    marker = f"{case.get('index')}:{sha}"
    counted = state.get("_repro_counted")
    if not isinstance(counted, set):
        counted = set(state.get("repro_counted") or [])
        state["_repro_counted"] = counted
    attempts_by_sha = state.setdefault("case_attempts", {})
    if marker not in counted:
        counted.add(marker)
        attempts_by_sha[sha] = int(attempts_by_sha.get(sha, 0)) + 1
    if verdict.get("is_signal") and verdict.get("signature"):
        sig = str(verdict["signature"])
        sig_counted = state.get("_signal_counted")
        if not isinstance(sig_counted, set):
            sig_counted = set()
            state["_signal_counted"] = sig_counted
        sig_marker = f"{marker}:{sig}"
        repro = state.setdefault("signal_repro", {})
        entry = repro.setdefault(
            sig,
            {"attempts": 0, "successes": 0, "case_sha256": sha,
             "signature_v1": verdict.get("signature_v1")},
        )
        if sig_marker not in sig_counted:
            sig_counted.add(sig_marker)
            entry["successes"] = int(entry["successes"]) + 1
        entry["attempts"] = max(
            int(entry["attempts"]), int(attempts_by_sha.get(sha, 0)))
    # Append new signal line once per signature.
    if verdict.get("new_signal") and verdict.get("signature"):
        sig = str(verdict["signature"])
        if sig not in state.setdefault("summary_signals", []):
            state["summary_signals"].append(sig)
            line = {
                "type": "signal",
                "signature": sig,
                "verdict": verdict.get("verdict"),
                "case_id": case.get("case_id"),
                "case_sha256": case.get("case_sha256"),
                "index": case.get("index"),
                "known": False,
                "path": rel_path,
                "ts": ts_now,
            }
            append_jsonl_fsync(config.job_dir(job_id) / "batch-summary.jsonl", line)
    return case_dir


def race_summary(state: dict[str, Any]) -> dict[str, Any] | None:
    groups = state.get("race_groups") or {}
    if not groups:
        return None
    attempts = sum(int(g.get("attempts", 0)) for g in groups.values())
    successes = sum(int(g.get("successes", 0)) for g in groups.values())
    return {
        "groups": len(groups),
        "attempts": attempts,
        "successes": successes,
        "repro_rate": round(successes / attempts, 6) if attempts else 0.0,
        "per_group": {
            g: {
                "attempts": int(v.get("attempts", 0)),
                "successes": int(v.get("successes", 0)),
                "repro_rate": round(
                    int(v.get("successes", 0)) / int(v.get("attempts", 1)), 6
                ) if v.get("attempts") else 0.0,
                "signature": v.get("signature"),
            }
            for g, v in list(groups.items())[:50]
        },
    }


def _archive_track(
    cfg: dict[str, Any], state: dict[str, Any], case: dict[str, Any],
    result: dict[str, Any], verdict: dict[str, Any], job_id: str,
) -> tuple[bool, str]:
    """Slice 2 novelty tracking.

    Signal cases are archived immediately (no replay: re-running a
    wedge costs another recovery). Non-signal, non-error cases with a
    new discrete key become candidates; they are replayed in one batch
    at finalize time and quarantined if the key does not recur.
    Returns (is_new_key, novelty_key_str).
    """
    key = novelty_key(case, result, verdict)
    if not cfg.get("archive", {}).get("enabled", True):
        return False, key
    novelty = state.setdefault(
        "novelty", {"new_keys": 0, "archived": 0, "quarantined": 0}
    )
    arch = Archive(cap=int(cfg.get("archive", {}).get("cap", 200)))
    target = str(cfg["target"])
    candidates = state.setdefault("archive_candidates", [])
    known_keys = state.get("_archive_keys")
    if not isinstance(known_keys, set):
        known_keys = arch.keys(target)
        state["_archive_keys"] = known_keys
    cand_keys = state.get("_archive_cand_keys")
    if not isinstance(cand_keys, set):
        cand_keys = {str(c.get("key")) for c in candidates if c.get("key")}
        state["_archive_cand_keys"] = cand_keys
    if key in known_keys or key in cand_keys:
        return False, key
    novelty["new_keys"] = int(novelty.get("new_keys", 0)) + 1
    if verdict.get("is_signal"):
        out = arch.consider(target, case, result, verdict, job_id=job_id)
        if out["status"] == "archived":
            novelty["archived"] = int(novelty.get("archived", 0)) + 1
            known_keys.add(key)
        return True, key
    # Never queue transient errors/inconclusive/timeouts for archive replay.
    if verdict.get("verdict") in ("host_error", "inconclusive") or result.get("timed_out"):
        return True, key
    if len(candidates) < 50:
        candidates.append({"key": key, "case": case, "verdict": verdict})
        cand_keys.add(key)
    return True, key


def _track_refined(
    cfg: dict[str, Any], state: dict[str, Any], case: dict[str, Any],
    result: dict[str, Any], old: dict[str, Any], new: dict[str, Any], job_id: str,
) -> None:
    """L1 evidence can refine a negative into a signal after the
    initial tracking (observed on the real lab: ops case returned
    rc=0, host wedge surfaced only in the L1 event delta). Archive
    and race accounting must follow the refined verdict."""
    if not new.get("is_signal") or old.get("is_signal"):
        return
    _archive_track(cfg, state, case, result, new, job_id)
    race_group = (case.get("params") or {}).get("_race_group")
    if race_group:
        grp = state.setdefault("race_groups", {}).setdefault(
            str(race_group), {"attempts": 0, "successes": 0, "signature": None}
        )
        grp["successes"] = int(grp.get("successes", 0)) + 1
        grp["signature"] = new.get("signature")


def _finalize_archive(
    job_id: str, cfg: dict[str, Any], backend: BaseBackend, state: dict[str, Any]
) -> None:
    """Replay-confirm archive candidates in a single batch."""
    if state.get("archive_finalized"):
        return
    state["archive_finalized"] = True
    candidates = state.get("archive_candidates") or []
    if not candidates or not cfg.get("archive", {}).get("enabled", True):
        state["archive_candidates"] = []
        return
    novelty = state.setdefault(
        "novelty", {"new_keys": 0, "archived": 0, "quarantined": 0}
    )
    arch = Archive(cap=int(cfg.get("archive", {}).get("cap", 200)))
    target = str(cfg["target"])
    replay_cases = [c["case"] for c in candidates]
    replay_results: dict[tuple, dict[str, Any]] = {}
    replay_signal = False
    try:
        for result in backend.iter_execute_batch(job_id, cfg, replay_cases, 9999):
            replay_results[(result.get("index"), str(result.get("case_sha256")))] = result
            if result.get("timed_out") or result.get("host_signal"):
                replay_signal = True
                break
    except Exception as e:  # replay failure quarantines, never fails the job
        state.setdefault("warnings", []).append(f"archive replay failed: {e}")
    if replay_signal:
        # A wedge during replay leaves the lab abnormal; recover now
        # and persist the anomaly if recovery fails.
        try:
            rec = backend.recover(
                reason="wedge",
                **_cfg_recovery_kw(cfg),
            )
        except Exception as e:
            rec = {"ok": False, "error": str(e)}
        if not rec.get("ok"):
            set_lab_anomaly("archive replay recovery failed",
                            {"job_id": job_id, "result": rec})
    for cand in candidates:
        case = cand["case"]
        replay_res = replay_results.get((case.get("index"), str(case.get("case_sha256"))))
        if replay_res is None:
            out = arch.quarantine(
                target,
                {
                    "key": cand["key"],
                    "case_sha256": case.get("case_sha256"),
                    "case_id": case.get("case_id"),
                    "params": case.get("params", {}),
                    "job_id": job_id,
                },
                "replay_no_result",
            )
        else:
            r_verdict = classify_case(case, replay_res, None, cfg)
            if novelty_key(case, replay_res, r_verdict) != cand["key"]:
                out = arch.quarantine(
                    target,
                    {
                        "key": cand["key"],
                        "case_sha256": case.get("case_sha256"),
                        "case_id": case.get("case_id"),
                        "params": case.get("params", {}),
                        "job_id": job_id,
                        "replays": 1,
                    },
                    "replay_key_mismatch",
                )
            else:
                out = arch.add(
                    target,
                    {
                        "key": cand["key"],
                        "case_sha256": case.get("case_sha256"),
                        "case_id": case.get("case_id"),
                        "params": case.get("params", {}),
                        "job_id": job_id,
                        "strategy": (case.get("params") or {}).get("_strategy", ""),
                        "verdict": cand["verdict"].get("verdict"),
                        "signature": cand["verdict"].get("signature"),
                        "replays": 1,
                        "replay_ok": 1,
                    },
                )
        if out["status"] == "archived":
            novelty["archived"] = int(novelty.get("archived", 0)) + 1
        elif out["status"] == "quarantined":
            novelty["quarantined"] = int(novelty.get("quarantined", 0)) + 1
    state["archive_candidates"] = []


def _queue_sensitivity_repro(
    job_id: str, cfg: dict[str, Any], state: dict[str, Any], cases: list[dict[str, Any]]
) -> None:
    """Slice 3: signals found with sensitivity on get an automatic
    sensitivity-off repro job (exact case, allow_reboot so the lab
    toggles back). A signal that does not reproduce with sensitivity
    off is a detection aid, not a finding."""
    if state.get("repro_queued"):
        return
    state["repro_queued"] = True
    if str(cfg.get("sensitivity", "none")) == "none":
        return
    if not cfg.get("repro", {}).get("auto", True) or cfg.get("repro", {}).get("of"):
        return
    verdicts = db.job_verdicts(job_id)
    by_sha = {str(c.get("case_sha256")): c for c in cases}
    known_all = set(DEFAULT_KNOWN_SIGNATURES) | set(
        (cfg.get("oracle") or {}).get("known_signatures", [])
    )
    if (cfg.get("oracle") or {}).get("use_registry", True):
        try:
            known_all |= set(load_registry())
        except Exception:
            pass
    seen_sig: set[str] = set()
    queued: list[dict[str, Any]] = []
    for v in verdicts:
        if not v.get("new_signal") or not v.get("signature"):
            continue
        sig = str(v["signature"])
        # Safety: never reboot the lab for a signature that is already
        # known, even if a stale verdict was recorded as new_signal.
        if v.get("known") or sig in known_all:
            continue
        if sig in seen_sig or len(queued) >= 5:
            continue
        case = by_sha.get(str(v.get("case_sha256")))
        if case is None:
            continue
        seen_sig.add(sig)
        slug = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in sig)[:60]
        repro_id = f"{cfg['id']}-repro-{slug}"
        jd = ensure_dir(config.job_dir(job_id) / "repro")
        cases_file = jd / f"{slug}.jsonl"
        cases_file.write_text(
            json.dumps({"target": case.get("target"), "params": case.get("params", {})}) + "\n",
            encoding="utf-8",
        )
        repro_cfg: dict[str, Any] = {
            "id": repro_id,
            "target": cfg["target"],
            "harness": cfg.get("harness", {"name": cfg["target"]}),
            "grammar": cfg.get("_schema_path"),
            "cases_from": str(cases_file),
            "cases": 1,
            "batch": 1,
            "per_case_timeout_s": cfg.get("per_case_timeout_s", 3),
            "setup_timeout_s": cfg.get("setup_timeout_s", 30),
            "sensitivity": "none",
            "sensitivity_allow_reboot": True,
            "sensitivity_restore": str(cfg.get("sensitivity", "none")),
            "repro": {"auto": False, "of": job_id, "signature": sig},
            "oracle": cfg.get("oracle", {}),
            "recovery": cfg.get("recovery", {}),
            "budget": {"cases": 1, "wall_min": 30, "recoveries": 3},
        }
        if cfg.get("checkpoint"):
            repro_cfg["checkpoint"] = cfg["checkpoint"]
        if cfg.get("backend"):
            repro_cfg["backend"] = cfg["backend"]
        yaml_path = jd / f"{slug}.yaml"
        if _yaml is None:
            state.setdefault("warnings", []).append("repro queue skipped: yaml unavailable")
            return
        yaml_path.write_text(
            _yaml.safe_dump(repro_cfg, allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )
        try:
            job = create_job(yaml_path, detach=True)
            queued.append(
                {"signature": sig, "job_id": job.get("job_id"), "campaign": repro_id}
            )
        except Exception as e:  # repro queueing never fails the parent job
            state.setdefault("warnings", []).append(f"repro queue failed for {sig}: {e}")
    if queued:
        state["repro_jobs"] = queued
        db.add_event("repro_queued", {"jobs": queued}, job_id)


def _restore_parent_sensitivity(
    job_id: str,
    cfg: dict[str, Any],
    state: dict[str, Any],
    backend: BaseBackend | None = None,
) -> dict[str, Any] | None:
    """Restore the parent campaign's sensitivity profile after an
    automatic sensitivity-off repro job finishes, so the lab is not
    left with sensitivity disabled."""
    repro_cfg = cfg.get("repro") or {}
    if not repro_cfg.get("of"):
        return None
    target = str(cfg.get("sensitivity_restore") or "none")
    if target == "none":
        return None
    cached = state.get("parent_sensitivity_restore")
    if isinstance(cached, dict):
        return cached
    try:
        be = backend if backend is not None else get_backend(cfg)
        res = be.ensure_sensitivity(
            target, allow_reboot=True,
            plugin=cfg.get("_plugin") or cfg.get("target"),
        )
    except Exception as e:
        res = {"ok": False, "requested": target,
               "error": f"{type(e).__name__}: {e}"}
    out = {
        "requested": target,
        "ok": bool(res.get("ok")),
        "changed": bool(res.get("changed")),
        "actual": (res.get("actual_state") or {}).get("profile") or res.get("actual"),
        "ts": iso(),
    }
    if res.get("error"):
        out["error"] = res.get("error")
    state["parent_sensitivity_restore"] = out
    db.add_event("parent_sensitivity_restore", out, job_id)
    return out


def _fold_repro_result(
    job_id: str,
    cfg: dict[str, Any],
    final_state: str,
    backend: BaseBackend | None = None,
    state: dict[str, Any] | None = None,
) -> None:
    """Return a sensitivity-off repro outcome to the parent job.

    The parent summary is already written when the repro job runs,
    so the result is appended to the parent state and summary.json
    (repro_results) instead of only existing in the repro job."""
    repro_cfg = cfg.get("repro") or {}
    parent_id = repro_cfg.get("of")
    if not parent_id:
        return
    restore = _restore_parent_sensitivity(
        job_id, cfg, state if isinstance(state, dict) else {}, backend=backend
    )
    parent = db.get_job(str(parent_id))
    if not parent:
        return
    counts = db.verdict_counts(job_id)
    reproduced = any(
        counts.get(v, 0) for v in ("host_wedge", "host_bugcheck", "vmwp_crash"))
    entry = {
        "signature": repro_cfg.get("signature"),
        "repro_job_id": job_id,
        "state": final_state,
        "verdicts": counts,
        "reproduced_sensitivity_off": bool(reproduced),
        "parent_sensitivity_restore": restore,
        "ts": iso(),
    }
    pstate = _load_job_state(parent)
    results = [r for r in pstate.get("repro_results", [])
               if r.get("repro_job_id") != job_id]
    results.append(entry)
    pstate["repro_results"] = results
    # Fold into parent repro accounting: one more attempt, plus a
    # success only if the signal reproduced with sensitivity off.
    sig = repro_cfg.get("signature")
    if sig:
        repro = pstate.setdefault("signal_repro", {})
        e = repro.setdefault(str(sig), {"attempts": 0, "successes": 0})
        marker = f"repro:{job_id}"
        seen = e.setdefault("folded", [])
        if marker not in seen:
            seen.append(marker)
            e["attempts"] = int(e.get("attempts", 0)) + 1
            if reproduced:
                e["successes"] = int(e.get("successes", 0)) + 1
    save_job_state(str(parent_id), pstate)
    summary_path = config.job_dir(str(parent_id)) / "summary.json"
    if summary_path.exists():
        try:
            data = json.loads(summary_path.read_text(encoding="utf-8"))
            data["repro_results"] = results
            atomic_write_json(summary_path, data)
        except (json.JSONDecodeError, OSError):
            pass
    db.add_event("repro_result_folded", entry, str(parent_id))


def _append_final_summary(job_id: str, cfg: dict[str, Any], state: dict[str, Any], final_state: str) -> None:
    if state.get("summary_written"):
        return
    job = db.get_job(job_id) or {}
    counts = db.verdict_counts(job_id)
    verdicts = db.job_verdicts(job_id)
    new_count = sum(1 for v in verdicts if v.get("new_signal"))
    known_count = sum(1 for v in verdicts if v.get("signature") and not v.get("new_signal"))
    line = {
        "type": "summary",
        "job_id": job_id,
        "campaign": cfg["id"],
        "state": final_state,
        "cases_done": int(job.get("cases_done", 0)),
        "cases_total": int(job.get("cases_total", 0)),
        "counts": counts,
        "new_signals": new_count,
        "known_signals": known_count,
        "recoveries": int(job.get("recoveries", 0)),
        "metrics": compute_metrics(job_id, state),
        "controls": state.get("controls"),
        "budget_stop": state.get("budget_stop"),
        "engine": state.get("engine", "hypothesis"),
        "kind": state.get("kind", "normal"),
        "novelty": state.get("novelty", {"new_keys": 0, "archived": 0, "quarantined": 0}),
        "race": race_summary(state),
        "bisect": state.get("bisect", {}).get("last") if isinstance(state.get("bisect"), dict) else None,
        "flaky_cases": state.get("flaky_cases", []),
        "repro_bundles": state.get("repro_bundles", []),
        "sensitivity": state.get("sensitivity"),
        "repro_jobs": state.get("repro_jobs", []),
        "repro_results": state.get("repro_results", []),
        # New signatures only, each with repro counts; rate <1/3 is
        # quarantined and not a finding candidate. Same signature
        # does not prove the same defect (coarse grouping).
        "new_signature_detail": [
            {
                "signature": sig,
                "signature_v1": entry.get("signature_v1"),
                "repro": repro_assessment(
                    int(entry.get("attempts", 0)), int(entry.get("successes", 0))
                ),
            }
            for sig, entry in (state.get("signal_repro") or {}).items()
            if sig in set(state.get("summary_signals", []))
        ],
        "artifact_dir": _rel(config.runs_dir() / str(cfg["id"]) / job_id),
        "finished_at": iso(),
    }
    if state.get("etw_event_ids"):
        line["etw_event_ids"] = state.get("etw_event_ids")
    append_jsonl_fsync(config.job_dir(job_id) / "batch-summary.jsonl", line)
    # Compact summary.json (for worker/status consumption).
    atomic_write_json(
        config.job_dir(job_id) / "summary.json",
        {
            **line,
            "signals": [
                {
                    "case_id": v.get("case_id"),
                    "signature": v.get("signature"),
                    "verdict": v.get("verdict"),
                    "path": v.get("path"),
                }
                for v in verdicts
                if v.get("new_signal")
            ][:20],
            "truncated": new_count > 20,
        },
    )
    state["summary_written"] = True


def _export_manifest_safe(job_id: str, cfg: dict[str, Any], state: dict[str, Any]) -> None:
    t0 = time.monotonic()
    try:
        pos_verdicts = {"host_bugcheck", "vmwp_crash", "host_wedge", "info_leak"}
        verdict_label = None
        try:
            for v in db.job_verdicts(job_id):
                if v.get("verdict") in pos_verdicts:
                    verdict_label = v.get("verdict")
                    break
        except Exception:
            verdict_label = None
        guest = str(cfg.get("guest") or "l2")
        vm_name = (config.GUESTS.get(guest) or {}).get("vm_name") or guest
        mpath = export_job_audit_manifest(
            job_id,
            str(cfg["id"]),
            verdict=verdict_label,
            target_host="hvlab-l1",
            vm_id=vm_name,
            exec_params={"seed": cfg.get("seed"), "batch": cfg.get("batch"), "target": cfg.get("target")},
        )
        if mpath is not None:
            rel = _rel(mpath)
            state["audit_manifest"] = rel
            summary_path = config.job_dir(job_id) / "summary.json"
            if summary_path.exists():
                try:
                    data = json.loads(summary_path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        data["audit_manifest"] = rel
                        atomic_write_json(summary_path, data)
                except (json.JSONDecodeError, OSError):
                    pass
    except Exception as e:
        state.setdefault("warnings", []).append(f"audit manifest export failed: {e}")
    finally:
        record_phase(job_id, "audit_manifest", time.monotonic() - t0)


def _bisect_tag_flaky(
    job_id: str, cfg: dict[str, Any], state: dict[str, Any], case: dict[str, Any],
    verdict: dict[str, Any], reason: str,
) -> None:
    entry = {
        "case_id": case.get("case_id"),
        "case_sha256": case.get("case_sha256"),
        "index": case.get("index"),
        "signature": verdict.get("signature"),
        "verdict": verdict.get("verdict"),
        "reason": reason,
        "ts": iso(),
    }
    flaky = state.setdefault("flaky_cases", [])
    if not any(f.get("case_sha256") == entry["case_sha256"] for f in flaky):
        flaky.append(entry)
    try:
        cdir = _case_dir(str(cfg["id"]), case, job_id)
        ensure_dir(cdir)
        atomic_write_json(cdir / "flaky.json", entry)
    except Exception:
        pass


def _bisect_exec_sequence(
    job_id: str, cfg: dict[str, Any], backend: BaseBackend,
    cases: list[dict[str, Any]], batch_idx: int,
    *,
    expected_verdict: str | None = None,
    expected_sig_v1: str | None = None,
    expected_sig: str | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    """Run one bisect trial with L1 delta classification; return (signal, verdict, info)."""
    by_index = {int(c.get("index", i)): c for i, c in enumerate(cases)}
    trial_start = iso(now_utc())
    before = None
    try:
        before = backend.collect(since=trial_start, include_l2=False, include_threads=False)
    except Exception:
        before = None
    results: list[dict[str, Any]] = []
    for res in backend.iter_execute_batch(job_id, cfg, cases, batch_idx):
        results.append(res)
        if res.get("timed_out") or res.get("host_signal"):
            break
    delta = None
    if before is not None:
        try:
            after = backend.collect(since=trial_start, include_l2=False, include_threads=False)
            delta = l1_delta(before, after)
        except Exception:
            delta = None
    classified: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    n = len(results)
    for pos, res in enumerate(results):
        idx = res.get("index")
        case = by_index.get(idx) if isinstance(idx, int) else None
        if case is None:
            case = cases[pos] if pos < len(cases) else cases[0]
        # Attribute the trial's L1 delta to the last executed case (or an
        # explicit timeout/host_signal case); earlier cases use None.
        use_delta = delta if (pos == n - 1 or res.get("timed_out") or res.get("host_signal")) else None
        v = classify_case(case, res, use_delta, cfg)

        def _matches(vv: dict[str, Any]) -> bool:
            if expected_verdict and vv.get("verdict") != expected_verdict:
                return False
            if expected_sig_v1 and str(vv.get("signature_v1") or "") != expected_sig_v1:
                return False
            if expected_sig and str(vv.get("signature") or "") != expected_sig:
                return False
            return True

        if v.get("is_signal"):
            classified.append((res, case, v))
            if expected_verdict is None or _matches(v):
                return res, v, {"case": case, "results": results, "matched": True,
                                "signals": classified, "delta": delta}
            break
    if classified:
        # A signal occurred but its (verdict, signature_v1) did not match the
        # target anomaly.
        res, case, v = classified[0]
        return None, v, {"case": case, "results": results, "matched": False,
                         "signals": classified, "delta": delta}
    return None, None, {"case": None, "results": results, "matched": False,
                        "signals": [], "delta": delta}


def _bisect_batch_signal(
    job_id: str, cfg: dict[str, Any], backend: BaseBackend, state: dict[str, Any],
    executed: list[dict[str, Any]], signal_case: dict[str, Any],
    signal_result: dict[str, Any], signal_verdict: dict[str, Any],
) -> dict[str, Any] | None:
    """Phase C-2: independent-budget bisect + flaky early abort.

    1. replay the signal case alone (with L1 delta + (verdict, signature_v1) identity);
    2. if it does not reproduce, replay the full prefix; if still negative the
       anomaly is tagged flaky and bisect stops immediately;
    3. otherwise binary-search the minimal preceding sequence
       (<= ceil(log2 B) trials) and save it next to a repro_bundle.
    Bisect recoveries use their own budget (default 4), separate from the main
    campaign budget.
    """
    if len(executed) <= 1:
        return None
    max_rec = int(cfg.get("bisect_max_recoveries", 4) or 0)
    if max_rec <= 0:
        return None
    bis = state.setdefault("bisect", {})
    record: dict[str, Any] = {
        "batch": state.get("next_batch"),
        "signal_case_id": signal_case.get("case_id"),
        "signal_index": signal_case.get("index"),
        "signature": signal_verdict.get("signature"),
        "signature_v1": signal_verdict.get("signature_v1"),
        "batch_size": len(executed),
        "trials": 0,
        "recoveries": 0,
        "status": "running",
        "flaky": False,
    }
    seq_no = int(state.get("_bisect_batch_seq", 0)) + 1
    state["_bisect_batch_seq"] = seq_no
    batch_no = 9500 + seq_no * 100
    exp_verdict = str(signal_verdict.get("verdict") or "")
    exp_sig_v1 = str(signal_verdict.get("signature_v1") or "")

    class _BisectBudgetStop(Exception):
        pass

    def _recover(reason_verdict: dict[str, Any]) -> None:
        if record["recoveries"] >= max_rec:
            raise _BisectBudgetStop()
        v = str(reason_verdict.get("verdict") or "host_wedge")
        reason = "bugcheck" if v == "host_bugcheck" else ("vmwp_crash" if v == "vmwp_crash" else "wedge")
        policy = cfg.get("recovery", {}) if isinstance(cfg.get("recovery"), dict) else {}
        checkpoint = (
            (cfg.get("checkpoint") or state.get("lazy_checkpoint"))
            if reason == "bugcheck" else None
        )
        rec = backend.recover(
            reason=reason, checkpoint=checkpoint,
            **_allow_kw(policy),
        )
        record["recoveries"] += 1
        if not rec.get("ok"):
            set_lab_anomaly("bisect recovery failed", {"job_id": job_id, "result": rec})
            raise BackendError(f"bisect recovery failed: {rec.get('error') or rec}")
        if checkpoint:
            gate = backend.post_restore_gate()
            if not gate.get("ok"):
                set_lab_anomaly("bisect post-restore gate failed", {"gate": gate})
                raise BackendError(f"bisect post-restore gate failed: {gate.get('error') or gate}")

    def _trial(seq: list[dict[str, Any]]) -> tuple[bool, dict[str, Any] | None]:
        if record["recoveries"] >= max_rec:
            raise _BisectBudgetStop()
        record["trials"] += 1
        sig_res, sig_verdict, info = _bisect_exec_sequence(
            job_id, cfg, backend, seq, batch_no + record["trials"],
            expected_verdict=exp_verdict or None,
            expected_sig_v1=exp_sig_v1 or None,
            expected_sig=None,  # signature_v1 is the stable identity check
        )
        signals = info.get("signals") or []
        if signals:
            # Recover for every trial that produced any signal (even a
            # mismatched one) so the lab returns to a clean baseline.
            _recover((signals[0][2] if signals else sig_verdict) or {})
        if sig_res is not None and sig_verdict is not None:
            return True, sig_verdict
        return False, None

    k = len(executed) - 1
    minimal_seq: list[dict[str, Any]] = []
    best_reproducible: list[dict[str, Any]] = []
    try:
        # 1) Single-case pre-replay.
        single_hit, single_v = _trial([signal_case])
        if single_hit:
            record["status"] = "single_reproduced"
            record["minimal_sequence"] = [signal_case]
            record["prefix_length"] = 1
            record["minimal_verdict"] = (single_v or signal_verdict).get("verdict")
            minimal_seq = [signal_case]
        else:
            # 2) Full prefix pre-replay: not reproducing even with the whole
            # batch prefix => flaky, stop immediately.
            full_hit, full_v = _trial(executed)
            if not full_hit:
                record["status"] = "flaky"
                record["flaky"] = True
                _bisect_tag_flaky(
                    job_id, cfg, state, signal_case, signal_verdict,
                    "pre_replay_not_reproduced",
                )
            else:
                best_reproducible = list(executed)
                # 3) Binary-search the minimal preceding sequence (lo known
                # reproducible, hi = single known non-reproducible).
                lo, hi = 0, k
                best_verdict = full_v
                while hi - lo > 1:
                    if record["recoveries"] >= max_rec:
                        raise _BisectBudgetStop()
                    mid = (lo + hi) // 2
                    hit, hv = _trial(executed[mid:])
                    if hit:
                        lo = mid
                        best_reproducible = list(executed[mid:])
                        best_verdict = hv
                    else:
                        hi = mid
                minimal_seq = executed[lo:]
                record["status"] = "prefix_reproduced"
                record["minimal_sequence"] = minimal_seq
                record["prefix_length"] = len(minimal_seq)
                record["minimal_verdict"] = (best_verdict or signal_verdict).get("verdict")
    except _BisectBudgetStop:
        record["status"] = "recoveries_budget_exhausted"
        if best_reproducible:
            minimal_seq = best_reproducible
            record["minimal_sequence"] = minimal_seq
            record["prefix_length"] = len(minimal_seq)
            record["prefix_partial"] = True
        elif record.get("minimal_sequence"):
            minimal_seq = record["minimal_sequence"]
        state.setdefault("warnings", []).append(
            f"bisect stopped at independent recovery budget {max_rec}"
        )
    except Exception as exc:  # bisect must never fail the parent job
        record["status"] = f"error:{type(exc).__name__}"
        record["error"] = str(exc)[:200]
        state.setdefault("warnings", []).append(f"bisect error: {exc}")

    # Save repro bundle (minimal single case or minimal preceding sequence).
    if record.get("minimal_sequence"):
        bundle = {
            "job_id": job_id,
            "campaign_id": cfg.get("id"),
            "batch": record.get("batch"),
            "signal_case": signal_case,
            "signal_verdict": {
                "verdict": signal_verdict.get("verdict"),
                "signature": signal_verdict.get("signature"),
                "signature_v1": signal_verdict.get("signature_v1"),
            },
            "reproducible": True,
            "flaky": False,
            "minimal_sequence": record["minimal_sequence"],
            "prefix_length": record.get("prefix_length"),
            "prefix_partial": bool(record.get("prefix_partial")),
            "trials": record.get("trials"),
            "bisect_recoveries": record.get("recoveries"),
            "observed_result": {
                "rc": signal_result.get("rc"),
                "timed_out": bool(signal_result.get("timed_out")),
                "status": signal_result.get("status") or {},
                "host_signal": signal_result.get("host_signal"),
            },
            "saved_at": iso(),
        }
        try:
            from .repro_bundle import export_repro as _export_repro

            bundle["single_case_repro"] = None
            out_dir = ensure_dir(
                config.job_dir(job_id) / "repro_bundles"
                / f"bisect-{int(signal_case.get('index', 0)):05d}"
            )
            bpath = out_dir / "repro_bundle.json"
            atomic_write_json(bpath, bundle)
            dpath = out_dir / "cases.jsonl"
            with open(dpath, "w", encoding="utf-8") as fh:
                for c in minimal_seq:
                    fh.write(json.dumps(c, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
            record["bundle"] = _rel(bpath)
            record["bundle_cases"] = _rel(dpath)
            state.setdefault("repro_bundles", []).append(record["bundle"])
            if len(minimal_seq) == 1:
                try:
                    single = _export_repro(job_id, str(signal_case.get("case_id")), out_dir / "single")
                    bundle["single_case_repro"] = single.get("artifact_dir") or single.get("out_dir")
                    atomic_write_json(bpath, bundle)
                except Exception as exc:
                    bundle["single_case_repro_error"] = str(exc)[:200]
        except Exception as exc:
            record["bundle_error"] = str(exc)[:200]

    bis.setdefault("items", []).append(record)
    bis["last"] = record
    bis.setdefault("recoveries", 0)
    bis["recoveries"] = int(bis["recoveries"]) + int(record.get("recoveries", 0))
    bis.setdefault("trials", 0)
    bis["trials"] = int(bis["trials"]) + int(record.get("trials", 0))
    try:
        atomic_write_json(
            config.job_dir(job_id) / "bisect.json",
            {"ok": True, "items": bis["items"], "ts": iso()},
        )
    except Exception:
        pass
    return record


def _schedule_cdb_analysis(
    job_id: str, cfg: dict[str, Any], state: dict[str, Any],
    eval_ev: dict[str, Any] | None, case_dir: Path | None,
    backend: BaseBackend | None = None,
) -> list[str]:
    """D-3: queue non-blocking dump analysis after a signal/dump capture."""
    if not cfg.get("oracle", {}).get("collect_dumps"):
        return []
    dump_files = as_list((eval_ev or {}).get("l1", {}).get("dump_files"))
    if not dump_files:
        return []
    tasks: list[str] = []
    try:
        from . import win_debug
    except Exception:
        return []
    location = str(cfg.get("cdb_location") or os.environ.get("HVLAB_CDB_LOCATION", "l0"))
    for item in dump_files[:5]:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        local_path = None
        if case_dir is not None:
            ddir = case_dir / "dumps"
            if ddir.is_dir():
                cand = ddir / Path(str(item["path"]).replace("\\", "/")).name
                if cand.exists():
                    local_path = cand
        target_path = local_path or str(item["path"])
        try:
            tid = win_debug.analyze_dump_async(
                target_path, location=location,
                backend=(None if location == "l0" else backend),
            )
            tasks.append(tid)
        except Exception as exc:
            state.setdefault("warnings", []).append(f"cdb async schedule failed: {exc}")
    if tasks:
        state.setdefault("cdb_tasks", []).extend(tasks)
    return tasks


def _drain_cdb_analysis(job_id: str, state: dict[str, Any], timeout_s: float = 30.0) -> None:
    tasks = list(state.get("cdb_tasks") or [])
    if not tasks:
        return
    try:
        from . import win_debug
    except Exception:
        return
    results: dict[str, Any] = {}
    deadline = time.monotonic() + timeout_s
    remaining = list(tasks)
    while remaining and time.monotonic() < deadline:
        for tid in list(remaining):
            res = win_debug.analysis_result(tid)
            if res is not None:
                results[tid] = res
                remaining.remove(tid)
        if remaining:
            time.sleep(0.2)
    for tid in remaining:
        results[tid] = {"ok": False, "pending": True, "task_id": tid}
    try:
        ensure_dir(config.job_dir(job_id))
        atomic_write_json(config.job_dir(job_id) / "cdb_results.json",
                          {"ok": True, "results": results, "ts": iso()})
    except Exception:
        pass
    state["cdb_drained"] = {"completed": len(results) - len(remaining), "pending": len(remaining)}


def _prune_checkpoints_if_needed(
    job_id: str, cfg: dict[str, Any], backend: BaseBackend, state: dict[str, Any],
    *, final: bool = False,
) -> None:
    if not cfg.get("lazy_checkpoint", True):
        return
    restores = int(state.get("checkpoint_restores", 0))
    threshold = int(cfg.get("checkpoint_prune_after_restores", 5))
    try:
        # Only prune generic checkpoints when the restore threshold is reached
        # (or AVHDX growth triggers backend prune); never on every campaign end,
        # because that would delete the lab's curated checkpoints.
        if restores >= threshold or state.get("force_checkpoint_prune"):
            res = backend.checkpoint_prune(
                max_snapshots=int(cfg.get("checkpoint_keep", 3)),
                max_avhdx_gb=float(cfg.get("avhdx_max_gb", 20.0)),
            )
            state["checkpoint_prune"] = res
        # Campaign end: remove ONLY this job's lazy baseline.
        base_cp = state.get("lazy_checkpoint")
        if final and base_cp:
            try:
                dele = backend.checkpoint_delete([str(base_cp)])
                state["lazy_checkpoint_deleted"] = dele
            except Exception as exc:
                state.setdefault("warnings", []).append(f"lazy checkpoint delete failed: {exc}")
    except Exception as exc:
        state.setdefault("warnings", []).append(f"checkpoint prune failed: {exc}")


def _allow_kw(policy: Any) -> dict[str, Any]:
    if isinstance(policy, dict) and "allow_host_wide_recovery" in policy:
        return {"allow_host_wide_recovery": policy["allow_host_wide_recovery"]}
    return {}


def _cfg_recovery_kw(cfg: dict[str, Any]) -> dict[str, Any]:
    rec = cfg.get("recovery")
    return _allow_kw(rec if isinstance(rec, dict) else {})


def _maybe_recover(
    job_id: str,
    cfg: dict[str, Any],
    backend: BaseBackend,
    state: dict[str, Any],
    verdict: dict[str, Any],
    case: dict[str, Any],
    l1_evidence: dict[str, Any] | None,
) -> dict[str, Any]:
    v = verdict.get("verdict")
    reason = "bugcheck" if v == "host_bugcheck" else ("vmwp_crash" if v == "vmwp_crash" else "wedge")
    policy = cfg.get("recovery", {})
    if v == "host_wedge" and policy.get("on_wedge") == "none":
        state.setdefault("warnings", []).append("recovery skipped by on_wedge=none")
        return {"ok": False, "skipped": True}
    checkpoint = (
        (cfg.get("checkpoint") or state.get("lazy_checkpoint"))
        if (reason == "bugcheck" or cfg.get("restore_on_signal")) else None
    )
    if reason == "bugcheck" and policy.get("on_bugcheck") == "collect_then_restore" and not checkpoint:
        checkpoint = None
    _rec_started = time.monotonic()
    try:
        res = backend.recover(
            reason=reason, checkpoint=checkpoint,
            **_allow_kw(policy),
        )
    except BackendError as e:
        res = {"ok": False, "error": str(e), "reason": reason}
    # D-2: post-restore health gate must pass before the next case runs.
    if res.get("ok") and checkpoint:
        state["checkpoint_restores"] = int(state.get("checkpoint_restores", 0)) + 1
        try:
            gate = backend.post_restore_gate()
        except Exception as exc:
            gate = {"ok": False, "error": str(exc)}
        res["post_restore_gate"] = gate
        if not gate.get("ok"):
            res["ok"] = False
            res["error"] = "post-restore gate failed: " + str(gate.get("error") or gate)
    state["recovery_s"] = float(state.get("recovery_s", 0.0)) + (time.monotonic() - _rec_started)
    n = int(state.get("recoveries", 0)) + 1
    state["recoveries"] = n
    rec_dir = ensure_dir(config.job_dir(job_id) / "recoveries")
    payload = {
        "job_id": job_id,
        "recovery_index": n,
        "reason": reason,
        "case_id": case.get("case_id"),
        "case_sha256": case.get("case_sha256"),
        "verdict": v,
        "signature": verdict.get("signature"),
        "result": res,
        "ts": iso(),
    }
    atomic_write_json(rec_dir / f"{n:04d}.json", payload)
    db.update_job(job_id, recoveries=n)
    db.add_event(
        "recovery",
        {"index": n, "reason": reason, "ok": bool(res.get("ok")), "case": case.get("case_id")},
        job_id,
    )
    return res


def _bump_resume_cursor(job_id: str, state: dict[str, Any], progress_path: Path) -> int:
    done = last_progress_by_index(progress_path)
    completed = [idx for idx, rec in done.items() if rec.get("phase") == "done"]
    cursor = max(completed) + 1 if completed else 0
    state["resume_cursor"] = cursor
    db.update_job(job_id, resume_cursor=cursor)
    return cursor


def run_job(job_id: str) -> int:
    backend: BaseBackend | None = None
    job = db.get_job(job_id)
    if not job:
        print(f"job not found: {job_id}", file=sys.stderr)
        return 2
    if job["state"] in ("done", "failed", "cancelled"):
        return 0
    ensure_dir(config.state_dir())
    # Peek target guest before locking so independent guests can run concurrently.
    guest_id = str(job.get("guest") or "l2")
    try:
        peek_path = Path(job["yaml_path"])
        if not peek_path.exists():
            peek_path = config.job_dir(job_id) / "campaign.yaml"
        if peek_path.exists():
            guest_id = str(load_campaign(peek_path).get("guest") or guest_id)
    except Exception:
        pass
    db.add_event("lock_wait", {"guest": guest_id}, job_id)
    _lock_ctx = guest_lock(guest_id)
    _lock_ctx.__enter__()
    db.add_event("lock_acquired", {"pid": os.getpid(), "guest": guest_id}, job_id)
    try:
        job = db.get_job(job_id) or job
        if job["state"] == "cancelled":
            return 0
        started_at = job.get("started_at") or iso()
        state = _load_job_state(job)
        state["status"] = "running"
        state["guest"] = guest_id
        state["started_at"] = started_at
        state.setdefault("run_started_monotonic", time.monotonic())
        state.setdefault("recovery_s", 0.0)
        state.setdefault("l2_exec_s", 0.0)
        state.setdefault("l1_collect_s", 0.0)
        state.setdefault("io_s", 0.0)
        state["runner_pid"] = os.getpid()
        write_heartbeat(job_id, state, force=True)
        state["lock_acquired_at"] = iso()
        save_job_state(
            job_id,
            state,
            {"state": "running", "started_at": started_at, "runner_pid": os.getpid()},
        )
        db.add_event("job_started", {"pid": os.getpid(), "guest": guest_id}, job_id)

        anomaly = lab_anomaly()
        if anomaly:
            raise BackendError(
                "lab anomaly recorded; run hvlabctl recover before new jobs: "
                f"{anomaly.get('reason')}")

        # Load campaign definition; verify it has not changed since submit.
        ypath = Path(job["yaml_path"])
        if not ypath.exists() or file_sha256(ypath) != job["yaml_sha256"]:
            snap = config.job_dir(job_id) / "campaign.yaml"
            if not snap.exists():
                raise CampaignError("campaign yaml changed or missing and no snapshot exists")
            ypath = snap
        cfg = load_campaign(ypath)
        storage_mode = str(cfg.get("storage") or "full")
        state["storage_mode"] = storage_mode

        jd = ensure_dir(config.job_dir(job_id))
        cases_path = jd / "cases.jsonl"
        use_streaming_adaptive = (
            bool(cfg.get("adaptive"))
            and bool(cfg.get("adaptive_streaming", True))
            and not cfg.get("_cases_from")
            and bool(cfg.get("_seeds_path"))
        )
        target_total = int(cfg.get("cases_total", 0))
        if cases_path.exists():
            cases = load_cases(cases_path)
            if use_streaming_adaptive:
                target_total = max(target_total, len(cases))
            else:
                target_total = len(cases)
        else:
            if use_streaming_adaptive and target_total > int(cfg["batch"]):
                init_seed_n = len(load_seeds(cfg["_seeds_path"], cfg["_schema"]))
                initial_limit = min(target_total, max(int(cfg["batch"]), init_seed_n + int(cfg["batch"])))
                cases = build_cases(cfg, cases_path, limit_count=initial_limit)
            else:
                cases = build_cases(cfg, cases_path)
                target_total = len(cases)
        cfg["cases_total"] = target_total
        total = target_total
        state["cases_total"] = total
        db.update_job(job_id, cases_total=total)
        manifest = {
            "job_id": job_id,
            "campaign": cfg["id"],
            "target": cfg["target"],
            "yaml_sha256": job["yaml_sha256"],
            "schema_sha256": file_sha256(cfg["_schema_path"]),
            "cases_sha256": file_sha256(cases_path),
            "cases_total": total,
            "batch": cfg["batch"],
            "seed": cfg.get("seed"),
            "assets": {
                p.name: file_sha256(p)
                for p in sorted((config.ROOT / "assets" / "l2").glob("*"))
                if p.is_file() and p.name != "SHA256SUMS"
            },
            "created_at": iso(),
            "archive_snapshot": Archive(
                cap=int(cfg.get("archive", {}).get("cap", 200))
            ).snapshot_hash(str(cfg["target"])),
            "archive_seeds_used": int(cfg.get("_archive_seeds_used", 0)),
            "kind": cfg.get("kind", "normal"),
        }
        atomic_write_json(jd / "manifest.json", manifest)

        cleanup_stale_mux()
        backend = get_backend(cfg)
        _t0 = time.monotonic()
        pre = backend.preflight()
        record_phase(job_id, "preflight", time.monotonic() - _t0, ok=bool(pre.get("ok")))
        atomic_write_json(jd / "preflight.json", pre)
        if not pre.get("ok"):
            raise BackendError(f"preflight failed: {pre.get('error') or 'checks failed'}")

        # D-4: pause new campaigns safely when L1 storage is below threshold
        # (after an automatic prune attempt).
        if cfg.get("l1_disk_guard", True):
            try:
                from .maintenance import check_l1_storage

                stor = check_l1_storage(
                    backend,
                    threshold_gb=float(cfg.get("l1_free_gb_min", 15.0)),
                    auto_prune=bool(cfg.get("l1_auto_prune", True)),
                )
                state["l1_storage"] = stor
                atomic_write_json(jd / "l1_storage.json", stor)
                if stor.get("paused"):
                    raise BackendError(
                        "l1_storage_low: free %.1f GiB < threshold %.1f GiB; campaign safely paused"
                        % (float(stor.get("free_gb") or 0), float(stor.get("threshold_gb") or 0))
                    )
            except BackendError:
                raise
            except Exception as exc:
                state.setdefault("warnings", []).append(f"l1 storage check failed: {exc}")

        time_sync = next(
            (c for c in (pre.get("checks") or []) if isinstance(c, dict) and c.get("name") == "time_sync"),
            None,
        )
        if time_sync is not None:
            manifest["time_sync"] = time_sync
            state["time_sync"] = time_sync
            atomic_write_json(jd / "manifest.json", manifest)

        if cfg.get("checkpoint"):
            _t0 = time.monotonic()
            cp = backend.ensure("checkpoint", cfg["checkpoint"])
            record_phase(job_id, "checkpoint", time.monotonic() - _t0, ok=bool(cp.get("ok")))
            atomic_write_json(jd / "checkpoint.json", cp)
            if not cp.get("ok"):
                raise BackendError(f"checkpoint ensure failed: {cp.get('error') or cp}")

        # Slice 3 sensitivity ensure: requested profile must match
        # the measured actual state, or the campaign does not start.
        # Toggle+reboot happens only with sensitivity_allow_reboot.
        pre_sens = (pre.get("details") or {}).get("sensitivity")
        actual_sens = (
            pre_sens
            if isinstance(pre_sens, dict) and pre_sens.get("profile") not in (None, "", "unknown")
            else None
        )
        _t0 = time.monotonic()
        sens = backend.ensure_sensitivity(
            str(cfg.get("sensitivity", "none")),
            allow_reboot=bool(cfg.get("sensitivity_allow_reboot", False)),
            actual_state=actual_sens,
            plugin=cfg.get("_plugin") or cfg.get("target"),
        )
        record_phase(job_id, "sensitivity", time.monotonic() - _t0, ok=bool(sens.get("ok")))
        atomic_write_json(jd / "sensitivity.json", sens)
        state["sensitivity"] = {
            "requested": sens.get("requested"),
            "actual": sens.get("actual"),
            "match": bool(sens.get("match")),
            "changed": bool(sens.get("changed")),
        }
        save_job_state(job_id, state)
        if not sens.get("ok"):
            if sens.get("error") == "pre_verifier_checkpoint_failed":
                cp_err = (
                    (sens.get("checkpoint") or {}).get("error")
                    if isinstance(sens.get("checkpoint"), dict)
                    else ""
                )
                cp_detail = f": {str(cp_err).strip()[:200]}" if cp_err else ""
                raise BackendError(
                    f"pre-verifier L0 checkpoint failed before sensitivity change "
                    f"(requested {sens.get('requested')}, actual {sens.get('actual')}){cp_detail}; "
                    f"next: {sens.get('next')}"
                )
            reasons: list[str] = []
            if sens.get("missing_drivers"):
                reasons.append("missing verifier drivers: " + ", ".join(sens["missing_drivers"]))
            if sens.get("missing_exes"):
                reasons.append("missing pageheap exes: " + ", ".join(sens["missing_exes"]))
            suffix = f" ({'; '.join(reasons)})" if reasons else ""
            raise BackendError(
                "sensitivity mismatch: requested "
                f"{sens.get('requested')} actual {sens.get('actual')}{suffix}; "
                f"next: {sens.get('next')}"
            )
        state["engine"] = cfg.get("engine", "hypothesis")
        state["kind"] = cfg.get("kind", "normal")
        state["budget"] = cfg.get("budget", {})
        state["hypothesis"] = cfg.get("hypothesis", {})

        # Open persistent L1/L2 session before controls so controls,
        # exploration batches, and archive replay all reuse one setup.
        backend.open_session(job_id, cfg)

        # Slice 1 controls: reachability gate before exploration cases.
        _t0 = time.monotonic()
        controls_result = run_controls(job_id, cfg, backend)
        record_phase(job_id, "controls", time.monotonic() - _t0, ok=bool(controls_result.get("ok")))
        state["controls"] = controls_result
        atomic_write_json(jd / "controls.json", controls_result)
        write_heartbeat(job_id, state, force=True)
        if not controls_result.get("ok"):
            detail = controls_result.get("detail") or {}
            signalled = any(
                isinstance(d, dict) and (d.get("host_signal") or d.get("guest_signal")
                                         or d.get("timed_out"))
                for d in detail.values())
            if signalled:
                try:
                    rec = backend.recover(
                        reason="wedge",
                        **_cfg_recovery_kw(cfg),
                    )
                except Exception as e:
                    rec = {"ok": False, "error": str(e)}
                state["controls_recovery"] = rec
                if not rec.get("ok"):
                    set_lab_anomaly("controls signal recovery failed",
                                    {"job_id": job_id, "result": rec})
            state["status"] = "controls_failed"
            state["cases_done"] = 0
            save_job_state(job_id, state)
            _append_final_summary(job_id, cfg, state, "controls_failed")
            db.add_event("controls_failed", {"controls": controls_result}, job_id)
            write_heartbeat(job_id, state, force=True)
            save_job_state(
                job_id, state,
                {"state": "controls_failed", "finished_at": iso(),
                 "error": "controls failed: reachability not established"},
            )
            return 2

        # D-2: Lazy Checkpoint — one clean baseline at campaign start; restore
        # only on anomaly/pollution, never per batch.
        if cfg.get("checkpoint"):
            state["lazy_checkpoint"] = cfg.get("checkpoint")
        elif cfg.get("lazy_checkpoint", True):
            base_cp = f"hvlab-base-{str(job_id)[-8:]}"
            _t0 = time.monotonic()
            cp = backend.ensure("checkpoint", base_cp)
            record_phase(job_id, "lazy_checkpoint", time.monotonic() - _t0, ok=bool(cp.get("ok")))
            atomic_write_json(jd / "lazy_checkpoint.json", cp)
            state["lazy_checkpoint"] = base_cp if cp.get("ok") else None
            if not cp.get("ok"):
                state.setdefault("warnings", []).append(
                    f"lazy baseline checkpoint failed: {cp.get('error') or cp}"
                )
        else:
            state["lazy_checkpoint"] = None

        progress_path = jd / "progress.jsonl"
        done_map = last_progress_by_index(
            progress_path, warnings_out=state.setdefault("warnings", [])
        )
        completed = {idx for idx, rec in done_map.items() if rec.get("phase") == "done"}
        _t0 = time.monotonic()
        baseline = backend.collect(
            since=iso(now_utc()), include_l2=False, include_threads=False
        )
        _base_dt = time.monotonic() - _t0
        state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + _base_dt
        record_phase(job_id, "baseline", _base_dt)
        atomic_write_json(jd / "l1_baseline.json", baseline.get("l1", {}))
        next_batch = int(state.get("next_batch", 0))
        # Per-batch process/event baseline (updated after every batch/recovery).
        last_collect = baseline
        adaptive: AdaptiveExplorer | None = None
        initial_seed_count = 0
        if cfg.get("adaptive") and not cfg.get("_cases_from") and cfg.get("_seeds_path"):
            init_seeds = load_seeds(cfg["_seeds_path"], cfg["_schema"])
            initial_seed_count = len(init_seeds)
            seen_done = {
                effective_param_sig(c.get("params") or {}, cfg["_schema"])
                for c in cases
                if int(c.get("index", 0)) in completed
            }
            arch_seeds: list[dict[str, Any]] = []
            if cfg.get("archive", {}).get("enabled", True):
                try:
                    arch_seeds = Archive(
                        cap=int(cfg.get("archive", {}).get("cap", 200))
                    ).select_seeds(str(cfg["target"]), limit=20, bump_uses=False)
                except Exception:
                    arch_seeds = []
            adaptive = AdaptiveExplorer(
                cfg["_schema"],
                init_seeds,
                ops=cfg.get("ops"),
                mode=cfg.get("mode", "structured"),
                base_seed=int(cfg.get("seed", 1337)),
                seen_sigs=seen_done,
                archive_seeds=arch_seeds or None,
            )

        def remaining_cases() -> list[dict[str, Any]]:
            return [c for c in cases if int(c.get("index", 0)) not in completed]

        def _ensure_streaming_batch(needed: int) -> None:
            if not use_streaming_adaptive or adaptive is None:
                return
            rem_len = sum(1 for c in cases if int(c.get("index", 0)) not in completed)
            shortfall = min(needed, max(0, total - len(cases))) - rem_len
            if shortfall <= 0 and len(cases) < total and rem_len == 0:
                shortfall = min(needed, total - len(cases))
            if shortfall <= 0 or len(cases) >= total:
                return
            start_idx = len(cases)
            new_indices = list(range(start_idx, min(total, start_idx + shortfall)))
            new_cases = adaptive.generate_next_batch(new_indices, next_batch)
            if not new_cases:
                return
            cases.extend(new_cases)
            with open(cases_path, "a", encoding="utf-8") as cf:
                for nc in new_cases:
                    cf.write(json.dumps(nc, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")

        while True:
            jrow = db.get_job(job_id) or {}
            if jrow.get("state") == "cancelled":
                state["status"] = "cancelled"
                state["session_stats"] = backend.session_stats()
                save_job_state(job_id, state)
                _append_final_summary(job_id, cfg, state, "cancelled")
                _export_manifest_safe(job_id, cfg, state)
                save_job_state(job_id, state)
                db.update_job(job_id, finished_at=iso())
                db.add_event("job_cancelled", {}, job_id)
                return 0
            _ensure_streaming_batch(int(cfg["batch"]))
            rem = remaining_cases()
            if not rem:
                break
            # Slice 1 budget stop: normal termination, evidence preserved.
            budget = cfg.get("budget", {}) or {}
            budget_stop = None
            if budget.get("recoveries") is not None and int(state.get("recoveries", 0)) >= int(budget["recoveries"]) and int(state.get("recoveries", 0)) > 0:
                budget_stop = "recoveries"
            if not budget_stop and budget.get("wall_min"):
                elapsed_min = (time.monotonic() - float(state.get("run_started_monotonic", time.monotonic()))) / 60.0
                if elapsed_min >= float(budget["wall_min"]):
                    budget_stop = "wall_min"
            if not budget_stop and budget.get("cases") and len(completed) >= int(budget["cases"]):
                budget_stop = "cases"
            max_consec = int(budget.get("max_consecutive_errors", 0) or 0)
            if not budget_stop and max_consec > 0 and int(state.get("consecutive_errors", 0)) >= max_consec:
                budget_stop = "max_consecutive_errors"
            max_inc_ratio = float(budget.get("max_inconclusive_ratio", 0.0) or 0.0)
            min_inc_cases = int(budget.get("max_inconclusive_min_cases", 50) or 50)
            if not budget_stop and max_inc_ratio > 0.0 and len(completed) >= min_inc_cases:
                inc_count = int((state.get("verdicts") or {}).get("inconclusive", 0))
                if (inc_count / max(1, len(completed))) > max_inc_ratio:
                    budget_stop = "max_inconclusive_ratio"
            if budget_stop:
                state["status"] = "budget_stop"
                state["budget_stop"] = budget_stop
                state["cases_done"] = len(completed)
                _t0 = time.monotonic()
                _finalize_archive(job_id, cfg, backend, state)
                _prune_checkpoints_if_needed(job_id, cfg, backend, state, final=True)
                _drain_cdb_analysis(job_id, state)
                record_phase(job_id, "finalize_archive", time.monotonic() - _t0)
                state["session_stats"] = backend.session_stats()
                _queue_sensitivity_repro(job_id, cfg, state, cases)
                _bump_resume_cursor(job_id, state, progress_path)
                save_job_state(job_id, state)
                _append_final_summary(job_id, cfg, state, "budget_stop")
                _export_manifest_safe(job_id, cfg, state)
                _fold_repro_result(job_id, cfg, "budget_stop", backend=backend, state=state)
                db.add_event("budget_stop", {"reason": budget_stop, "cases_done": len(completed)}, job_id)
                write_heartbeat(job_id, state, force=True)
                save_job_state(job_id, state, {"state": "budget_stop", "finished_at": iso()})
                return 0
            write_heartbeat(job_id, state)
            batch_cases = rem[: int(cfg["batch"])]
            batch_start = iso(now_utc())
            batch_results: list[dict[str, Any]] = []
            recovered_this_batch = False
            batch_aborted = False
            batch_evidence: dict[str, Any] | None = None
            batch_l1_delta: dict[str, Any] | None = None
            _batch_t0 = time.monotonic()
            _last_cancel_check = _batch_t0
            _l2_t0 = _batch_t0
            with BatchIOBuffer(job_id, str(cfg["id"]), storage=storage_mode, flush_every=50) as io_buf:
                try:
                    gen = backend.iter_execute_batch(job_id, cfg, batch_cases, next_batch)
                    for result in gen:
                        if len(batch_results) > 0 and (
                            len(batch_results) % 10 == 0 or time.monotonic() - _last_cancel_check >= 0.5
                        ):
                            _last_cancel_check = time.monotonic()
                            if (db.get_job(job_id) or {}).get("state") == "cancelled":
                                batch_aborted = True
                                break
                        case = match_result_case(batch_cases, result)
                        if case is None:
                            continue
                        verdict = classify_case(case, result, None, cfg)
                        is_new_key, nkey = _archive_track(cfg, state, case, result, verdict, job_id)
                        cdir = record_case(
                            job_id, cfg, case, result, verdict, state,
                            storage=storage_mode, io_buf=io_buf, is_novel=is_new_key,
                        )
                        if adaptive is not None:
                            adaptive.observe(
                                case, result, verdict,
                                is_new_key=is_new_key, novelty_key=nkey,
                            )
                        race_group = (case.get("params") or {}).get("_race_group")
                        if race_group:
                            grp = state.setdefault("race_groups", {}).setdefault(
                                str(race_group), {"attempts": 0, "successes": 0, "signature": None}
                            )
                            grp["attempts"] = int(grp.get("attempts", 0)) + 1
                            if verdict.get("is_signal"):
                                grp["successes"] = int(grp.get("successes", 0)) + 1
                                grp["signature"] = verdict.get("signature")
                        if verdict.get("verdict") in ("inconclusive", "host_error"):
                            state["consecutive_errors"] = int(state.get("consecutive_errors", 0)) + 1
                        else:
                            state["consecutive_errors"] = 0
                        batch_results.append(
                            {"case": case, "result": result, "verdict": verdict, "recorded": True}
                        )
                        completed.add(int(case.get("index", 0)))
                        state["cases_done"] = len(completed)
                        write_heartbeat(job_id, state)
                        state["resume_cursor"] = int(case.get("index", 0)) + 1
                        now_m = time.monotonic()
                        last_save = float(state.get("_last_state_save", 0.0))
                        if verdict.get("is_signal") or (len(completed) % 50 == 0) or (now_m - last_save >= 1.0):
                            state["_last_state_save"] = now_m
                            save_job_state(job_id, state, {"resume_cursor": state["resume_cursor"]})
                        if verdict.get("is_signal"):
                            io_buf.flush(fsync=True)
                            _c_t0 = time.monotonic()
                            eval_ev = backend.collect(
                                since=batch_start,
                                case_dir=cdir,
                                copy_dumps=bool(cfg.get("oracle", {}).get("collect_dumps")),
                                include_l2=False,
                            )
                            state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (time.monotonic() - _c_t0)
                            batch_evidence = eval_ev
                            _schedule_cdb_analysis(job_id, cfg, state, eval_ev, cdir, backend)
                            batch_l1_delta = l1_delta(last_collect, eval_ev)
                            v2 = classify_case(case, result, batch_l1_delta, cfg)
                            if v2 != verdict:
                                _track_refined(cfg, state, case, result, verdict, v2, job_id)
                                verdict = v2
                                record_case(
                                    job_id, cfg, case, result, verdict, state,
                                    l1_evidence=eval_ev, storage=storage_mode, io_buf=io_buf, is_novel=True,
                                )
                                io_buf.flush(fsync=True)
                                batch_results[-1]["verdict"] = verdict
                            if verdict.get("is_signal"):
                                rec = _maybe_recover(job_id, cfg, backend, state, verdict, case, eval_ev)
                                save_job_state(job_id, state, {"recoveries": state.get("recoveries", 0)})
                                recovered_this_batch = True
                                batch_aborted = True
                                if not rec.get("ok") and not rec.get("skipped"):
                                    set_lab_anomaly("recovery failed",
                                                    {"job_id": job_id, "result": rec})
                                    raise BackendError(f"recovery failed: {rec.get('error') or rec}")
                                _c_t1 = time.monotonic()
                                last_collect = backend.collect(
                                    since=iso(now_utc()), include_l2=False, include_threads=False
                                )
                                state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (time.monotonic() - _c_t1)
                                if len(batch_results) > 1:
                                    try:
                                        _bisect_batch_signal(
                                            job_id, cfg, backend, state,
                                            [r["case"] for r in batch_results],
                                            case, result, verdict,
                                        )
                                    except Exception as exc:
                                        state.setdefault("warnings", []).append(
                                            f"bisect failed: {exc}"
                                        )
                                    # Refresh baseline after bisect recoveries.
                                    _c_t2 = time.monotonic()
                                    try:
                                        last_collect = backend.collect(
                                            since=iso(now_utc()), include_l2=False, include_threads=False
                                        )
                                    except Exception:
                                        pass
                                    state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (
                                        time.monotonic() - _c_t2
                                    )
                                break
                        if result.get("timed_out") or result.get("connection_lost"):
                            batch_aborted = True
                            break
                except BackendError as be:
                    if (
                        "reinit after cleanup failure:" in str(be)
                        and cfg.get("recovery", {}).get("on_wedge") != "none"
                    ):
                        io_buf.flush(fsync=True)
                        state.setdefault("warnings", []).append(
                            f"batch {next_batch} channel reinit failed; recovering guest: {str(be)[:200]}"
                        )
                        _rec_t0 = time.monotonic()
                        rec = backend.recover(
                            reason="wedge",
                            **_cfg_recovery_kw(cfg),
                        )
                        rec_s = time.monotonic() - _rec_t0
                        state["recoveries"] = int(state.get("recoveries", 0)) + 1
                        state["recovery_s"] = float(state.get("recovery_s", 0.0)) + rec_s
                        record_phase(
                            job_id,
                            "recover",
                            rec_s,
                            ok=bool(rec.get("ok")),
                            reason="channel_reinit_failed",
                        )
                        save_job_state(job_id, state, {"recoveries": state["recoveries"]})
                        if not rec.get("ok"):
                            set_lab_anomaly(
                                "channel reinit recovery failed",
                                {"job_id": job_id, "result": rec},
                            )
                            raise BackendError(
                                f"recovery failed after channel reinit failure: {rec.get('error') or rec}"
                            )
                        recovered_this_batch = True
                        batch_aborted = True
                        _c_t1 = time.monotonic()
                        last_collect = backend.collect(
                            since=iso(now_utc()), include_l2=False, include_threads=False
                        )
                        state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (
                            time.monotonic() - _c_t1
                        )
                    else:
                        raise
                finally:
                    try:
                        close_fn = getattr(gen, "close", None)
                        if callable(close_fn):
                            close_fn()
                    except Exception:
                        pass
            state["io_s"] = float(state.get("io_s", 0.0)) + io_buf.io_s
            state["l2_exec_s"] = float(state.get("l2_exec_s", 0.0)) + max(
                0.0, (time.monotonic() - _l2_t0) - io_buf.io_s
            )

            if not batch_aborted:
                if batch_evidence is None:
                    _c_t0 = time.monotonic()
                    if cfg.get("l1_fast_collect", True):
                        batch_evidence = backend.collect_fast(
                            since=batch_start, last_collect=last_collect
                        )
                    else:
                        batch_evidence = backend.collect(
                            since=batch_start, case_dir=None, include_l2=False, include_threads=False
                        )
                    state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (time.monotonic() - _c_t0)
                batch_l1_delta = l1_delta(last_collect, batch_evidence)
                l1_sig_exists = any(
                    e.get("id") in (1001,) for e in batch_l1_delta.get("new_events", [])
                ) or batch_l1_delta.get("vmwp_crashed") or batch_l1_delta.get("vmms_restarted") or batch_l1_delta.get("vm_not_running")
                if l1_sig_exists and batch_results and not any(
                    r["verdict"].get("is_signal") for r in batch_results
                ):
                    last_rec = batch_results[-1]
                    case = last_rec["case"]
                    v2 = classify_case(case, last_rec["result"], batch_l1_delta, cfg)
                    if v2.get("verdict") != last_rec["verdict"].get("verdict") or v2.get("is_signal"):
                        _track_refined(cfg, state, case, last_rec["result"],
                                       last_rec["verdict"], v2, job_id)
                        if adaptive is not None:
                            adaptive.observe(
                                case, last_rec["result"], v2,
                                is_new_key=bool(v2.get("is_signal")),
                                novelty_key=novelty_key(case, last_rec["result"], v2),
                            )
                        cdir = _case_dir(str(cfg["id"]), case, job_id)
                        record_case(
                            job_id, cfg, case, last_rec["result"], v2, state,
                            l1_evidence=batch_evidence, storage=storage_mode, is_novel=True,
                        )
                        last_rec["verdict"] = v2
                        if v2.get("is_signal"):
                            _c_t0 = time.monotonic()
                            ev = backend.collect(
                                since=batch_start,
                                case_dir=cdir,
                                copy_dumps=bool(cfg.get("oracle", {}).get("collect_dumps")),
                                include_l2=False,
                            )
                            _schedule_cdb_analysis(job_id, cfg, state, ev, cdir, backend)
                            state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (time.monotonic() - _c_t0)
                            rec = _maybe_recover(job_id, cfg, backend, state, v2, case, ev)
                            save_job_state(job_id, state, {"recoveries": state.get("recoveries", 0)})
                            recovered_this_batch = True
                            if not rec.get("ok") and not rec.get("skipped"):
                                set_lab_anomaly("recovery failed",
                                                {"job_id": job_id, "result": rec})
                                raise BackendError(f"recovery failed: {rec.get('error') or rec}")
                            if len(batch_results) > 1:
                                try:
                                    _bisect_batch_signal(
                                        job_id, cfg, backend, state,
                                        [r["case"] for r in batch_results],
                                        case, last_rec["result"], v2,
                                    )
                                except Exception as exc:
                                    state.setdefault("warnings", []).append(f"bisect failed: {exc}")
                            _c_t1 = time.monotonic()
                            last_collect = backend.collect(
                                since=iso(now_utc()), include_l2=False, include_threads=False
                            )
                            state["l1_collect_s"] = float(state.get("l1_collect_s", 0.0)) + (time.monotonic() - _c_t1)
                        else:
                            last_collect = batch_evidence
                else:
                    last_collect = batch_evidence
            # Phase 0-3: opt-in ETW/WPP event-ID histogram per batch.
            batch_etw: dict[str, int] = {}
            if cfg.get("etw") or os.environ.get("HVLAB_ETW_ENABLED", "0") == "1":
                try:
                    batch_etw = backend.collect_etw(since=batch_start)
                except Exception:
                    batch_etw = {}
                if batch_etw:
                    state["etw_event_ids"] = batch_etw
                    cands = state.get("archive_candidates") or []
                    cand_by_sha = {str(c.get("case", {}).get("case_sha256")): c for c in cands}
                    for br in batch_results:
                        if not isinstance(br.get("result"), dict):
                            continue
                        case_b = br.get("case") or {}
                        vert_b = br.get("verdict") or {}
                        # Compute the pre-ETW key before attaching so adaptive
                        # key_hits/history and archive candidates are re-keyed.
                        old_key = novelty_key(case_b, br["result"], vert_b)
                        br["result"]["etw_event_ids"] = batch_etw
                        new_key = novelty_key(case_b, br["result"], vert_b)
                        if new_key != old_key:
                            cand = cand_by_sha.get(str(case_b.get("case_sha256")))
                            if cand is not None:
                                cand["key"] = new_key
                                ck = state.get("_archive_cand_keys")
                                if isinstance(ck, set):
                                    ck.discard(old_key)
                                    ck.add(new_key)
                            if adaptive is not None:
                                if ok_old := adaptive.key_hits.pop(old_key, None):
                                    adaptive.key_hits[new_key] = int(adaptive.key_hits.get(new_key, 0)) + int(ok_old)
                                    for fe in adaptive.frontier:
                                        if fe.get("key") == old_key:
                                            fe["key"] = new_key
            # Persist batch evidence summary (compact).
            batch_log = {
                "batch": next_batch,
                "cases": len(batch_results),
                "etw_event_ids": batch_etw,
                "recovered": recovered_this_batch,
                "aborted": batch_aborted,
                "fast_collect": bool((batch_evidence or {}).get("fast_collect")),
                "l1_delta": {
                    "new_events": len((batch_l1_delta or {}).get("new_events", [])),
                    "vmwp_crashed": bool((batch_l1_delta or {}).get("vmwp_crashed")),
                    "vm_not_running": bool((batch_l1_delta or {}).get("vm_not_running")),
                },
                "ts": iso(),
            }
            ensure_dir(jd / "batches")
            atomic_write_json(jd / "batches" / f"{next_batch:05d}.json", batch_log)
            record_phase(
                job_id,
                "batch",
                time.monotonic() - _batch_t0,
                batch=next_batch,
                cases=len(batch_results),
                recovered=recovered_this_batch,
                aborted=batch_aborted,
                fast_collect=bool((batch_evidence or {}).get("fast_collect")),
            )
            next_batch += 1
            state["next_batch"] = next_batch
            state["cases_done"] = len(completed)
            if adaptive is not None and not batch_aborted:
                if use_streaming_adaptive:
                    _ensure_streaming_batch(int(cfg["batch"]))
                else:
                    rem_next = remaining_cases()
                    adapt_slots = [
                        int(c.get("index", 0))
                        for c in rem_next[: int(cfg["batch"])]
                        if int(c.get("index", 0)) >= initial_seed_count
                    ]
                    if adapt_slots:
                        new_batch = adaptive.generate_next_batch(adapt_slots, next_batch)
                        by_idx = {int(c["index"]): c for c in new_batch}
                        for pos, old_c in enumerate(cases):
                            idx = int(old_c.get("index", 0))
                            if idx in by_idx:
                                cases[pos] = by_idx[idx]
                        write_cases_jsonl(cases_path, cases)
                state["adaptive"] = adaptive.snapshot()
            state["session_stats"] = backend.session_stats()
            _bump_resume_cursor(job_id, state, progress_path)
            save_job_state(job_id, state)

        # Finalize done: replay archive candidates BEFORE closing session
        # so the replay batch reuses the warm L2Session.
        _t0 = time.monotonic()
        _finalize_archive(job_id, cfg, backend, state)
        _prune_checkpoints_if_needed(job_id, cfg, backend, state, final=True)
        _drain_cdb_analysis(job_id, state)
        record_phase(job_id, "finalize_archive", time.monotonic() - _t0)
        state["session_stats"] = backend.session_stats()
        _queue_sensitivity_repro(job_id, cfg, state, cases)
        state["status"] = "done"
        _bump_resume_cursor(job_id, state, progress_path)
        state["cases_done"] = len(completed)
        save_job_state(job_id, state)
        _append_final_summary(job_id, cfg, state, "done")
        _export_manifest_safe(job_id, cfg, state)
        _fold_repro_result(job_id, cfg, "done", backend=backend, state=state)
        db.add_event("job_done", {"cases_done": len(completed)}, job_id)
        write_heartbeat(job_id, state, force=True)
        save_job_state(job_id, state, {"state": "done", "finished_at": iso()})
        return 0
    except Exception as e:
        try:
            jrow = db.get_job(job_id) or {}
            state = _load_job_state(jrow) if jrow else {"job_id": job_id}
            if jrow.get("state") == "cancelled":
                state["status"] = "cancelled"
                save_job_state(job_id, state)
                _append_final_summary(
                    job_id, {"id": jrow.get("campaign_id", "unknown")}, state, "cancelled"
                )
                return 0
            state["status"] = "failed"
            state["error"] = f"{type(e).__name__}: {e}"
            try:
                _drain_cdb_analysis(job_id, state)
            except Exception:
                pass
            save_job_state(job_id, state, {"state": "failed", "error": str(e), "finished_at": iso()})
            db.add_event("job_failed", {"error": str(e)[:300]}, job_id)
            # Best-effort final summary without a full campaign config.
            try:
                cfg2 = load_campaign(config.job_dir(job_id) / "campaign.yaml")
            except Exception:
                cfg2 = {"id": jrow.get("campaign_id", "unknown")}
            try:
                _restore_parent_sensitivity(job_id, cfg2, state, backend=backend)
                save_job_state(job_id, state)
            except Exception:
                pass
            _append_final_summary(job_id, cfg2, state, "failed")
        except Exception:
            pass
        print(f"job {job_id} failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    finally:
        if backend is not None:
            try:
                if "cfg" in locals() and str(cfg.get("target", "")).startswith("container:"):
                    from .maintenance import reap_orphan_containers as _reap_orphans

                    _reap_orphans(backend, ttl_s=int(cfg.get("orphan_container_ttl_s", 3600)))
            except Exception:
                pass
            try:
                backend.close_session()
            except Exception:
                pass
        try:
            cleanup_stale_mux()
        except Exception:
            pass
        _lock_ctx.__exit__(None, None, None)
        _dispatch_next_queued(exclude_job_id=job_id)


# ---------------------------------------------------------------------------
# Worker-facing compact queries
# ---------------------------------------------------------------------------
def status_obj(job_id: str, max_bytes: int = 2048) -> dict[str, Any]:
    job = db.get_job(job_id)
    if not job:
        return {"ok": False, "error": "job not found", "job_id": job_id}
    counts = db.verdict_counts(job_id)
    signals = db.new_signals(job_id, limit=10)
    n_sig = db.signal_count(job_id)
    out = {
        "ok": True,
        "job_id": job_id,
        "campaign": job["campaign_id"],
        "state": job["state"],
        "cases_done": int(job.get("cases_done", 0)),
        "cases_total": int(job.get("cases_total", 0)),
        "counts": counts,
        "new_signals": n_sig,
        "signals": [
            {
                "case_id": s["case_id"],
                "case_sha256": s["case_sha256"],
                "verdict": s["verdict"],
                "signature": s["signature"],
                "path": s["path"],
            }
            for s in signals
        ],
        "recoveries": int(job.get("recoveries", 0)),
        "created_at": job["created_at"],
        "updated_at": job["updated_at"],
        "finished_at": job.get("finished_at"),
    }
    if job.get("error"):
        out["error"] = str(job["error"])[:300]
    try:
        _st = _load_job_state(job)
        if _st.get("etw_event_ids"):
            out["etw_event_ids"] = _st["etw_event_ids"]
    except Exception:
        pass
    if n_sig > len(signals):
        out["truncated"] = True
    if job.get("run_dir"):
        out["run_dir"] = _rel(Path(job["run_dir"]))
    # Keep under contract.
    while len(compact_json(out, max_bytes).encode("utf-8")) > max_bytes and out.get("signals"):
        out["signals"].pop()
        out["truncated"] = True
    return out


def jobs_summary(
    all_jobs: bool = False,
    active: bool = False,
    results: bool = False,
    limit: int = 10,
    campaign: str | None = None,
    state: str | None = None,
) -> dict[str, Any]:
    if state:
        states: list[str] | None = [s.strip() for s in state.split(",") if s.strip()]
    elif active:
        states = ["queued", "running", "recovering"]
    elif results:
        states = ["done", "failed", "cancelled", "budget_stop", "controls_failed"]
    elif all_jobs:
        states = None
    else:
        states = ["queued", "running", "recovering", "done", "failed", "cancelled", "budget_stop", "controls_failed"]
    rows = db.list_jobs(states=states, limit=limit, campaign_id=campaign)
    items = []
    for r in rows:
        items.append(
            {
                "job_id": r["job_id"],
                "campaign": r["campaign_id"],
                "state": r["state"],
                "cases_done": int(r.get("cases_done", 0)),
                "cases_total": int(r.get("cases_total", 0)),
                "recoveries": int(r.get("recoveries", 0)),
                "updated_at": r.get("updated_at"),
            }
        )
    return {"ok": True, "jobs": items, "count": len(items)}


def resume_jobs() -> dict[str, Any]:
    rows = db.list_jobs(states=["queued", "running"], limit=200)
    resumed = []
    alive = []
    for r in rows:
        jid = r["job_id"]
        pid = r.get("runner_pid")
        if db.runner_alive_for(pid, jid):
            alive.append(jid)
            continue
        if r["state"] == "running":
            db.update_job(jid, state="queued", runner_pid=None, error=None)
            db.add_event("resume_requeued", {"old_pid": pid}, jid)
    dispatched = _dispatch_next_queued()
    if dispatched is not None:
        resumed.append(dispatched)
    return {"ok": True, "resumed": resumed, "alive": alive}


def cancel_job(job_id: str) -> dict[str, Any]:
    job = db.get_job(job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    if job["state"] in ("done", "failed", "cancelled"):
        return {"ok": True, "job_id": job_id, "state": job["state"]}
    db.update_job(job_id, state="cancelled", finished_at=iso())
    db.add_event("cancel_requested", {"pid": job.get("runner_pid")}, job_id)
    return {"ok": True, "job_id": job_id, "state": "cancelled"}


def _trim_inspect_output(out: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """Enforce max_bytes (UTF-8) on an inspect payload, trimming excerpts first."""
    def _size() -> int:
        return len(json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    if _size() <= max_bytes:
        return out
    out["truncated"] = True
    # Bundle detail yields to the byte contract first.
    bundle = out.get("triage_bundle") or {}
    if isinstance(bundle.get("case"), dict) and bundle["case"].get("params"):
        bundle["case"]["params"] = {}
    if _size() > max_bytes and bundle.get("evidence"):
        bundle["evidence"] = {"case_dir": bundle["evidence"].get("case_dir")}
    if _size() > max_bytes:
        bundle["repro_jobs"] = []
        bundle["next"] = ""
    for _ in range(256):
        if _size() <= max_bytes:
            break
        if len(out.get("l2_log_tail", "")) > 128:
            out["l2_log_tail"] = out["l2_log_tail"][-max(128, len(out["l2_log_tail"]) // 2):]
        elif (out.get("l1_events") or {}).get("events"):
            out["l1_events"]["events"].pop()
        elif (out.get("l1_events") or {}).get("dump_files"):
            out["l1_events"]["dump_files"].pop()
        elif len(out.get("files") or []) > 1:
            out["files"] = out["files"][: max(1, len(out["files"]) // 2)]
        elif len(out.get("l2_log_tail", "")) > 0:
            out["l2_log_tail"] = ""
        elif out.get("files"):
            out["files"] = []
        else:
            # Last resort: drop verbose payload keys while keeping identity.
            bundle = out.get("triage_bundle") or {}
            bundle_case = bundle.get("case") or {}
            if bundle_case.get("params"):
                bundle_case["params"] = {}
                continue
            if len(bundle.get("evidence") or {}) > 1:
                bundle["evidence"] = {"case_dir": bundle["evidence"].get("case_dir")}
                continue
            if bundle.get("repro_jobs"):
                bundle["repro_jobs"] = []
                continue
            if bundle.get("next"):
                bundle["next"] = ""
                continue
            if set(bundle) - {"signature", "signature_v1", "repro", "sensitivity"}:
                out["triage_bundle"] = {
                    "signature": bundle.get("signature"),
                    "signature_v1": bundle.get("signature_v1"),
                    "repro": bundle.get("repro"),
                    "sensitivity": bundle.get("sensitivity"),
                }
                continue
            verdict = out.get("verdict") or {}
            dropped = False
            for key in ("artifact_hashes", "result_meta", "last_op_attribution",
                        "op_rcs", "cleanup_ok", "timestamp", "campaign_id", "attempt_id"):
                if verdict.get(key) not in (None, {}, []):
                    verdict[key] = {} if isinstance(verdict[key], dict) else None
                    dropped = True
                    break
            if dropped:
                continue
            if len(str(verdict.get("reason", ""))) > 80:
                verdict["reason"] = str(verdict.get("reason"))[:80]
                continue
            if out.get("triage_bundle"):
                out.pop("triage_bundle", None)
                continue
            if out.get("latest_signal"):
                ls = out["latest_signal"]
                if ls.get("path"):
                    ls.pop("path", None)
                    continue
                out.pop("latest_signal", None)
                continue
            break
    if _size() > max_bytes:
        out = json.loads(compact_json(out, max_bytes))
    return out


def inspect_case(job_id: str, case_ref: str, max_bytes: int = 8192) -> dict[str, Any]:
    job = db.get_job(job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    max_bytes = max(256, min(int(max_bytes), 262144))
    cases = load_cases(config.job_dir(job_id) / "cases.jsonl")
    chosen = None
    for c in cases:
        sha = str(c.get("case_sha256", ""))
        cid = str(c.get("case_id", ""))
        if (
            case_ref == sha
            or sha.startswith(case_ref)
            or case_ref == cid
            or cid.startswith(case_ref)
            or case_ref == str(c.get("index"))
        ):
            chosen = c
            break
    if not chosen:
        return {"ok": False, "error": "case not found", "job_id": job_id, "case": case_ref}
    cdir = _case_dir(str(job["campaign_id"]), chosen, job_id)
    used_legacy = False
    if not (cdir / "verdict.json").exists():
        # Legacy layout (pre job-scoped evidence) fallback.
        for legacy in (
            _case_dir(str(job["campaign_id"]), chosen),
            config.runs_dir() / str(job["campaign_id"]) / str(chosen["case_sha256"]),
        ):
            if (legacy / "verdict.json").exists():
                cdir = legacy
                used_legacy = True
                break
    vpath = cdir / "verdict.json"
    refined = sorted(cdir.glob("verdict-refined-*.json")) if cdir.exists() else []
    if refined:
        vpath = refined[-1]
    compact_neg: dict[str, Any] | None = None
    if not vpath.exists():
        neg_path = config.runs_dir() / str(job["campaign_id"]) / job_id / "negatives.jsonl"
        if neg_path.exists():
            try:
                with open(neg_path, "r", encoding="utf-8", errors="replace") as nf:
                    for raw_line in nf:
                        if not raw_line.strip():
                            continue
                        obj = json.loads(raw_line)
                        if isinstance(obj, dict) and isinstance(obj.get("case"), dict):
                            if obj["case"].get("index") == chosen.get("index") or obj["case"].get("case_sha256") == chosen.get("case_sha256"):
                                compact_neg = obj
                                break
            except (json.JSONDecodeError, OSError):
                compact_neg = None
    if not vpath.exists() and compact_neg is None:
        return {
            "ok": False,
            "error": "case has no verdict yet",
            "job_id": job_id,
            "case_id": chosen.get("case_id"),
        }
    l1: dict[str, Any]
    if compact_neg is not None:
        verdict = dict(compact_neg.get("verdict") or {})
        l2_tail = str(compact_neg.get("l2_log_excerpt") or "")[-max(512, max_bytes // 2):]
        l1 = {}
    else:
        verdict = json.loads(vpath.read_text(encoding="utf-8"))
        if used_legacy:
            owner = verdict.get("job_id")
            if owner and str(owner) != str(job_id):
                return {
                    "ok": False,
                    "error": "ownership_conflict",
                    "job_id": job_id,
                    "owner_job_id": str(owner),
                    "case_id": chosen.get("case_id"),
                }
        l2_tail = ""
        lp = cdir / "l2.log"
        if lp.exists():
            raw = lp.read_bytes()
            l2_tail = raw[-max(512, max_bytes // 2):].decode("utf-8", "replace")
        l1_path = cdir / "l1_events.json"
        l1 = {}
        if l1_path.exists():
            try:
                l1 = json.loads(l1_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                l1 = {}
    # Slice 3 triage bundle: case, signature, repro, evidence paths,
    # sensitivity in one object (inspect --latest-signal surface).
    job_state = _load_job_state(job)
    repro_entry = (job_state.get("signal_repro") or {}).get(str(verdict.get("signature")))
    repro = (
        repro_assessment(int(repro_entry.get("attempts", 0)), int(repro_entry.get("successes", 0)))
        if repro_entry
        else repro_assessment(0, 0)
    )
    bundle = {
        "case": {
            "case_id": chosen.get("case_id"),
            "case_sha256": chosen.get("case_sha256"),
            "index": chosen.get("index"),
            "target": chosen.get("target"),
            "params": chosen.get("params", {}),
        },
        "verdict": verdict.get("verdict"),
        "signature": verdict.get("signature"),
        "signature_v1": verdict.get("signature_v1"),
        "known": bool(verdict.get("known")),
        "new_signal": bool(verdict.get("new_signal")),
        "repro": repro,
        "sensitivity": {
            "requested": verdict.get("sensitivity"),
            "actual": verdict.get("sensitivity_actual"),
        },
        "evidence": {
            "case_dir": _rel(cdir),
            "verdict": _rel(cdir / "verdict.json"),
            "input": _rel(cdir / "input.bin"),
            "l2_log": _rel(cdir / "l2.log"),
            "l1_events": _rel(cdir / "l1_events.json") if (cdir / "l1_events.json").exists() else None,
            "dumps": _rel(cdir / "dumps") if (cdir / "dumps").exists() else None,
        },
        "repro_jobs": job_state.get("repro_jobs", []),
        "next": (
            "quarantined: repro rate <1/3, not a finding candidate"
            if repro["quarantined"]
            else "hvlabctl minimize " + job_id + " " + str(chosen.get("case_id"))
            if verdict.get("new_signal")
            else "known signature; no triage needed"
        ),
    }
    out = {
        "ok": True,
        "job_id": job_id,
        "case_id": chosen.get("case_id"),
        "case_sha256": chosen.get("case_sha256"),
        "case_index": chosen.get("index"),
        "triage_bundle": bundle,
        "verdict": verdict,
        "l2_log_tail": l2_tail,
        "l1_events": {
            "vm_state": l1.get("vm_state"),
            "event_count": len(as_list(l1.get("events"))),
            "events": as_list(l1.get("events"))[:5],
            "dump_files": as_list(l1.get("dump_files"))[:5],
        },
        "files": sorted(p.name for p in cdir.iterdir()) if cdir.exists() else [],
        "truncated": False,
    }
    return _trim_inspect_output(out, max_bytes)


def summary_json(job_id: str, max_bytes: int = 2048) -> dict[str, Any]:
    job = db.get_job(job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    p = config.job_dir(job_id) / "summary.json"
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {
                "ok": False,
                "error": "corrupted summary.json",
                "job_id": job_id,
                "path": _rel(p),
            }
        if not isinstance(data, dict):
            return {
                "ok": False,
                "error": "corrupted summary.json",
                "job_id": job_id,
                "path": _rel(p),
            }
    else:
        data = status_obj(job_id, max_bytes=max_bytes)
    out = {"ok": True, **data}
    # Trim signals if needed.
    while len(compact_json(out, max_bytes).encode("utf-8")) > max_bytes and out.get("signals"):
        out["signals"].pop()
        out["truncated"] = True
    return out


def inspect_latest_signal(max_bytes: int = 8192) -> dict[str, Any]:
    sig = db.latest_signal()
    if not sig:
        return {"ok": False, "error": "no new signal recorded yet",
                "next": "hvlabctl go <campaign.yaml>"}
    out = inspect_case(sig["job_id"], sig["case_id"], max_bytes=max_bytes)
    # Case dirs are keyed by case hash, so a later negative re-run of
    # the same case can overwrite verdict.json (seen on the real lab:
    # wedge case re-ran as index 99 negative). The DB signal row is
    # the record of the signal; surface it in the bundle.
    bundle = out.get("triage_bundle") or {}
    if bundle.get("signature") != sig["signature"]:
        bundle["signature"] = sig["signature"]
        bundle["verdict"] = sig["verdict"]
        bundle["new_signal"] = True
        bundle["verdict_overwritten"] = True
        bundle["next"] = (
            "verdict.json was overwritten by a later re-run; "
            "evidence paths still point at the case dir"
        )
        out["triage_bundle"] = bundle
    out["latest_signal"] = {
        "job_id": sig["job_id"], "case_id": sig["case_id"],
        "signature": sig["signature"], "verdict": sig["verdict"],
        "path": sig["path"], "updated_at": sig["updated_at"],
    }
    return _trim_inspect_output(out, max_bytes)


def go_result(job_id: str) -> dict[str, Any]:
    """Design 6.2 go JSON contract (<=2KB enforced by caller via compact_json)."""
    job = db.get_job(job_id)
    if not job:
        return {"ok": False, "error": "job not found", "job_id": job_id,
                "next": "hvlabctl jobs --all"}
    state = _load_job_state(job)
    counts = db.verdict_counts(job_id)
    signals = db.new_signals(job_id, limit=5)
    metrics_full = compute_metrics(job_id, state)
    metrics = {
        k: metrics_full.get(k)
        for k in ("cases", "wall_s", "cases_per_min", "recoveries", "recovery_s", "inconclusive_rate")
    }
    controls = state.get("controls") or {"positive": "skipped", "negative": "skipped", "probe": "skipped"}
    summary_path = config.job_dir(job_id) / "summary.json"
    evidence_dir = config.runs_dir() / str(job["campaign_id"]) / job_id
    sha = ""
    if summary_path.exists():
        sha = file_sha256(summary_path)[:16]
    done = int(job.get("cases_done", 0))
    total = int(job.get("cases_total", 0))
    new_sigs = [s["signature"] for s in signals if s.get("signature")]
    fact = (
        f"{job['campaign_id']} {done}/{total} cases, verdicts {counts}, "
        f"new_signals {db.signal_count(job_id)}, recoveries {int(job.get('recoveries', 0))}, "
        f"job {job_id}, evidence {_rel(evidence_dir)}"
        + (f", summary_sha256 {sha}" if sha else "")
    )
    job_state = job["state"]
    if job_state == "controls_failed":
        nxt = "controls failed: fix reachability (positive/negative/probe) before exploring"
    elif new_sigs:
        nxt = "hvlabctl inspect --latest-signal"
    elif job_state == "budget_stop":
        nxt = "budget reached; raise budget or record fact and move on"
    elif job_state in ("done",):
        nxt = "record fact; check hypothesis refutation condition"
    elif job_state in ("queued", "running", "recovering"):
        nxt = f"hvlabctl wait {job_id}"
    elif job.get("error") and "lab anomaly" in str(job["error"]):
        nxt = "hvlabctl recover"
    else:
        nxt = f"hvlabctl status {job_id}"
    return {
        "ok": job_state not in ("failed", "controls_failed"),
        "job_id": job_id,
        "campaign": job["campaign_id"],
        "state": job_state,
        "engine": state.get("engine", "hypothesis"),
        "verdicts": counts,
        "cases_done": done,
        "cases_total": total,
        "new_signals": new_sigs,
        "novelty": state.get("novelty", {"new_keys": 0, "archived": 0, "quarantined": 0}),
        "metrics": metrics,
        "controls": {k: controls.get(k) for k in ("positive", "negative", "probe")},
        "budget_stop": state.get("budget_stop"),
        "bisect": (state.get("bisect") or {}).get("last") if isinstance(state.get("bisect"), dict) else None,
        "flaky_cases": state.get("flaky_cases", []),
        "etw_event_ids": state.get("etw_event_ids"),
        "sensitivity": state.get("sensitivity"),
        "repro_jobs": state.get("repro_jobs", []),
        "repro_results": state.get("repro_results", []),
        "artifacts": {
            "summary": _rel(summary_path),
            "evidence": _rel(evidence_dir),
        },
        "fact_draft": fact[:400],
        "error": str(job["error"])[:300] if job.get("error") else None,
        "next": nxt,
    }
