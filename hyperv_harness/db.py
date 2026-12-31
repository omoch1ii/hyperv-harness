from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Iterator

from . import config
from .util import ensure_dir, iso

_LOCAL = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    yaml_path TEXT NOT NULL,
    yaml_sha256 TEXT NOT NULL,
    state TEXT NOT NULL,
    guest TEXT NOT NULL DEFAULT 'l2',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    runner_pid INTEGER,
    resume_cursor INTEGER NOT NULL DEFAULT 0,
    cases_total INTEGER NOT NULL DEFAULT 0,
    cases_done INTEGER NOT NULL DEFAULT 0,
    run_dir TEXT,
    error TEXT,
    recoveries INTEGER NOT NULL DEFAULT 0,
    state_json TEXT
);
CREATE TABLE IF NOT EXISTS verdicts (
    job_id TEXT NOT NULL,
    case_index INTEGER NOT NULL,
    case_sha256 TEXT NOT NULL,
    case_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    signature TEXT,
    known INTEGER NOT NULL DEFAULT 0,
    new_signal INTEGER NOT NULL DEFAULT 0,
    path TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (job_id, case_index)
);
CREATE INDEX IF NOT EXISTS idx_verdicts_job_verdict ON verdicts(job_id, verdict);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    job_id TEXT,
    kind TEXT NOT NULL,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS cli_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    command TEXT NOT NULL,
    job_id TEXT,
    output_bytes INTEGER NOT NULL DEFAULT 0,
    exit_code INTEGER
);
"""


def _connect() -> sqlite3.Connection:
    ensure_dir(config.state_dir())
    p = config.db_path()
    p_str = str(p)
    cached = getattr(_LOCAL, "conn_info", None)
    if cached is not None:
        c_path, c_ino, c_conn, c_inited = cached
        if c_path == p_str:
            try:
                if os.stat(p).st_ino == c_ino:
                    return c_conn
            except OSError:
                pass
        try:
            c_conn.close()
        except Exception:
            pass
        _LOCAL.conn_info = None
    conn = sqlite3.connect(
        p_str, timeout=30.0, isolation_level=None, check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    ino = os.stat(p).st_ino
    _LOCAL.conn_info = (p_str, ino, conn, False)
    return conn


def init_db() -> None:
    conn = _connect()
    c_path, c_ino, c_conn, c_inited = _LOCAL.conn_info
    if c_inited:
        return
    conn.executescript(SCHEMA)
    # Backward-compatible migration for DBs created before multi-guest jobs.
    cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
    if "guest" not in cols:
        conn.execute("ALTER TABLE jobs ADD COLUMN guest TEXT NOT NULL DEFAULT 'l2'")
    _LOCAL.conn_info = (c_path, c_ino, c_conn, True)


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    if d.get("state_json"):
        try:
            d["state_detail"] = json.loads(d["state_json"])
        except json.JSONDecodeError:
            d["state_detail"] = {}
    else:
        d["state_detail"] = {}
    d.pop("state_json", None)
    return d


def create_job(
    job_id: str,
    campaign_id: str,
    yaml_path: str,
    yaml_sha256: str,
    cases_total: int,
    run_dir: str,
    guest: str = "l2",
) -> dict[str, Any]:
    init_db()
    now = iso()
    guest_id = str(guest or "l2")
    with transaction() as c:
        c.execute(
            """INSERT INTO jobs (job_id, campaign_id, yaml_path, yaml_sha256, state,
                   guest, created_at, updated_at, cases_total, run_dir, state_json)
               VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?)""",
            (
                job_id,
                campaign_id,
                yaml_path,
                yaml_sha256,
                guest_id,
                now,
                now,
                cases_total,
                run_dir,
                json.dumps({"status": "queued", "guest": guest_id, "created_at": now}),
            ),
        )
        c.execute(
            "INSERT INTO events (ts, job_id, kind, detail) VALUES (?, ?, 'submitted', ?)",
            (now, job_id, json.dumps({"campaign": campaign_id, "guest": guest_id})),
        )
    return get_job(job_id)  # type: ignore[return-value]


def get_job(job_id: str) -> dict[str, Any] | None:
    init_db()
    conn = _connect()
    row = conn.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
    return _row(row)


def update_job(job_id: str, **fields: Any) -> None:
    if not fields:
        return
    fields.setdefault("updated_at", iso())
    allowed = {
        "state",
        "started_at",
        "finished_at",
        "runner_pid",
        "resume_cursor",
        "cases_total",
        "cases_done",
        "run_dir",
        "error",
        "recoveries",
        "state_json",
        "updated_at",
    }
    cols = []
    vals = []
    for k, v in fields.items():
        if k not in allowed:
            raise ValueError(f"bad job field: {k}")
        if k == "state_json" and not isinstance(v, str):
            v = json.dumps(v, ensure_ascii=False, sort_keys=True)
        cols.append(f"{k}=?")
        vals.append(v)
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            f"UPDATE jobs SET {', '.join(cols)} WHERE job_id=?", (*vals, job_id)
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def add_event(kind: str, detail: dict[str, Any] | None = None, job_id: str | None = None) -> None:
    init_db()
    conn = _connect()
    conn.execute(
        "INSERT INTO events (ts, job_id, kind, detail) VALUES (?, ?, ?, ?)",
        (iso(), job_id, kind, json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)),
    )


def record_verdict(
    job_id: str,
    case_index: int,
    case_sha256: str,
    case_id: str,
    verdict: str,
    signature: str | None,
    known: bool,
    new_signal: bool,
    path: str,
) -> None:
    init_db()
    with transaction() as c:
        c.execute(
            """INSERT INTO verdicts (job_id, case_index, case_sha256, case_id, verdict,
                   signature, known, new_signal, path, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(job_id, case_index) DO UPDATE SET
                   case_sha256=excluded.case_sha256,
                   case_id=excluded.case_id,
                   verdict=excluded.verdict,
                   signature=excluded.signature,
                   known=excluded.known,
                   new_signal=excluded.new_signal,
                   path=excluded.path,
                   updated_at=excluded.updated_at""",
            (
                job_id,
                case_index,
                case_sha256,
                case_id,
                verdict,
                signature,
                1 if known else 0,
                1 if new_signal else 0,
                path,
                iso(),
            ),
        )
        c.execute(
            """UPDATE jobs SET cases_done =
                   (SELECT COUNT(*) FROM verdicts WHERE job_id=?),
                   updated_at=? WHERE job_id=?""",
            (job_id, iso(), job_id),
        )


def record_verdicts_batch(job_id: str, rows: list[dict[str, Any]]) -> None:
    """Upsert multiple verdicts in a single SQLite transaction."""
    if not rows:
        return
    init_db()
    now = iso()
    params = [
        (
            job_id,
            int(r["case_index"]),
            str(r["case_sha256"]),
            str(r["case_id"]),
            str(r["verdict"]),
            r.get("signature"),
            1 if r.get("known") else 0,
            1 if r.get("new_signal") else 0,
            str(r.get("path") or ""),
            now,
        )
        for r in rows
    ]
    with transaction() as c:
        c.executemany(
            """INSERT INTO verdicts (job_id, case_index, case_sha256, case_id, verdict,
                   signature, known, new_signal, path, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(job_id, case_index) DO UPDATE SET
                   case_sha256=excluded.case_sha256,
                   case_id=excluded.case_id,
                   verdict=excluded.verdict,
                   signature=excluded.signature,
                   known=excluded.known,
                   new_signal=excluded.new_signal,
                   path=excluded.path,
                   updated_at=excluded.updated_at""",
            params,
        )
        c.execute(
            """UPDATE jobs SET cases_done =
                   (SELECT COUNT(*) FROM verdicts WHERE job_id=?),
                   updated_at=? WHERE job_id=?""",
            (job_id, now, job_id),
        )


def verdict_counts(job_id: str) -> dict[str, int]:
    init_db()
    conn = _connect()
    rows = conn.execute(
        "SELECT verdict, COUNT(*) AS n FROM verdicts WHERE job_id=? GROUP BY verdict",
        (job_id,),
    ).fetchall()
    return {str(r["verdict"]): int(r["n"]) for r in rows}


def new_signals(job_id: str, limit: int = 10) -> list[dict[str, Any]]:
    init_db()
    conn = _connect()
    rows = conn.execute(
        """SELECT case_index, case_id, case_sha256, verdict, signature, path
           FROM verdicts WHERE job_id=? AND new_signal=1
           ORDER BY case_index LIMIT ?""",
        (job_id, limit),
    ).fetchall()
    return [dict(r) for r in rows]


def signal_count(job_id: str) -> int:
    init_db()
    conn = _connect()
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM verdicts WHERE job_id=? AND new_signal=1",
        (job_id,),
    ).fetchone()
    return int(row["n"]) if row else 0


def list_jobs(
    states: list[str] | None = None,
    limit: int = 50,
    campaign_id: str | None = None,
) -> list[dict[str, Any]]:
    init_db()
    conn = _connect()
    clauses: list[str] = []
    params: list[Any] = []
    if states:
        q = ",".join("?" for _ in states)
        clauses.append(f"state IN ({q})")
        params.extend(states)
    if campaign_id:
        clauses.append("campaign_id LIKE ?")
        params.append(f"{campaign_id}%")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    rows = conn.execute(
        f"SELECT * FROM jobs {where} ORDER BY created_at DESC LIMIT ?",
        tuple(params),
    ).fetchall()
    return [_row(r) for r in rows if r is not None]  # type: ignore[misc]


def has_active_runner(exclude_job_id: str | None = None, guest: str | None = None) -> bool:
    init_db()
    conn = _connect()
    if guest is not None and os.environ.get("HVLAB_MULTI_GUEST", "1") != "0":
        rows = conn.execute(
            """SELECT job_id, runner_pid FROM jobs
               WHERE state IN ('queued', 'running', 'recovering')
                 AND runner_pid IS NOT NULL
                 AND COALESCE(guest, 'l2') = ?""",
            (str(guest),),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT job_id, runner_pid FROM jobs
               WHERE state IN ('queued', 'running', 'recovering')
                 AND runner_pid IS NOT NULL"""
        ).fetchall()
    for r in rows:
        jid = str(r["job_id"])
        if exclude_job_id and jid == exclude_job_id:
            continue
        if runner_alive_for(r["runner_pid"], jid):
            return True
    return False


def next_queued_job(guest: str | None = None) -> dict[str, Any] | None:
    init_db()
    conn = _connect()
    if guest is not None and os.environ.get("HVLAB_MULTI_GUEST", "1") != "0":
        rows = conn.execute(
            """SELECT * FROM jobs
               WHERE state='queued' AND COALESCE(guest, 'l2') = ?
               ORDER BY created_at ASC, job_id ASC LIMIT 50""",
            (str(guest),),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM jobs WHERE state='queued' ORDER BY created_at ASC, job_id ASC LIMIT 50"
        ).fetchall()
    for r in rows:
        if r is None:
            continue
        jid = str(r["job_id"])
        if not runner_alive_for(r["runner_pid"], jid):
            return _row(r)
    return None


def next_runnable_queued_jobs(exclude_job_id: str | None = None) -> list[dict[str, Any]]:
    """Return at most one queued job per idle guest (or 1 global if multi-guest off)."""
    init_db()
    multi = os.environ.get("HVLAB_MULTI_GUEST", "1") != "0"
    conn = _connect()
    active_rows = conn.execute(
        """SELECT job_id, runner_pid, COALESCE(guest, 'l2') AS guest FROM jobs
           WHERE state IN ('queued', 'running', 'recovering')
             AND runner_pid IS NOT NULL"""
    ).fetchall()
    busy_guests: set[str] = set()
    any_busy = False
    for r in active_rows:
        jid = str(r["job_id"])
        if exclude_job_id and jid == exclude_job_id:
            continue
        if runner_alive_for(r["runner_pid"], jid):
            any_busy = True
            busy_guests.add(str(r["guest"] or "l2"))
    if not multi and any_busy:
        return []
    queued = conn.execute(
        "SELECT * FROM jobs WHERE state='queued' ORDER BY created_at ASC, job_id ASC LIMIT 100"
    ).fetchall()
    chosen: list[dict[str, Any]] = []
    for r in queued:
        if r is None:
            continue
        jid = str(r["job_id"])
        if runner_alive_for(r["runner_pid"], jid):
            continue
        g = str((r["guest"] if "guest" in r.keys() else None) or "l2")
        if multi:
            if g in busy_guests:
                continue
            busy_guests.add(g)
            chosen.append(_row(r))  # type: ignore[arg-type]
        else:
            return [_row(r)]  # type: ignore[list-item]
    return chosen


def job_verdicts(job_id: str) -> list[dict[str, Any]]:
    init_db()
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM verdicts WHERE job_id=? ORDER BY case_index", (job_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
        if "hvlabctl" not in cmd and "hyperv_harness" not in cmd:
            return False
    except FileNotFoundError:
        return False
    return True


def runner_alive_for(pid: int | None, job_id: str) -> bool:
    if not pid_alive(pid):
        return False
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
        return job_id in cmd
    except FileNotFoundError:
        return False


def events_for_job(job_id: str) -> list[dict[str, Any]]:
    init_db()
    conn = _connect()
    rows = conn.execute(
        "SELECT ts, kind, detail FROM events WHERE job_id=? ORDER BY id", (job_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def record_cli_call(command: str, output_bytes: int, exit_code: int | None = None,
                    job_id: str | None = None) -> None:
    """Slice 1: count hvlabctl invocations and output size for toolcall metrics."""
    init_db()
    conn = _connect()
    conn.execute(
        "INSERT INTO cli_calls (ts, command, job_id, output_bytes, exit_code)"
        " VALUES (?, ?, ?, ?, ?)",
        (iso(), command, job_id, int(output_bytes), exit_code),
    )


def latest_signal() -> dict[str, Any] | None:
    """Most recent new-signal verdict across all jobs (inspect --latest-signal)."""
    init_db()
    conn = _connect()
    row = conn.execute(
        """SELECT job_id, case_index, case_id, case_sha256, verdict, signature, path, updated_at
           FROM verdicts WHERE new_signal=1
           ORDER BY updated_at DESC, job_id DESC, case_index DESC LIMIT 1"""
    ).fetchone()
    return dict(row) if row else None


def metrics_summary(limit: int = 20) -> dict[str, Any]:
    """Aggregate operational metrics across jobs, verdicts, and CLI calls."""
    init_db()
    conn = _connect()
    jobs_by_state = {
        str(r["state"]): int(r["n"])
        for r in conn.execute("SELECT state, COUNT(*) AS n FROM jobs GROUP BY state").fetchall()
    }
    totals = conn.execute(
        "SELECT COALESCE(SUM(cases_done),0) AS c, COALESCE(SUM(recoveries),0) AS r FROM jobs"
    ).fetchone()
    verdicts_by_kind = {
        str(r["verdict"]): int(r["n"])
        for r in conn.execute("SELECT verdict, COUNT(*) AS n FROM verdicts GROUP BY verdict").fetchall()
    }
    new_sig_row = conn.execute("SELECT COUNT(*) AS n FROM verdicts WHERE new_signal=1").fetchone()
    cli_totals = conn.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(output_bytes),0) AS b FROM cli_calls"
    ).fetchone()
    cli_by_cmd = {
        str(r["command"]): {"calls": int(r["n"]), "bytes": int(r["b"])}
        for r in conn.execute(
            """SELECT command, COUNT(*) AS n, COALESCE(SUM(output_bytes),0) AS b
               FROM cli_calls GROUP BY command ORDER BY n DESC, command ASC LIMIT ?""",
            (max(1, min(int(limit), 8)),),
        ).fetchall()
    }
    return {
        "ok": True,
        "jobs_by_state": jobs_by_state,
        "total_cases": int(totals["c"]) if totals else 0,
        "total_recoveries": int(totals["r"]) if totals else 0,
        "total_new_signals": int(new_sig_row["n"]) if new_sig_row else 0,
        "verdicts_by_kind": verdicts_by_kind,
        "cli_calls_total": int(cli_totals["n"]) if cli_totals else 0,
        "cli_output_bytes_total": int(cli_totals["b"]) if cli_totals else 0,
        "cli_by_command": cli_by_cmd,
    }
