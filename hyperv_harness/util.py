from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or now_utc()).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def file_sha256(path: str | os.PathLike[str], chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


def canonical_bytes_for_case(target: str, params: dict[str, Any]) -> bytes:
    return canonical_json_bytes({"target": target, "params": params})


def case_sha256(payload: dict[str, Any]) -> str:
    return canonical_sha256(payload)


def ensure_dir(path: str | os.PathLike[str]) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def atomic_write_bytes(path: str | os.PathLike[str], data: bytes, fsync: bool = True) -> None:
    p = Path(path)
    ensure_dir(p.parent)
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", dir=str(p.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if fsync:
                os.fsync(f.fileno())
        os.replace(tmp, p)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def atomic_write_text(path: str | os.PathLike[str], text: str, fsync: bool = True) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), fsync=fsync)


def atomic_write_json(path: str | os.PathLike[str], obj: Any, fsync: bool = True) -> None:
    atomic_write_text(
        path,
        json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        fsync=fsync,
    )


def append_jsonl_fsync(path: str | os.PathLike[str], obj: Any) -> None:
    p = Path(path)
    ensure_dir(p.parent)
    line = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    with open(p, "a", encoding="utf-8") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def read_jsonl_checked(path: str | os.PathLike[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read JSONL returning (records, errors) without silently dropping bad lines."""
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    p = Path(path)
    if not p.exists():
        return records, errors
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append({"line": line_no, "error": str(exc)})
                continue
            if not isinstance(obj, dict):
                errors.append({"line": line_no, "error": "not_object"})
                continue
            records.append(obj)
    return records, errors


def read_jsonl(path: str | os.PathLike[str]) -> Iterable[dict[str, Any]]:
    records, _ = read_jsonl_checked(path)
    yield from records


def last_progress_by_index(
    path: str | os.PathLike[str],
    warnings_out: list[str] | None = None,
) -> dict[int, dict[str, Any]]:
    """Later progress records for the same index supersede earlier ones."""
    records, errors = read_jsonl_checked(path)
    if errors and warnings_out is not None:
        sample = ",".join(str(e["line"]) for e in errors[:5])
        warnings_out.append(
            f"corrupted progress jsonl ({len(errors)} line(s), lines: {sample})"
        )
    by_idx: dict[int, dict[str, Any]] = {}
    for rec in records:
        idx = rec.get("index")
        if isinstance(idx, int):
            if rec.get("phase") == "started" and idx in by_idx:
                # Do not erase a previously completed record on a duplicate start.
                if by_idx[idx].get("phase") == "done":
                    continue
            by_idx[idx] = rec
    return by_idx


def _truncate_utf8(s: str, max_bytes: int, suffix: str = "...") -> str:
    encoded = s.encode("utf-8")
    if len(encoded) <= max_bytes:
        return s
    suf_b = suffix.encode("utf-8")
    if max_bytes <= len(suf_b):
        return encoded[:max_bytes].decode("utf-8", "ignore")
    budget = max_bytes - len(suf_b)
    return encoded[:budget].decode("utf-8", "ignore") + suffix


def _truncate_utf8_tail(s: str, max_bytes: int, prefix: str = "...") -> str:
    """Keep the *end* of a string (tail-preserving truncation)."""
    encoded = s.encode("utf-8")
    if len(encoded) <= max_bytes:
        return s
    pre_b = prefix.encode("utf-8")
    if max_bytes <= len(pre_b):
        return encoded[-max_bytes:].decode("utf-8", "ignore") if max_bytes > 0 else ""
    budget = max_bytes - len(pre_b)
    return prefix + encoded[-budget:].decode("utf-8", "ignore")


def _save_full_json(obj: Any) -> str | None:
    """Persist the complete JSON for a truncated response; return its path."""
    try:
        import uuid

        from . import config

        out_dir = Path(config.state_dir()) / "full_json"
        out_dir.mkdir(parents=True, exist_ok=True)
        name = f"{now_utc().strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:12]}.json"
        path = out_dir / name
        path.write_text(
            json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )
        return str(path)
    except Exception:
        return None


DEFAULT_NO_TRUNCATE_KEYS = frozenset({
    "ok", "job_id", "artifact_id", "full_artifact_path", "error_kind", "truncated",
})
DEFAULT_TAIL_KEYS = frozenset({"dmesg_tail", "stderr_tail"})
DEFAULT_KEEP_KEYS = frozenset({
    "ok", "job_id", "artifact_id", "probe_id", "full_artifact_path", "error_kind",
    "truncated", "campaign", "state", "cases_done", "cases_total", "counts",
    "signals", "error", "dmesg_tail", "stderr_tail", "stdout_tail", "status",
    "target", "kind", "exit_code", "duration_ms", "next_action", "retryable",
    "archive_manifest", "repro_bundle_zip", "l1_delta_summary", "sensitivity",
    "recovered", "host_signal", "new_signal", "signature", "verdict",
    "novelty", "metrics", "controls", "budget_stop", "repro_jobs", "repro_results",
    "artifacts", "fact_draft", "counts", "verdicts", "new_signals", "flaky_cases",
    "repro_bundles", "engine", "cases_done", "error_kind", "host", "vms",
    "lab_anomaly", "session_pool", "preflight", "active_jobs", "jobs", "failed_checks",
})


def compact_json(
    obj: Any,
    max_bytes: int = 2048,
    *,
    keep_keys: set[str] | frozenset[str] | None = None,
    tail_keys: set[str] | frozenset[str] | None = None,
    no_truncate_keys: set[str] | frozenset[str] | None = None,
) -> str:
    """Serialize JSON strictly under max_bytes (UTF-8), setting truncated=True when trimmed.

    The complete untruncated JSON is saved to disk whenever truncation occurs and
    its path is returned in the never-truncated ``full_artifact_path`` key when
    it fits within the byte budget. Only boolean/number/null values (and
    ``truncated``) are allowed to be dropped before byte-level compaction.
    """
    tail_set = set(DEFAULT_TAIL_KEYS if tail_keys is None else tail_keys)
    no_trunc = set(DEFAULT_NO_TRUNCATE_KEYS if no_truncate_keys is None else no_truncate_keys)
    keep_set = set(DEFAULT_KEEP_KEYS if keep_keys is None else keep_keys) | no_trunc

    def dump(o: Any) -> str:
        return json.dumps(o, ensure_ascii=False, separators=(",", ":"), sort_keys=True)

    max_bytes = max(0, int(max_bytes))
    out = dump(obj)
    if len(out.encode("utf-8")) <= max_bytes:
        return out

    if max_bytes < 32:
        tiny = '{"truncated":true}'
        if len(tiny.encode("utf-8")) <= max_bytes:
            return tiny
        return "{}" if max_bytes >= 2 else ""

    original_obj = obj
    trimmed = json.loads(out)
    if isinstance(trimmed, dict):
        full_path = _save_full_json(original_obj)
        if full_path:
            trimmed["full_artifact_path"] = full_path
            full_b = len(full_path.encode("utf-8"))
            # Do not blow the budget on the path itself; only include it when
            # there is a realistic chance of fitting after compaction.
            if full_b + 32 > max_bytes:
                trimmed.pop("full_artifact_path", None)
        was_trimmed = False
        # Stage 1: pop items from verbose list fields down to 1 item.
        for key in ("signals", "jobs", "recent", "checks", "artifacts", "results", "new_signals"):
            val = trimmed.get(key)
            if isinstance(val, list):
                while len(val) > 1:
                    val.pop()
                    was_trimmed = True
                    trimmed["truncated"] = True
                    out = dump(trimmed)
                    if len(out.encode("utf-8")) <= max_bytes:
                        return out
        # Stage 2: truncate long string fields by UTF-8 byte length, preserving
        # the tail of tail_keys and never touching no_truncate_keys.
        for key, val in list(trimmed.items()):
            if not isinstance(val, str) or key in no_trunc:
                continue
            if len(val.encode("utf-8")) > 180:
                if key in tail_set:
                    trimmed[key] = _truncate_utf8_tail(val, 180)
                else:
                    trimmed[key] = _truncate_utf8(val, 180)
                was_trimmed = True
        if was_trimmed:
            trimmed["truncated"] = True
            out = dump(trimmed)
            if len(out.encode("utf-8")) <= max_bytes:
                return out
        # Stage 3: keep essential keys only.
        keep = {k: v for k, v in trimmed.items() if k in keep_set}
        keep["truncated"] = True
        if "full_artifact_path" in trimmed and "full_artifact_path" not in keep:
            keep["full_artifact_path"] = trimmed["full_artifact_path"]
        out = dump(keep)
        if len(out.encode("utf-8")) <= max_bytes:
            return out
        # Stage 4: progressively empty signals, drop counts, then byte-truncate
        # non-protected priority keys (never no_truncate_keys).
        if "signals" in keep and keep["signals"]:
            keep["signals"] = []
            out = dump(keep)
            if len(out.encode("utf-8")) <= max_bytes:
                return out
        if "counts" in keep:
            keep.pop("counts", None)
            out = dump(keep)
            if len(out.encode("utf-8")) <= max_bytes:
                return out
        # Tool-specific priority order comes from keep_keys / keep insertion
        # order; never a hardcoded ("error", "campaign", "job_id") tuple.
        # Preserve tool-priority order: shrink/drop ordinary strings first and
        # keep tail-preserving log tails (dmesg_tail/stderr_tail) last.
        priority = [
            k for k in keep
            if k in keep_set and k not in no_trunc and isinstance(keep.get(k), str)
        ]
        priority.sort(key=lambda k: 1 if k in tail_set else 0)
        for key in priority:
            val = keep.get(key)
            if not isinstance(val, str) or len(val.encode("utf-8")) <= 0:
                continue
            overflow = len(out.encode("utf-8")) - max_bytes
            target_b = max(0, len(val.encode("utf-8")) - overflow)
            if target_b == 0:
                keep.pop(key, None)
            else:
                while target_b > 0:
                    keep[key] = _truncate_utf8_tail(val, target_b) if key in tail_set else _truncate_utf8(val, target_b)
                    out = dump(keep)
                    if len(out.encode("utf-8")) <= max_bytes:
                        return out
                    target_b = max(0, target_b - max(1, len(out.encode("utf-8")) - max_bytes))
                if len(out.encode("utf-8")) > max_bytes:
                    keep.pop(key, None)
            out = dump(keep)
            if len(out.encode("utf-8")) <= max_bytes:
                return out
        # Final fallback: drop optional scalars until it fits, preserving
        # no_truncate_keys and truncated whenever possible.
        for key in list(keep.keys()):
            if key in no_trunc or key == "truncated":
                continue
            keep.pop(key, None)
            out = dump(keep)
            if len(out.encode("utf-8")) <= max_bytes:
                return out
        # Last resort: strip even protected string keys except identity basics,
        # only if the budget is otherwise physically impossible.
        for key in list(keep.keys()):
            if key in ("ok", "truncated"):
                continue
            keep.pop(key, None)
            out = dump(keep)
            if len(out.encode("utf-8")) <= max_bytes:
                return out
        return '{"truncated":true}' if len('{"truncated":true}') <= max_bytes else "{}"
    elif isinstance(trimmed, list):
        while trimmed and len(dump(trimmed).encode("utf-8")) > max_bytes:
            trimmed.pop()
        out = dump(trimmed)
        if len(out.encode("utf-8")) <= max_bytes:
            return out
        return "[]" if max_bytes >= 2 else ""
    elif isinstance(trimmed, str):
        target_b = max(0, max_bytes - 2)
        while target_b >= 0:
            out = dump(_truncate_utf8(trimmed, target_b))
            if len(out.encode("utf-8")) <= max_bytes:
                return out
            if target_b == 0:
                break
            target_b = max(0, target_b - max(1, len(out.encode("utf-8")) - max_bytes))
    return '{"truncated":true}' if len('{"truncated":true}') <= max_bytes else "{}"


def tail_text(path: str | os.PathLike[str], max_bytes: int) -> str:
    p = Path(path)
    if not p.exists():
        return ""
    size = p.stat().st_size
    with open(p, "rb") as f:
        if size > max_bytes:
            f.seek(size - max_bytes)
        data = f.read(max_bytes)
    return data.decode("utf-8", errors="replace")
