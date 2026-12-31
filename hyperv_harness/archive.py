"""Discrete-novelty archive (Slice 2).

Keys are built only from discrete, stable signals: rc, verdict,
signature, host/guest signal kind, and discrete status fields
(last_send_ret / last_status / last_rx_type). Timing and resource
deltas are never part of the key, so noise cannot be rewarded.

Layout: archive/<target>/<case_sha16>.json, one file per entry,
plus archive/<target>/quarantine/ for entries whose replay did not
reproduce the same key. Cap is per target (default 200); eviction
drops the least-used, then oldest, entries first.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

from . import config
from .util import atomic_write_json, ensure_dir, iso

DEFAULT_CAP = 200
_DISCRETE_STATUS = (
    "last_send_ret", "last_status", "last_rx_type", "last_rx_len",
    "opened", "last_ret", "last_op", "op", "ret", "errno",
    "efi_status", "efi_status_name", "connect_rc", "state",
    "setsockopt_errno", "listening", "connected",
    "tpm_rc", "tpm_status", "ioctl_rc", "ntstatus",
)
_DMESG_TAG_RE = re.compile(
    r"\b(WARNING|ERROR|BUG|Oops|Call Trace|failed|invalid|overflow|corrupt|timeout|refused|denied|unsupported)\b",
    re.IGNORECASE,
)


def _bucket_count(val: Any) -> str | None:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return "0"
    if n == 1:
        return "1"
    if n <= 4:
        return "2-4"
    return "5+"


def _bucket_len(val: Any) -> str | None:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return "0"
    if n <= 16:
        return "1-16"
    if n <= 256:
        return "17-256"
    return "257+"


def _extract_dmesg_tag(result: dict[str, Any]) -> str | None:
    lines = result.get("l2_dmesg") or []
    for raw in lines:
        text = str(raw or "")
        # Strip leading kernel timestamp and hex addresses/numbers.
        text = re.sub(r"^\[\s*\d+\.\d+\]\s*", "", text)
        m = _DMESG_TAG_RE.search(text)
        if m:
            kw = m.group(1).lower()
            prefix = text.split(":", 1)[0].strip() if ":" in text else ""
            prefix = re.sub(r"0x[0-9a-fA-F]+|\d+", "", prefix)
            prefix = re.sub(r"[^A-Za-z0-9_.-]+", "_", prefix).strip("_").lower()[:24]
            return f"{kw}:{prefix}" if prefix and prefix != kw else kw
    return None


def _proto_code(result: dict[str, Any], status: dict[str, Any]) -> str:
    """Discrete protocol response tuple: HV_STATUS / VMBus reply bytes."""
    bits: list[str] = []
    top_keys = (
        "hv_status_name", "reps_completed", "out_hash", "out_nonzero",
        "recv_len", "reply_msg_type", "reply_status", "reply_head_hex",
    )
    for k in top_keys:
        if result.get(k) not in (None, ""):
            bits.append(f"{k}={result[k]}")
    for k in _DISCRETE_STATUS:
        if k in status and str(status[k]) != "":
            bits.append(f"{k}={status[k]}")
    if "rx_count" in status:
        b = _bucket_count(status["rx_count"])
        if b is not None:
            bits.append(f"rx_b={b}")
    if "data_len" in status:
        b = _bucket_len(status["data_len"])
        if b is not None:
            bits.append(f"len_b={b}")
    # Compatibility aliases used by modules whose status key names differ.
    if "last_status_name" in status:
        bits.append(f"hv_status_name={status['last_status_name']}")
    if "last_out_hash" in status:
        bits.append(f"out_hash={status['last_out_hash']}")
    if "last_rx_len" in status and not any(b.startswith("recv_len=") for b in bits):
        bits.append(f"recv_len={status['last_rx_len']}")
    if "last_rx_type" in status and not any(b.startswith("reply_msg_type=") for b in bits):
        bits.append(f"reply_msg_type={status['last_rx_type']}")
    if "last_ret" in status:
        bits.append(f"last_ret={status['last_ret']}")
    if "last_op" in status:
        bits.append(f"op={status['last_op']}")
    return ",".join(bits) or "none"


def _exit_class(result: dict[str, Any], verdict: dict[str, Any]) -> str:
    if result.get("timed_out"):
        return "timeout"
    if result.get("host_signal"):
        return f"host:{result['host_signal']}"
    if result.get("guest_signal"):
        return f"guest:{result['guest_signal']}"
    rc = result.get("rc")
    if rc not in (None, 0):
        return f"rc:{rc}"
    status = result.get("status") or {}
    if str(status.get("last_send_ret", "")) not in ("", "0"):
        return f"send_ret:{status.get('last_send_ret')}"
    err = str(result.get("error") or "")
    if err:
        return "error"
    return str(verdict.get("verdict") or "ok")


def _etw_sig(result: dict[str, Any], status: dict[str, Any]) -> str:
    raw = result.get("etw_event_ids")
    if raw is None:
        raw = status.get("etw_event_ids")
    if not raw:
        return "none"
    if isinstance(raw, dict):
        items = sorted((str(k), int(v) if isinstance(v, (int, float, str)) and str(v).isdigit() else str(v))
                       for k, v in raw.items())
        return ",".join(f"{k}:{v}" for k, v in items)
    if isinstance(raw, (list, tuple)):
        return ",".join(sorted(str(x) for x in raw))
    return str(raw)


def novelty_key(case: dict[str, Any], result: dict[str, Any], verdict: dict[str, Any]) -> str:
    """Discrete novelty key: (target, exit_class, proto_code, dmesg_tag, etw_sig).

    Timing (latency/duration/wall) is never part of the key. latency_bucket_log2
    is deliberately NOT adopted: nested Hyper-V jitter would pollute the archive.
    """
    status = result.get("status") or {}
    if not isinstance(status, dict):
        status = {}
    parts = [
        f"target={case.get('target', '')}",
        f"exit={_exit_class(result, verdict)}",
        f"proto={_proto_code(result, status)}",
        f"dmesg={_extract_dmesg_tag(result) or 'none'}",
        f"etw={_etw_sig(result, status)}",
    ]
    return "|".join(parts)


class Archive:
    def __init__(self, root: Path | None = None, cap: int = DEFAULT_CAP) -> None:
        self.root = Path(root) if root else config.harness_home() / "archive"
        self.cap = max(1, int(cap))

    def _dir(self, target: str) -> Path:
        return self.root / str(target)

    def entries(self, target: str) -> list[dict[str, Any]]:
        d = self._dir(target)
        if not d.exists():
            return []
        out = []
        for p in sorted(d.glob("*.json")):
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            if isinstance(rec, dict) and rec.get("key"):
                rec["_path"] = str(p)
                out.append(rec)
        return out

    def keys(self, target: str) -> set[str]:
        return {str(e["key"]) for e in self.entries(target)}

    def snapshot_hash(self, target: str) -> str:
        items = sorted(
            (str(e["key"]), str(e.get("case_sha256", ""))) for e in self.entries(target)
        )
        h = hashlib.sha256()
        for k, sha in items:
            h.update(k.encode("utf-8"))
            h.update(b"\0")
            h.update(sha.encode("utf-8"))
            h.update(b"\n")
        return h.hexdigest()

    def _write(self, target: str, rec: dict[str, Any], quarantine: bool = False) -> Path:
        d = self._dir(target) / ("quarantine" if quarantine else "")
        ensure_dir(d)
        name = str(rec.get("case_sha256") or hashlib.sha256(rec["key"].encode()).hexdigest())[:16]
        path = d / f"{name}.json"
        body = {k: v for k, v in rec.items() if not k.startswith("_")}
        atomic_write_json(path, body)
        return path

    def _evict(self, target: str) -> int:
        entries = self.entries(target)
        excess = len(entries) - self.cap
        if excess <= 0:
            return 0
        # Least used first, then oldest.
        entries.sort(key=lambda e: (int(e.get("uses", 0)), str(e.get("first_seen", ""))))
        removed = 0
        for e in entries[:excess]:
            try:
                Path(e["_path"]).unlink()
                removed += 1
            except OSError:
                pass
        return removed

    def add(self, target: str, rec: dict[str, Any]) -> dict[str, Any]:
        rec = dict(rec)
        rec.setdefault("first_seen", iso())
        rec.setdefault("uses", 0)
        rec.setdefault("replays", 0)
        rec.setdefault("replay_ok", 0)
        path = self._write(target, rec)
        evicted = self._evict(target)
        return {"status": "archived", "path": str(path), "evicted": evicted}

    def quarantine(self, target: str, rec: dict[str, Any], reason: str) -> dict[str, Any]:
        rec = dict(rec)
        rec.setdefault("first_seen", iso())
        rec["quarantine_reason"] = reason
        path = self._write(target, rec, quarantine=True)
        return {"status": "quarantined", "path": str(path)}

    def consider(
        self,
        target: str,
        case: dict[str, Any],
        result: dict[str, Any],
        verdict: dict[str, Any],
        *,
        job_id: str = "",
        strategy: str = "",
        replay_fn: Callable[[dict[str, Any]], tuple[dict[str, Any], dict[str, Any]] | None] | None = None,
    ) -> dict[str, Any]:
        """Archive a case if its discrete key is new.

        Non-signal cases are replayed once (when replay_fn is given)
        and quarantined if the same key does not recur. Signal cases
        are archived without replay: re-running a wedge/bugcheck case
        just to confirm novelty would cost another recovery.
        """
        key = novelty_key(case, result, verdict)
        if key in self.keys(target):
            return {"status": "known_key", "key": key}
        rec = {
            "key": key,
            "case_sha256": case.get("case_sha256"),
            "case_id": case.get("case_id"),
            "params": case.get("params", {}),
            "seed": (case.get("params") or {}).get("_seed"),
            "job_id": job_id,
            "strategy": strategy or (case.get("params") or {}).get("_strategy", ""),
            "verdict": verdict.get("verdict"),
            "signature": verdict.get("signature"),
            "is_signal": bool(verdict.get("is_signal")),
        }
        if verdict.get("is_signal"):
            rec["replay_note"] = "signal_no_replay"
            return {**self.add(target, rec), "key": key}
        if replay_fn is not None:
            replayed = replay_fn(case)
            rec["replays"] = 1
            if replayed is None:
                return {**self.quarantine(target, rec, "replay_no_result"), "key": key}
            r_result, r_verdict = replayed
            if novelty_key(case, r_result, r_verdict) != key:
                return {**self.quarantine(target, rec, "replay_key_mismatch"), "key": key}
            rec["replay_ok"] = 1
        return {**self.add(target, rec), "key": key}

    def select_seeds(self, target: str, limit: int = 20, bump_uses: bool = True) -> list[dict[str, Any]]:
        """Low-use first, then signal/yield-bearing, then newest entries."""
        entries = self.entries(target)
        entries.sort(
            key=lambda e: (
                int(e.get("uses", 0)),
                0 if (e.get("is_signal") or str(e.get("verdict", "")).startswith(("host_", "guest_", "wedge", "crash", "bugcheck"))) else 1,
                -int(e.get("yield_count", 0)),
                _neg_ts(str(e.get("first_seen", ""))),
            )
        )
        chosen = entries[: max(0, int(limit))]
        if bump_uses:
            for e in chosen:
                e["uses"] = int(e.get("uses", 0)) + 1
                self._write(target, e)
        return chosen

    def record_yield(self, target: str, case_sha256: str, delta: int = 1) -> bool:
        """Increment yield_count for an archived seed that produced downstream novelty."""
        if not case_sha256 or delta <= 0:
            return False
        name = str(case_sha256)[:16]
        path = self._dir(target) / f"{name}.json"
        if not path.exists():
            return False
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return False
        if not isinstance(rec, dict) or not rec.get("key"):
            return False
        rec["yield_count"] = int(rec.get("yield_count", 0)) + int(delta)
        self._write(target, rec)
        return True


def _neg_ts(ts: str) -> tuple:
    # Sort helper: newer first_seen sorts earlier via negated codepoints.
    return tuple(-ord(c) for c in ts)
