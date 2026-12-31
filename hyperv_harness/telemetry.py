"""Lightweight JSONL phase-timing telemetry for job runs."""
from __future__ import annotations

import json
import math
from typing import Any

from . import config
from .util import ensure_dir, iso


def record_phase(job_id: str, phase: str, duration_s: float, **extra: Any) -> None:
    """Append a timing record when the values can be encoded and the file is writable."""
    try:
        duration = float(duration_s)
        if not math.isfinite(duration):
            return
        rec = {
            **extra,
            "ts": iso(),
            "phase": str(phase),
            "duration_s": round(max(0.0, duration), 4),
        }
        line = json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        path = config.job_dir(job_id) / "timings.jsonl"
        ensure_dir(path.parent)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        return
