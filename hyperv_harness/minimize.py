"""Slice 3: budgeted minimization for new host signals only.

Each trial can wedge the lab and cost a recovery (~12s detection +
~12s recovery measured 2026-12-29), so minimization is capped by
trial count (default 20) and wall time, and stops before starting
a trial whose estimated cost would exceed the remaining budget.
Shrink order follows the design: ops deletion first for sequence
cases, field simplification for single-shot cases.
"""
from __future__ import annotations

import copy
import json
import time
from typing import Any, Callable

DEFAULT_MAX_TRIALS = 20
DEFAULT_WALL_S = 600.0
DEFAULT_EST_TRIAL_S = 25.0  # wedge detection + recovery, measured


class MinimizeAbort(RuntimeError):
    """Raised by is_signal when the lab becomes unrecoverable during minimization."""


def _is_hex_string(s: str) -> bool:
    return bool(s) and all(c in "0123456789abcdefABCDEF" for c in s)


def _cand_marker(cand: dict[str, Any]) -> str:
    return json.dumps(cand, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=repr)


def _is_hex_text(s: str) -> bool:
    if len(s) % 2:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in s)


def validate_candidate(cand: dict[str, Any], schema: dict[str, Any] | None) -> bool:
    """Validate a candidate against schema field types / enums / min-max.

    bool is not accepted for integer fields; enum membership is strict so
    invalid values such as op="" or sv_version=0 never reach the lab.
    """
    if not isinstance(schema, dict):
        return True
    fields = schema.get("fields") or {}
    for key, val in cand.items():
        if str(key).startswith("_"):
            continue
        spec = fields.get(key)
        if not isinstance(spec, dict):
            continue
        kind = str(spec.get("kind") or "")
        if kind == "enum":
            vals = spec.get("values") or []
            if val not in vals:
                return False
        elif kind in ("uint", "uint64", "int"):
            if isinstance(val, bool) or not isinstance(val, int):
                return False
            if kind == "uint":
                lo, hi = 0, 0xFFFFFFFF
            elif kind == "uint64":
                lo, hi = 0, 0xFFFFFFFFFFFFFFFF
            else:
                lo, hi = -0x80000000, 0x7FFFFFFF
            if "minimum" in spec:
                lo = max(lo, int(spec["minimum"]))
            if "maximum" in spec:
                hi = min(hi, int(spec["maximum"]))
            if "min" in spec:
                lo = max(lo, int(spec["min"]))
            if "max" in spec:
                hi = min(hi, int(spec["max"]))
            if val < lo or val > hi:
                return False
        elif kind == "hex":
            if not isinstance(val, str) or not _is_hex_text(val):
                return False
            lens = spec.get("lengths")
            if isinstance(lens, list) and lens:
                # lengths are in bytes; every emitted candidate must be an
                # explicitly listed boundary length.
                if (len(val) // 2) not in lens:
                    return False
        elif kind == "string":
            if not isinstance(val, str):
                return False
    return True


def _is_valid_shape(cand: dict[str, Any], schema: dict[str, Any]) -> bool:
    ok = validate_candidate(cand, schema)
    if not ok:
        return False
    # Validate nested _ops parameter dicts as well (op sequence schemas).
    ops = cand.get("_ops")
    if isinstance(ops, list):
        for op in ops:
            if isinstance(op, dict) and isinstance(op.get("params"), dict):
                if not validate_candidate(op["params"], schema):
                    return False
    return True


def _defaults_for(params: dict[str, Any], schema: dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(schema, dict) and isinstance(schema.get("defaults"), dict):
        return dict(schema["defaults"])
    return {}


def shrink_candidates(params: dict[str, Any], schema: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """One-step shrinks of a case params dict, simplest first.

    For _ops sequences of length >= 4, delta-debugging half-splits are
    tried before single-op deletions to shrink long sequences quickly.
    """
    out: list[dict[str, Any]] = []
    ops = params.get("_ops")
    if isinstance(ops, list) and len(ops) >= 4:
        mid = len(ops) // 2
        for half in (ops[:mid], ops[mid:]):
            if half:
                cand = copy.deepcopy(params)
                cand["_ops"] = copy.deepcopy(half)
                out.append(cand)
    if isinstance(ops, list) and len(ops) > 1:
        for i in range(len(ops)):
            cand = copy.deepcopy(params)
            cand["_ops"] = [op for j, op in enumerate(ops) if j != i]
            out.append(cand)
    for key, val in params.items():
        if key.startswith("_"):
            continue
        if isinstance(val, bool):
            continue
        if isinstance(val, int) and val not in (0, 1):
            simple_vals = [0, 1]
            if abs(val) > 256:
                simple_vals.append(val // 2)
            for simple in simple_vals:
                cand = copy.deepcopy(params)
                cand[key] = simple
                out.append(cand)
        elif isinstance(val, str) and val:
            if len(val) >= 16 and _is_hex_string(val):
                half_len = (len(val) // 2) & ~1
                if half_len >= 2:
                    cand = copy.deepcopy(params)
                    cand[key] = val[:half_len]
                    out.append(cand)
                if len(val) > 16:
                    cand = copy.deepcopy(params)
                    cand[key] = val[:16]
                    out.append(cand)
            cand = copy.deepcopy(params)
            cand[key] = ""
            out.append(cand)
    # Dropping optional fields last: replace with the schema default instead
    # of deleting the key (a deleted required/defaulted field is not a valid
    # wire candidate for the real module).
    defaults = _defaults_for(params, schema)
    for key in list(params.keys()):
        if key.startswith("_"):
            continue
        if key in defaults:
            cand = copy.deepcopy(params)
            cand[key] = copy.deepcopy(defaults[key])
            out.append(cand)
        elif schema is None:
            # Legacy schema-less callers keep deletion semantics.
            cand = copy.deepcopy(params)
            del cand[key]
            out.append(cand)
    # Validate every generated candidate against the schema when provided.
    if schema is not None:
        out = [c for c in out if _is_valid_shape(c, schema)]
    # Dedupe while keeping order.
    seen: set[str] = set()
    uniq: list[dict[str, Any]] = []
    for cand in out:
        marker = _cand_marker(cand)
        if marker not in seen:
            seen.add(marker)
            uniq.append(cand)
    return uniq


def minimize(
    params: dict[str, Any],
    is_signal: Callable[[dict[str, Any]], Any],
    max_trials: int = DEFAULT_MAX_TRIALS,
    wall_s: float = DEFAULT_WALL_S,
    est_trial_s: float = DEFAULT_EST_TRIAL_S,
    clock: Callable[[], float] = time.monotonic,
    *,
    schema: dict[str, Any] | None = None,
    expected: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Greedy shrink. is_signal(params) runs one trial in the lab.

    Stops on trial budget, wall budget, MinimizeAbort, or when the
    next trial's estimated cost exceeds the remaining wall budget.
    Candidates that already failed are cached and never retried.
    """
    started = clock()
    best = copy.deepcopy(params)
    trials = 0
    accepted = 0
    stopped = "no_more_candidates"
    failed_markers: set[str] = set()
    aborted = False
    while True:
        progressed = False
        for cand in shrink_candidates(best, schema=schema):
            marker = _cand_marker(cand)
            if marker in failed_markers:
                continue
            if trials >= max_trials:
                stopped = "trial_budget"
                break
            elapsed = clock() - started
            if elapsed + est_trial_s > wall_s:
                stopped = "wall_budget"
                break
            trials += 1
            try:
                raw_hit = is_signal(copy.deepcopy(cand))
                # Callback may return bool or a (verdict, signature_v1) pair.
                if isinstance(raw_hit, dict):
                    pair = (str(raw_hit.get("verdict") or ""), str(raw_hit.get("signature_v1") or ""))
                elif isinstance(raw_hit, (tuple, list)) and len(raw_hit) >= 2:
                    pair = (str(raw_hit[0]), str(raw_hit[1]))
                else:
                    pair = None
                if expected is not None and pair is not None:
                    hit = (pair[0] == expected[0] and pair[1] == expected[1])
                elif expected is not None and isinstance(raw_hit, bool):
                    # Boolean callbacks are only trusted when no expected pair
                    # was supplied; otherwise they indicate a crash, and the
                    # caller must return (verdict, signature_v1) to prevent
                    # minimizer drift to an unrelated crash.
                    hit = bool(raw_hit) and expected[0] == "" and expected[1] == ""
                else:
                    hit = bool(raw_hit)
            except MinimizeAbort as exc:
                stopped = f"aborted:{exc}"
                aborted = True
                break
            if hit:
                best = cand
                accepted += 1
                progressed = True
                break  # restart candidate generation from the shrink
            failed_markers.add(marker)
        else:
            stopped = "no_more_candidates"
        if aborted or not progressed:
            if not aborted and stopped not in ("trial_budget", "wall_budget"):
                stopped = "no_more_candidates"
            break
    return {
        "params": best,
        "trials": trials,
        "accepted": accepted,
        "stopped": stopped,
        "wall_s": round(clock() - started, 3),
        "max_trials": max_trials,
        "est_trial_s": est_trial_s,
    }
