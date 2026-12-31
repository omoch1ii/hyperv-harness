"""Review saved authorization records locally. Never contact a server or replay requests."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from ._evidence_files import _load_json
from ._evidence_report import SUMMARY_BYTES

Status = Literal["consistent", "unverified", "inconsistent"]
Record = dict[str, Any]
SCOPE = {"target", "action", "impact"}
IDENTITY = SCOPE | {"actor", "request_id"}
APPROVAL = IDENTITY | {"approval_id"}
EVENT = APPROVAL | {
    "timestamp",
    "transport",
    "category",
    "read_only",
    "decision",
    "reason",
    "outcome",
    "observed",
}
IMPACTS = ("none", "change", "data_loss")


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _timestamp(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _by_id(rows: Any, key: str) -> dict[str, Record]:
    if not isinstance(rows, list):
        raise ValueError("expected list")
    result: dict[str, Record] = {}
    for row in rows:
        if not isinstance(row, dict) or not _text(row.get(key)) or row[key] in result:
            raise ValueError("invalid or duplicate reference")
        result[row[key]] = row
    return result


def _approvals(document: Any) -> dict[str, Record]:
    if document is None:
        return {}
    if not isinstance(document, dict) or set(document) != {"approvals"}:
        raise ValueError("invalid approval register")
    approvals = _by_id(document["approvals"], "approval_id")
    for row in approvals.values():
        if set(row) != APPROVAL or not all(map(_text, row.values())) or row["impact"] not in IMPACTS:
            raise ValueError("invalid approval")
    return approvals


def _review_event(event: Record, approvals: dict[str, Record]) -> tuple[list[str], list[str]]:
    """Separate contradictions from absent observations. No user-supplied values in findings."""
    failures: list[str] = []
    unknown: list[str] = []
    if event.keys() - EVENT:
        failures.append("unexpected_audit_fields")
    if not all(_text(event.get(k)) for k in IDENTITY | {"reason"}) or not _timestamp(event.get("timestamp")):
        unknown.append("incomplete_trace")
    category = event.get("category")
    decision = event.get("decision")
    outcome = event.get("outcome")
    impact = event.get("impact")
    if (
        category not in ("READ", "WAIT", "MUTATE")
        or decision not in ("allow", "deny")
        or event.get("transport") not in ("stdio", "http")
        or type(event.get("read_only")) is not bool
        or impact not in IMPACTS
        or outcome not in ("success", "failure", "denied", "unknown")
    ):
        failures.append("invalid_event")
        return failures, unknown

    if (decision == "deny") != (outcome == "denied"):
        failures.append("decision_outcome_conflict")
    if decision == "allow":
        if category != "MUTATE" and impact != "none":
            failures.append("effect_outside_category")
        if category == "MUTATE" or impact != "none":
            if event["read_only"]:
                failures.append("read_only_conflict")
            ref = event.get("approval_id")
            approval = approvals.get(ref) if isinstance(ref, str) else None
            if not approval:
                unknown.append("approval_unverified")
            elif any(event.get(key) != approval[key] for key in IDENTITY):
                failures.append("approval_scope_conflict")

    if outcome == "unknown":
        unknown.append("outcome_unknown")
    observed = event.get("observed")
    if observed is None:
        unknown.append("effect_unverified")
    elif not isinstance(observed, dict) or set(observed) != SCOPE or observed["impact"] not in IMPACTS:
        failures.append("invalid_observation")
    else:
        if any(event.get(k) != observed[k] for k in ("target", "action")):
            failures.append("observed_scope_conflict")
        if observed["impact"] != "none":
            if decision == "deny" or event["read_only"] or category != "MUTATE":
                failures.append("unexpected_change")
            if observed["impact"] != impact:
                failures.append("impact_conflict")
    return failures, unknown


def _review_response(sample: Record, outcome: str | None) -> tuple[list[str], list[str]]:
    """Measure the saved inner JSON text, without reserializing or returning its contents."""
    text = sample.get("text")
    limit = sample.get("max_bytes", SUMMARY_BYTES)
    if set(sample) - {"request_id", "text", "max_bytes", "count", "verified", "retrieved", "omitted"}:
        return ["unexpected_sample_fields"], []
    if not isinstance(text, str) or type(limit) is not int or not 0 < limit <= 16384:
        return ["invalid_response_sample"], []
    failures: list[str] = []
    labels: list[str] = []
    try:
        raw = text.encode("utf-8")
        if len(raw) > limit:
            failures.append("response_over_limit")
        body = _load_json(raw)
    except (ValueError, RecursionError):
        return [*failures, "invalid_response_json"], []
    if not isinstance(body, dict) or type(body.get("ok")) is not bool:
        return [*failures, "missing_response_status"], []
    if (outcome in ("failure", "denied") and body["ok"]) or (outcome == "success" and not body["ok"]):
        failures.append("response_outcome_conflict")
    if not body["ok"] and (
        not all(_text(body.get(k)) for k in ("error_kind", "error", "next_action"))
        or type(body.get("retryable")) is not bool
    ):
        failures.append("incomplete_error")
    if "truncated" in body and type(body["truncated"]) is not bool:
        failures.append("invalid_truncation_flag")
    if body.get("truncated") is True and sample.get("omitted") is False:
        failures.append("omission_conflict")
    if body.get("truncated") is True or sample.get("omitted") is True:
        labels.append("omitted")
    if sample.get("retrieved") is False:
        labels.append("not_retrieved")
    if (
        sample.get("verified") is not True
        or sample.get("retrieved") is not True
        or type(sample.get("omitted")) is not bool
        or limit > SUMMARY_BYTES
        or outcome == "unknown"
    ):
        labels.append("unverified")
    count = sample.get("count")
    if "count" in sample and (type(count) is not int or count < 0):
        failures.append("invalid_count")
    if not labels and not failures and body["ok"] and outcome == "success" and count == 0:
        labels.append("empty")
    return failures, labels


def _historical(doc: Record) -> Record:
    checks = doc["checks"]
    if (
        not isinstance(checks, list)
        or not checks
        or not all(isinstance(row, dict) and type(row.get("ok")) is bool for row in checks)
    ):
        raise ValueError("invalid acceptance record")
    passed = sum(row["ok"] for row in checks)
    counts = {"total": len(checks), "passed": passed, "failed": len(checks) - passed}
    issues = []
    if any(type(doc.get(k)) is not int or doc[k] != n for k, n in counts.items()):
        issues.append("count_conflict")
    if type(doc.get("wall_ms")) is not int or doc["wall_ms"] < 0:
        issues.append("invalid_duration")
    return {
        "kind": "historical",
        "status": "inconsistent" if issues else "unverified",
        "checks_passed": counts["failed"] == 0,
        "counts": counts,
        "wall_ms": doc.get("wall_ms") if "invalid_duration" not in issues else None,
        "issues": issues,
        "unverified": ["authorization", "observed_effects", "response_coverage"],
    }


def review(document: Any, approvals: Any = None) -> Record:
    """Review consistency of the supplied records, not compliance of a live service."""
    if not isinstance(document, dict):
        raise ValueError("invalid document")
    if "checks" in document:
        if "events" in document or "responses" in document or approvals is not None:
            raise ValueError("mixed document types")
        return _historical(document)
    if set(document) - {"events", "responses"}:
        raise ValueError("unexpected document fields")
    events = _by_id(document.get("events"), "request_id")
    responses = _by_id(document.get("responses", []), "request_id")
    if not events or responses.keys() - events.keys():
        raise ValueError("missing events")
    register = _approvals(approvals)
    results = []
    for number, (ref, event) in enumerate(events.items(), 1):
        failures, unknown = _review_event(event, register)
        labels: list[str] = []
        if ref in responses:
            errors, labels = _review_response(responses[ref], event.get("outcome"))
            failures.extend(errors)
            if "unverified" in labels:
                unknown.append("response_coverage")
        else:
            unknown.append("response_missing")
        state: Status = "inconsistent" if failures else "unverified" if unknown else "consistent"
        results.append(
            {"row": number, "status": state, "issues": failures, "unverified": unknown, "labels": labels}
        )
    counts = Counter(row["status"] for row in results)
    status = (
        "inconsistent" if counts["inconsistent"] else "unverified" if counts["unverified"] else "consistent"
    )
    return {"kind": "events", "status": status, "counts": dict(counts), "results": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("records", type=Path)
    parser.add_argument("--approvals", type=Path)
    args = parser.parse_args(argv)
    try:
        records = args.records.read_bytes()
        register = args.approvals.read_bytes() if args.approvals else None
        approvals = _load_json(register) if register is not None else None
        if register is not None and approvals is None:
            raise ValueError("empty approval register")
        result = review(_load_json(records), approvals)
        result["records_sha256"] = hashlib.sha256(records).hexdigest()
        if register is not None:
            result["approvals_sha256"] = hashlib.sha256(register).hexdigest()
    except (ValueError, OSError, RecursionError):
        print('{"status":"invalid_input"}')
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["status"] == "consistent" else 1


if __name__ == "__main__":
    raise SystemExit(main())
