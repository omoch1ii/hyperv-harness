"""Build audit reports from in-memory observations without accessing the archive."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from ._evidence_types import AuditReport, Completeness, Integrity, JobEvidence

SUMMARY_BYTES = 2048
HOST_TIME = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)"
)


def host_observations(document: dict[str, Any]) -> list[dict[str, Any]]:
    raw = document.get("raw")
    if not isinstance(raw, dict):
        raw = {}
    snapshot: dict[str, Any] = {"kind": "host_snapshot", "pointer": ""}
    clock, prefix = (raw, "/raw") if "ts" in raw else (document, "")
    if type(clock.get("ts")) in (str, int, float):
        snapshot["source_time"] = {"pointer": prefix + "/ts", "value": clock["ts"]}
    state = document.get("vm_state", raw.get("vm_state"))
    if isinstance(state, str):
        snapshot["vm_state"] = state
    if document.get("error") or raw.get("error"):
        snapshot["collection_error"] = True
    if document.get("truncated") is True or raw.get("truncated") is True:
        snapshot["truncated"] = True
    observations = [snapshot]

    for field, kind, time_field, details in (
        ("events", "windows_event", "time", ("log", "provider", "id", "level")),
        ("dump_files", "dump_file_observation", "last_write", ("source", "length")),
    ):
        rows, pointer = (document[field], "/" + field) if field in document else (
            raw.get(field), "/raw/" + field
        )
        if isinstance(rows, dict):
            located_rows = [(pointer, rows)]
        elif isinstance(rows, list):
            located_rows = [(f"{pointer}/{index}", row) for index, row in enumerate(rows)]
        else:
            continue
        for location, row in located_rows:
            if not isinstance(row, dict):
                continue
            observation: dict[str, Any] = {"kind": kind, "pointer": location}
            if type(row.get(time_field)) in (str, int, float):
                observation["source_time"] = {
                    "pointer": f"{location}/{time_field}", "value": row[time_field],
                }
            observation.update({key: row[key] for key in details if type(row.get(key)) in (str, int)})
            observations.append(observation)
    return observations


def _host_time_key(value: Any) -> tuple[datetime, str] | None:
    match = HOST_TIME.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    whole_second, fraction, offset = match.groups()
    try:
        utc = datetime.fromisoformat(whole_second + offset).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    # Preserve the collector's seventh fractional digit for ordering.
    return utc, (fraction or "").rstrip("0")


def _job_evidence(files: list[dict[str, Any]]) -> JobEvidence:
    attempts: dict[tuple[str, int, str], dict[str, Any]] = {}
    unconfirmed = []
    timed = []
    undated = []
    for file in files:
        source = {key: file[key] for key in ("path", "format", "integrity", "sha256") if key in file}
        records = file["records"]
        if not records:
            record: dict[str, Any] = {"attribution": "unlinked"}
            if "size" in file:
                record.update(byte_offset=0, byte_length=file["size"])
            records = [record]

        for record in records:
            evidence = {**source, **record}
            if record["attribution"] == "linked":
                owner = file["expected_owner"]
                evidence.pop("reported_owner", None)
                identity = owner["job_id"], owner["case_index"], owner["attempt_id"]
                attempt = attempts.setdefault(identity, {"owner": owner, "evidence": []})
                attempt["evidence"].append(evidence)
            else:
                if "expected_owner" in file:
                    evidence["expected_owner"] = file["expected_owner"]
                unconfirmed.append(evidence)

        for observation in file.get("host_observations", []):
            # A Windows event or dump in a snapshot does not inherit the snapshot's owner.
            attribution = records[0]["attribution"] if observation["kind"] == "host_snapshot" else "unlinked"
            entry = {**source, **observation, "attribution": attribution}
            if attribution == "linked":
                entry["owner"] = file["expected_owner"]
            time_key = _host_time_key(entry.get("source_time", {}).get("value"))
            if time_key is None:
                undated.append(entry)
            else:
                timed.append((time_key, entry))

    timed.sort(key=lambda item: item[0])
    return {
        "attempts": [attempts[identity] for identity in sorted(attempts)],
        "unconfirmed_evidence": unconfirmed,
        "host_timeline": {
            "ordered_by": "recorded_host_timestamp",
            "timed": [entry for _, entry in timed],
            "undated": undated,
        },
    }


def _integrity(statuses: set[str]) -> Integrity:
    if "mismatch" in statuses:
        return "mismatch"
    if "unreadable" in statuses:
        return "unreadable"
    if statuses == {"verified"}:
        return "verified"
    return "unverified"


def build_report(
    receipt: dict[str, Any],
    files: list[dict[str, Any]],
    diagnostics: list[dict[str, Any]],
    *,
    completeness: Completeness,
    unlisted_count: int,
    job_report: bool,
) -> AuditReport:
    hashes = Counter(file["sha256"] for file in files if "sha256" in file)
    report: AuditReport = {
        "schema_version": 1,
        "ok": not diagnostics,
        "receipt": receipt,
        "completeness": completeness,
        "integrity": _integrity({file["integrity"] for file in files}),
        "counts": {
            "files": len(files),
            "readable_files": sum(hashes.values()),
            "missing_files": sum(file["integrity"] == "missing" for file in files),
            "unreadable_files": sum(file["integrity"] == "unreadable" for file in files),
            "unlisted_files": unlisted_count,
            "distinct_content": len(hashes),
            "duplicate_content_groups": sum(count > 1 for count in hashes.values()),
            "records": sum(len(f["records"]) for f in files),
            "diagnostics": len(diagnostics),
            "attribution": dict(Counter(
                record["attribution"] for file in files for record in file["records"]
            )),
        },
        "files": files,
        "diagnostics": diagnostics,
    }
    if job_report:
        del report["files"]
        report.update(_job_evidence(files))
    return report


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8", errors="backslashreplace"
    )


def summary_bytes(report: AuditReport) -> bytes:
    summary: dict[str, Any] = {
        "ok": report["ok"],
        "completeness": report["completeness"],
        "integrity": report["integrity"],
        "counts": report["counts"],
    }
    diagnostics = report["diagnostics"]
    summary.update(
        diagnostics=[],
        diagnostics_shown=0,
        truncated=bool(report["files"] or diagnostics),
    )
    if "index" in report:
        summary["index"] = report["index"]
    archive_id = report["receipt"].get("archive_id")
    if archive_id is not None:
        summary["archive_id"] = archive_id
        if len(json_bytes(summary)) + 1 > SUMMARY_BYTES:
            summary.pop("archive_id")
            summary["truncated"] = True
    for item in diagnostics:
        summary["diagnostics"].append(item)
        summary["diagnostics_shown"] += 1
        if len(json_bytes(summary)) + 1 > SUMMARY_BYTES:
            summary["diagnostics"].pop()
            summary["diagnostics_shown"] -= 1
            break
    return json_bytes(summary) + b"\n"
