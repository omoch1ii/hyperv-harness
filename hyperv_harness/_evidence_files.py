"""Read saved evidence members and check their contents against the receipt."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any, BinaryIO, TypeGuard, cast

from ._evidence_report import host_observations
from ._evidence_types import ManifestMember

MANIFEST = "archive-manifest.json"
OWNER_FIELDS = ("job_id", "case_index", "attempt_id")
FORMATS = {"json", "jsonl", "graph", "opaque"}


class AuditError(ValueError):
    """The selected archive or audit configuration cannot be opened."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate_json_key")
        obj[key] = value
    return obj


def _reject_constant(_value: str) -> None:
    raise ValueError("nonfinite_json_value")


def _parse_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _reject_constant(value)
    return number


def _load_json(data: bytes) -> Any:
    return json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
        parse_float=_parse_float,
    )


def diagnose(
    diagnostics: list[dict[str, Any]], code: str, path: str, **location: Any
) -> None:
    diagnostics.append({"code": code, "path": path, **location})


def _record(obj: dict[str, Any], **location: Any) -> dict[str, Any]:
    record = {"attribution": "unlinked", **location}
    owner = {
        key: obj[key] for key in OWNER_FIELDS if key in obj and _valid_identity(obj[key])
    }
    if owner:
        record["reported_owner"] = owner
    for key in ("trace_id", "span_id"):
        if isinstance(obj.get(key), str):
            record[key] = obj[key]
    for key in ("event_at", "timestamp", "ts", "time", "start", "end"):
        value = obj.get(key)
        if isinstance(value, str) or type(value) in (int, float):
            record["source_time"] = {"field": key, "value": value}
            break
    return record


def _read_jsonl(
    stream: BinaryIO,
    digest: Any,
    relative: str,
    diagnostics: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    offset = 0
    for line_number, line in enumerate(stream, 1):
        location = {
            "line": line_number,
            "byte_offset": offset,
            "byte_length": len(line),
        }
        digest.update(line)
        offset += len(line)
        if not line.strip():
            continue
        try:
            obj = _load_json(line)
        except (ValueError, RecursionError) as error:
            code = "invalid_jsonl_record" if line.endswith(b"\n") else "invalid_jsonl_tail"
            diagnose(diagnostics, code, relative, **location, reason=_json_reason(error))
            continue
        if not isinstance(obj, dict):
            diagnose(diagnostics, "jsonl_record_not_object", relative, **location)
            continue
        records.append(_record(obj, **location))
    return records, offset


def _json_reason(error: Exception) -> str:
    if isinstance(error, json.JSONDecodeError):
        return "invalid_json_syntax"
    if isinstance(error, UnicodeError):
        return "invalid_utf8"
    if isinstance(error, RecursionError):
        return "excessive_json_nesting"
    if str(error) in {"duplicate_json_key", "nonfinite_json_value"}:
        return str(error)
    return "invalid_json_value"


def _fingerprint(st: os.stat_result) -> tuple[int, int, int, int]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def _valid_identity(value: Any) -> TypeGuard[int | str]:
    return (isinstance(value, str) and bool(value.strip())) or type(value) is int


def _valid_owner(owner: Any) -> bool:
    return (
        isinstance(owner, dict)
        and set(owner) == set(OWNER_FIELDS)
        and all(isinstance(owner[key], str) and owner[key].strip()
                for key in ("job_id", "attempt_id"))
        and type(owner["case_index"]) is int
        and owner["case_index"] >= 0
    )


def relative_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and all(part not in {"", ".", ".."} and not part.endswith((".", " "))
                for part in name.split("/"))
        and not any(
            ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF or char in '\\:*?"<>|'
            for char in name
        )
        and name.casefold() != MANIFEST
    )


def read_manifest(root: Path) -> tuple[dict[str, Any], dict[str, ManifestMember]] | None:
    path = root / MANIFEST
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(before.st_mode) or path.resolve() != path:
        raise AuditError("unsafe_manifest")
    with path.open("rb") as stream:
        data = stream.read()
        if (
            _fingerprint(os.fstat(stream.fileno())) != _fingerprint(before)
            or _fingerprint(path.lstat()) != _fingerprint(before)
        ):
            raise AuditError("manifest_changed_during_read")
    try:
        manifest = _load_json(data)
    except (ValueError, RecursionError) as error:
        raise AuditError("invalid_manifest_" + _json_reason(error)) from error
    if not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int:
        raise AuditError("invalid_manifest")
    if manifest["schema_version"] != 1:
        raise AuditError("unsupported_manifest_schema")
    archive_id = manifest.get("archive_id")
    if not isinstance(archive_id, str) or not archive_id.strip():
        raise AuditError("invalid_manifest_archive_id")
    if not isinstance(manifest.get("files"), list):
        raise AuditError("invalid_manifest_files")
    members: dict[str, ManifestMember] = {}
    names = set()
    for member in manifest["files"]:
        if not isinstance(member, dict) or not relative_name(member.get("path")):
            raise AuditError("invalid_manifest_member_path")
        name = member["path"]
        if name.casefold() in names:
            raise AuditError("duplicate_manifest_member_path")
        names.add(name.casefold())
        if "size" in member and (type(member["size"]) is not int or member["size"] < 0):
            raise AuditError("invalid_manifest_member_size")
        if "sha256" in member and (
            not isinstance(member["sha256"], str)
            or not re.fullmatch(r"[0-9a-fA-F]{64}", member["sha256"])
        ):
            raise AuditError("invalid_manifest_member_hash")
        if "owner" in member and not _valid_owner(member["owner"]):
            raise AuditError("invalid_manifest_member_owner")
        if "format" in member and (
            not isinstance(member["format"], str) or member["format"] not in FORMATS
        ):
            raise AuditError("unsupported_manifest_member_format")
        members[name] = cast(ManifestMember, member)
    receipt = {"archive_id": archive_id, "manifest_sha256": hashlib.sha256(data).hexdigest()}
    for key in ("source", "observed_at", "collector", "source_schema_version"):
        if _valid_identity(manifest.get(key)):
            receipt[key] = manifest[key]
    return receipt, members


def _file_format(path: Path) -> str:
    if path.name == "exploration_graph.json":
        return "graph"
    return {".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl"}.get(
        path.suffix.lower(), "opaque"
    )


def _inspect_graph(
    obj: Any, relative: str, diagnostics: list[dict[str, Any]]
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        diagnose(diagnostics, "invalid_graph_document", relative, pointer="")
        return {}
    graph: dict[str, Any] = {"counts": {}}
    for name in ("task_id", "exploration_id"):
        source_key = "source_" + name
        value = obj.get(source_key)
        if _valid_identity(value):
            graph[name] = value
        else:
            diagnose(diagnostics, "invalid_graph_scope", relative, pointer="/" + source_key)
    identities: dict[str, set[int | str]] = {}
    for name in ("nodes", "assets", "edges", "anchors"):
        rows = obj.get(name)
        graph[name] = []
        if not isinstance(rows, list):
            diagnose(diagnostics, "invalid_graph_collection", relative, pointer="/" + name)
            continue
        graph["counts"][name] = len(rows)
        if name in {"nodes", "assets"}:
            identities[name] = set()
        for index, row in enumerate(rows):
            pointer = f"/{name}/{index}"
            if not isinstance(row, dict):
                diagnose(diagnostics, "invalid_graph_entry", relative, pointer=pointer)
                continue
            entry: dict[str, int | str] = {"pointer": pointer}
            if name in {"nodes", "assets"}:
                key = row.get("id")
                if not _valid_identity(key):
                    diagnose(diagnostics, "invalid_graph_id", relative, pointer=pointer + "/id")
                    continue
                if key in identities[name]:
                    diagnose(diagnostics, "duplicate_graph_id", relative, pointer=pointer + "/id")
                identities[name].add(key)
                entry["id"] = key
            else:
                fields = {"src_id": "nodes", "dst_id": "nodes"} if name == "edges" else {
                    "node_id": "nodes", "asset_id": "assets",
                }
                for field, target in fields.items():
                    value = row.get(field)
                    location = f"{pointer}/{field}"
                    if not _valid_identity(value):
                        diagnose(diagnostics, "invalid_graph_reference", relative, pointer=location)
                        continue
                    entry[field] = value
                    if target in identities and value not in identities[target]:
                        diagnose(diagnostics, "dangling_graph_reference", relative, pointer=location)
                if name == "edges" and isinstance(row.get("rel"), str):
                    entry["rel"] = row["rel"]
            graph[name].append(entry)
    return graph


def inspect_file(
    root: Path,
    relative: str,
    expected: ManifestMember,
    diagnostics: list[dict[str, Any]],
    *,
    line_number: int | None = None,
    include_host_observations: bool = False,
) -> dict[str, Any]:
    path = root / relative
    file_format = expected.get("format", _file_format(path))
    file_report: dict[str, Any] = {
        "path": relative,
        "format": file_format,
        "integrity": "unverified",
        "records": [],
    }
    if "owner" in expected:
        file_report["expected_owner"] = expected["owner"]
    read_diagnostics: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    graph = None
    host_document = None
    try:
        if path.resolve() != path:
            diagnose(diagnostics, "unsafe_member", relative)
            return {**file_report, "integrity": "unreadable"}
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            diagnose(diagnostics, "unsafe_member", relative)
            return {**file_report, "integrity": "unreadable"}
        with path.open("rb") as stream:
            if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(before):
                raise OSError("member changed before opening")
            location = _line_location(stream, line_number) if line_number is not None else None
            if file_format == "jsonl":
                digest = hashlib.sha256()
                records, size = _read_jsonl(stream, digest, relative, read_diagnostics)
            elif file_format in {"json", "graph"}:
                data = stream.read()
                digest = hashlib.sha256(data)
                size = len(data)
                try:
                    obj = _load_json(data)
                except (ValueError, RecursionError) as error:
                    diagnose(
                        read_diagnostics,
                        "invalid_json_document",
                        relative,
                        line=getattr(error, "lineno", 1),
                        reason=_json_reason(error),
                    )
                else:
                    if file_format == "graph":
                        graph = _inspect_graph(obj, relative, read_diagnostics)
                    elif isinstance(obj, dict):
                        records = [_record(obj, byte_offset=0, byte_length=size)]
                        if include_host_observations:
                            host_document = obj
            else:
                digest = hashlib.file_digest(stream, "sha256")
                size = before.st_size
            if (
                size != before.st_size
                or _fingerprint(os.fstat(stream.fileno())) != _fingerprint(before)
                or _fingerprint(path.lstat()) != _fingerprint(before)
                or path.resolve() != path
            ):
                diagnose(diagnostics, "member_changed_during_read", relative)
                return {**file_report, "integrity": "unreadable"}
    except FileNotFoundError:
        diagnose(diagnostics, "missing_member", relative)
        return {**file_report, "integrity": "missing"}
    except (OSError, RuntimeError):
        diagnose(diagnostics, "unreadable_member", relative)
        return {**file_report, "integrity": "unreadable"}
    file_report.update(size=size, sha256=digest.hexdigest(), records=records)
    if location is not None:
        file_report["source_location"] = location
    if graph is not None:
        file_report["graph"] = graph
    diagnostics.extend(read_diagnostics)
    _verify_member(file_report, expected, diagnostics)
    if host_document is not None and file_report["integrity"] == "verified":
        file_report["host_observations"] = host_observations(host_document)
    return file_report


def _line_location(stream: BinaryIO, wanted: int) -> dict[str, int] | None:
    offset = 0
    for number, raw in enumerate(stream, 1):
        if number == wanted:
            stream.seek(0)
            return {"line": number, "byte_offset": offset, "byte_length": len(raw)}
        offset += len(raw)
    stream.seek(0)
    return None


def _verify_member(
    file_report: dict[str, Any],
    expected: ManifestMember,
    diagnostics: list[dict[str, Any]],
) -> None:
    relative = file_report["path"]
    if "size" in expected and file_report["size"] != expected["size"]:
        diagnose(diagnostics, "size_mismatch", relative)
        file_report["integrity"] = "mismatch"
    if "sha256" in expected:
        if file_report["sha256"] != expected["sha256"].lower():
            diagnose(diagnostics, "hash_mismatch", relative)
            file_report["integrity"] = "mismatch"
        elif file_report["integrity"] != "mismatch":
            file_report["integrity"] = "verified"
    owner: Mapping[str, object] | None = expected.get("owner")
    if owner is None:
        return
    if not file_report["records"]:
        diagnose(diagnostics, "ownership_unverified", relative)
    for record in file_report["records"]:
        reported = record.get("reported_owner", {})
        location = {key: record[key] for key in ("line", "byte_offset") if key in record}
        if any(value != owner[key] or type(value) is not type(owner[key])
               for key, value in reported.items()):
            record["attribution"] = "conflict"
            diagnose(diagnostics, "ownership_conflict", relative, **location)
        elif reported == owner and file_report["integrity"] == "verified":
            record["attribution"] = "linked"
        else:
            diagnose(diagnostics, "ownership_unverified", relative, **location)
