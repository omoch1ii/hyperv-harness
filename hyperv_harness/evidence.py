"""Read-only validation of saved evidence archives."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ._evidence_files import (
    FORMATS,
    MANIFEST,
    OWNER_FIELDS,
    AuditError,
    diagnose,
    inspect_file,
    read_manifest,
    relative_name,
)
from ._evidence_report import HOST_TIME, SUMMARY_BYTES, build_report, json_bytes, summary_bytes
from ._evidence_types import AuditReport, Completeness, ManifestMember

__all__ = [
    "FORMATS", "HOST_TIME", "INDEX_APPLICATION_ID", "MANIFEST", "OWNER_FIELDS", "SUMMARY_BYTES",
    "AuditError", "artex_reference", "audit", "main",
]

INDEX_APPLICATION_ID = 0x41525458


def _inventory(root: Path, diagnostics: list[dict[str, Any]]) -> list[str]:
    def on_error(error: OSError) -> None:
        directory = Path(error.filename) if error.filename else root
        relative = directory.relative_to(root) if directory.is_relative_to(root) else Path(".")
        diagnose(diagnostics, "unreadable_directory", relative.as_posix())

    names: list[str] = []
    for directory, subdirs, files in os.walk(root, onerror=on_error):
        parent = Path(directory)
        for subdir in subdirs[:]:
            path = parent / subdir
            try:
                if path.is_symlink() or path.resolve() != path:
                    diagnose(diagnostics, "unsafe_directory", path.relative_to(root).as_posix())
                    subdirs.remove(subdir)
            except (OSError, RuntimeError):
                diagnose(diagnostics, "unreadable_directory", path.relative_to(root).as_posix())
                subdirs.remove(subdir)
        names.extend((parent / name).relative_to(root).as_posix() for name in files)
    return sorted(names)


def _archive_root(archive_dir: str | Path) -> Path:
    try:
        root = Path(archive_dir).resolve()
        is_directory = root.is_dir()
    except (OSError, RuntimeError) as error:
        raise AuditError("archive_directory_unreadable") from error
    if not is_directory:
        raise AuditError("archive_directory_unavailable")
    return root


def audit(
    archive_dir: str | Path, *, index_path: str | Path | None = None, job_report: bool = False
) -> AuditReport:
    """Return source-located metadata, or a read-only report for a manifest-backed job."""
    root = _archive_root(archive_dir)
    diagnostics: list[dict[str, Any]] = []
    inventory_diagnostics: list[dict[str, Any]] = []
    if job_report and index_path is not None:
        raise AuditError("job_report_is_read_only")
    manifest = read_manifest(root)
    if job_report and manifest is None:
        raise AuditError("job_report_requires_manifest")
    receipt, members = manifest if manifest is not None else ({}, {})
    inventory = _inventory(root, inventory_diagnostics)
    unlisted = []
    if manifest is not None:
        unlisted = [name for name in inventory if name != MANIFEST and name not in members]
        for name in unlisted:
            diagnose(inventory_diagnostics, "unlisted_member", name)
    names = sorted(members) if manifest is not None else inventory
    files = [
        inspect_file(
            root, name, members.get(name, ManifestMember(path=name)), diagnostics,
            include_host_observations=job_report and posixpath.basename(name) == "l1_events.json",
        )
        for name in names
    ]
    completeness: Completeness = "unverified"
    if manifest is not None:
        if inventory_diagnostics or any(file["integrity"] in {"missing", "unreadable"} for file in files):
            completeness = "partial"
        elif members:
            completeness = "complete"
        if not members:
            diagnose(inventory_diagnostics, "empty_manifest", MANIFEST)

    report = build_report(
        receipt, files, inventory_diagnostics + diagnostics,
        completeness=completeness, unlisted_count=len(unlisted), job_report=job_report,
    )
    if index_path is not None:
        _index_report(root, Path(index_path), report, inventory_diagnostics)
    return report


def _markdown_code(value: str) -> str:
    escaped = json.dumps(value, ensure_ascii=False)[1:-1]
    fence = "`" * (1 + max((len(run) for run in re.findall(r"`+", escaped)), default=0))
    return f"{fence} {escaped} {fence}"


def artex_reference(
    archive_dir: str | Path, member: str, report_path: str, *, line: int | None = None
) -> str:
    """Render a Markdown citation relative to an archived report's location."""
    root = _archive_root(archive_dir)
    if not relative_name(member):
        raise AuditError("invalid_reference_member_path")
    if not relative_name(report_path):
        raise AuditError("invalid_reference_report_path")
    if line is not None and (type(line) is not int or line < 1):
        raise AuditError("invalid_reference_line")
    report_file = root / report_path
    if report_file.resolve() != report_file or not report_file.is_file():
        raise AuditError("reference_report_unavailable")
    if root / member == report_file:
        raise AuditError("reference_member_is_report")

    manifest = read_manifest(root)
    receipt, members = manifest if manifest is not None else ({}, {})
    if manifest is not None and member not in members:
        raise AuditError("reference_member_not_in_manifest")
    evidence = inspect_file(root, member, members.get(member, ManifestMember(path=member)), [], line_number=line)
    if evidence["integrity"] == "mismatch":
        raise AuditError("reference_member_integrity_mismatch")
    if "sha256" not in evidence:
        raise AuditError("reference_member_unavailable")
    location = evidence.get("source_location")
    if line is not None and location is None:
        raise AuditError("reference_line_unavailable")

    records = evidence["records"]
    if evidence["format"] == "json":
        record = next(iter(records), None)
    else:
        record = next((row for row in records if row.get("line") == line), None)
    if record is not None and record["attribution"] == "conflict":
        raise AuditError("reference_owner_conflict")
    owner = {}
    basis = ""
    if record is not None:
        owner = record.get("reported_owner", {})
        basis = "source record, matched to receipt" if record["attribution"] == "linked" else (
            "source record, ownership unverified"
        )
    elif evidence["format"] == "opaque" and evidence["integrity"] == "verified":
        owner = evidence.get("expected_owner", {})
        basis = "receipt, file hash matched"

    href = quote(posixpath.relpath("/" + member, "/" + posixpath.dirname(report_path)), safe="/")
    if location is None:
        position = f"whole file (byte offset 0, length {evidence['size']})"
    else:
        position = (
            f"Line {location['line']} "
            f"(byte offset {location['byte_offset']}, length {location['byte_length']})"
        )
    digest_basis = (
        "matches receipt" if evidence["integrity"] == "verified" else "calculated at reference time"
    )
    lines = [
        f"- [Original log]({href})",
        f"  - **Archive path** {_markdown_code(member)}",
        f"  - **Position** {position}",
        f"  - **SHA-256** {_markdown_code(evidence['sha256'])} ({digest_basis})",
    ]
    if "archive_id" in receipt:
        lines.append(f"  - **Archive ID** {_markdown_code(receipt['archive_id'])}")
    for field, label in (("job_id", "Job ID"), ("attempt_id", "Attempt ID")):
        value = owner.get(field)
        text = "unknown" if value is None else f"{_markdown_code(str(value))} ({basis})"
        lines.append(f"  - **{label}** {text}")
    return "\n".join(lines) + "\n"


def _index_report(
    root: Path, path: Path, report: AuditReport, inventory_diagnostics: list[dict[str, Any]]
) -> None:
    resolved = path.resolve()
    if resolved.is_relative_to(root) or path.is_symlink():
        raise AuditError("index_must_be_outside_archive")
    if resolved.exists():
        st = resolved.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise AuditError("unsafe_index_file")
    receipt = report["receipt"]
    identity = receipt.get("archive_id")
    archive_key = "manifest:" + identity if identity is not None else "legacy:" + root.as_uri()
    inventory: dict[str, Any] = {
        "manifest_sha256": receipt.get("manifest_sha256"),
        "members": [
            [file["path"], file.get("sha256"), file["integrity"]] for file in report["files"]
        ],
    }
    if inventory_diagnostics:
        inventory["diagnostics"] = sorted((item["code"], item["path"]) for item in inventory_diagnostics)
    digest = hashlib.sha256(json_bytes(inventory)).hexdigest()
    with closing(sqlite3.connect(resolved)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        app_id, = db.execute("PRAGMA application_id").fetchone()
        if app_id == 0 and db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is None:
            db.execute(f"PRAGMA application_id = {INDEX_APPLICATION_ID}")
            db.execute("PRAGMA user_version = 1")
            db.execute("""
                CREATE TABLE audit_snapshots (
                    archive_key TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    PRIMARY KEY (archive_key, snapshot_sha256)
                )
            """)
        elif app_id != INDEX_APPLICATION_ID:
            raise AuditError("foreign_index_database")
        version, = db.execute("PRAGMA user_version").fetchone()
        if version != 1:
            raise AuditError("unsupported_index_schema")
        count, match = db.execute(
            """
            SELECT COUNT(*), MAX(snapshot_sha256 = ?)
            FROM audit_snapshots WHERE archive_key = ?
            """,
            (digest, archive_key),
        ).fetchone()
        reused = bool(match)
        revisions = count + int(not reused)
        if revisions > 1:
            diagnose(report["diagnostics"], "archive_revision_conflict", MANIFEST if receipt else ".")
            report["counts"]["diagnostics"] += 1
            report["ok"] = False
        if not reused:
            db.execute(
                "INSERT INTO audit_snapshots VALUES (?, ?, ?)",
                (archive_key, digest, json_bytes(report).decode("utf-8")),
            )
    report["index"] = {"snapshot_sha256": digest, "reused": reused, "revisions": revisions}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--full", action="store_true", help="print the full audit report")
    parser.add_argument(
        "--job-report", action="store_true",
        help="print per-attempt evidence and the recorded host timeline for a manifest-backed archive",
    )
    parser.add_argument("--index", type=Path, help="store audit metadata in SQLite outside the archive")
    parser.add_argument("--artex-reference", metavar="LOG", help="emit a Markdown link to an archived log")
    parser.add_argument("--report-path", metavar="REPORT", help="archive-relative path of the receiving report")
    parser.add_argument("--line", type=int, help="cite this one-based line of the original log")
    args = parser.parse_args(argv)
    if args.job_report and (args.full or args.index is not None or args.artex_reference is not None):
        parser.error("--job-report is separate from --full, --index, and --artex-reference")
    try:
        if args.artex_reference is not None:
            if args.report_path is None or args.full or args.index is not None:
                parser.error("--artex-reference requires --report-path and is separate from --full and --index")
            markdown = artex_reference(
                args.archive, args.artex_reference, args.report_path, line=args.line
            )
            sys.stdout.buffer.write(markdown.encode("utf-8", errors="backslashreplace"))
            return 0
        if args.report_path is not None or args.line is not None:
            parser.error("--report-path and --line require --artex-reference")
        report = audit(args.archive, index_path=args.index, job_report=args.job_report)
    except AuditError as error:
        sys.stdout.buffer.write(json_bytes({"ok": False, "error": str(error)}) + b"\n")
        return 2
    except (OSError, RuntimeError, sqlite3.Error):
        sys.stdout.buffer.write(json_bytes({"ok": False, "error": "audit_unavailable"}) + b"\n")
        return 2
    sys.stdout.buffer.write(
        json_bytes(report) + b"\n" if args.full or args.job_report else summary_bytes(report)
    )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
