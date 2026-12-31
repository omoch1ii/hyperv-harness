from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


class AuditCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "archive"
        self.root.mkdir()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-B", "-m", "hyperv_harness.evidence", str(self.root), *args],
            cwd=ROOT,
            capture_output=True,
            check=False,
        )

    def run_audit(self, *args: str) -> tuple[subprocess.CompletedProcess[bytes], dict]:
        result = self.run_cli(*args)
        self.assertTrue(result.stdout, result.stderr.decode(errors="replace"))
        return result, json.loads(result.stdout)

    def write_job_receipt(self, members: dict[str, tuple[dict | bytes, dict | None]]) -> None:
        entries = []
        for name, (content, owner) in members.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = content if isinstance(content, bytes) else json.dumps(content).encode()
            path.write_bytes(data)
            entry = {"path": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            if owner is not None:
                entry["owner"] = owner
            entries.append(entry)
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1, "archive_id": "job-1", "files": entries,
        }), encoding="utf-8")


class ReferenceTests(AuditCase):
    def test_artex_reference_links_to_log_line_without_guessing_ids(self) -> None:
        (self.root / "findings").mkdir()
        (self.root / "findings" / "report.md").write_bytes(b"# Report\n")
        (self.root / "job-from-path").mkdir()
        data = b"header\r\nprivate log line\r\n"
        log = "job-from-path/attempt-from-path (old).out"
        (self.root / log).write_bytes(data)

        result = self.run_cli(
            "--artex-reference", log,
            "--report-path", "findings/report.md",
            "--line", "2",
        )

        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        markdown = result.stdout.decode("utf-8")
        self.assertIn("[Original log](../job-from-path/attempt-from-path%20%28old%29.out)", markdown)
        self.assertIn("Line 2", markdown)
        self.assertIn("byte offset 8, length 18", markdown)
        self.assertIn(hashlib.sha256(data).hexdigest(), markdown)
        self.assertIn("**Job ID** unknown", markdown)
        self.assertIn("**Attempt ID** unknown", markdown)
        self.assertNotIn("private log line", markdown)

    def test_artex_reference_reads_only_the_selected_records_ids(self) -> None:
        (self.root / "report.md").write_bytes(b"# Report\n")
        (self.root / "trace.jsonl").write_bytes(
            b'{"job_id":"first-job","attempt_id":"first-attempt"}\n'
            b'{"job_id":"second-job"}\n'
        )

        result = self.run_cli(
            "--artex-reference", "trace.jsonl", "--report-path", "report.md", "--line", "2"
        )

        self.assertEqual(result.returncode, 0)
        markdown = result.stdout.decode("utf-8")
        self.assertIn("**Job ID** ` second-job ` (source record, ownership unverified)", markdown)
        self.assertIn("**Attempt ID** unknown", markdown)
        self.assertNotIn("first-job", markdown)
        self.assertNotIn("first-attempt", markdown)

    def test_artex_reference_uses_receipted_plain_log_ids_only_for_matching_bytes(self) -> None:
        (self.root / "report.md").write_bytes(b"# Report\n")
        target = self.root / "trace.out"
        data = b"an archived log line\n"
        target.write_bytes(data)
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "archive_id": "archive-1",
            "schema_version": 1,
            "files": [{
                "path": "trace.out",
                "sha256": hashlib.sha256(data).hexdigest(),
                "owner": {"job_id": "actual-job", "case_index": 0, "attempt_id": "actual-attempt"},
            }],
        }), encoding="utf-8")
        args = ("--artex-reference", "trace.out", "--report-path", "report.md", "--line", "1")

        result = self.run_cli(*args)

        self.assertEqual(result.returncode, 0)
        markdown = result.stdout.decode("utf-8")
        self.assertIn("**Job ID** ` actual-job ` (receipt, file hash matched)", markdown)
        self.assertIn("**Attempt ID** ` actual-attempt ` (receipt, file hash matched)", markdown)

        target.write_bytes(b"changed after receipt\n")
        result = self.run_cli(*args)

        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["error"], "reference_member_integrity_mismatch")

    def test_artex_reference_rejects_outside_paths_and_unavailable_lines(self) -> None:
        (self.root / "report.md").write_bytes(b"# Report\n")
        (self.root / "trace.out").write_bytes(b"one line\n")
        options = ("--artex-reference", "trace.out", "--report-path", "report.md")
        result = self.run_cli(*options, "--line", "2")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["error"], "reference_line_unavailable")

        result = self.run_cli("--artex-reference", "../elsewhere.out", "--report-path", "report.md")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["error"], "invalid_reference_member_path")


class SnapshotIndexTests(AuditCase):
    def test_index_reuses_a_snapshot_and_preserves_changed_content_as_a_conflict(self) -> None:
        path = self.root / "trace.jsonl"
        path.write_bytes(b'{"ts":1}\n')
        index = str(self.root.parent / "index.sqlite")
        first, original = self.run_audit("--index", index, "--full")
        second, repeated = self.run_audit("--index", index, "--full")

        self.assertEqual((first.returncode, second.returncode), (0, 0))
        self.assertFalse(original["index"]["reused"])
        self.assertTrue(repeated["index"]["reused"])
        self.assertEqual(repeated["index"]["revisions"], 1)
        self.assertEqual(original["index"]["snapshot_sha256"], repeated["index"]["snapshot_sha256"])

        path.write_bytes(b'{"ts":2}\n')
        changed, conflict = self.run_audit("--index", index, "--full")

        self.assertEqual(changed.returncode, 1)
        self.assertEqual(conflict["index"]["revisions"], 2)
        self.assertNotEqual(original["index"]["snapshot_sha256"], conflict["index"]["snapshot_sha256"])
        self.assertEqual(conflict["diagnostics"][0]["code"], "archive_revision_conflict")
        self.assertEqual([p.name for p in self.root.iterdir()], ["trace.jsonl"])

    def test_revisiting_first_snapshot_keeps_the_conflict_without_a_third_revision(self) -> None:
        index = self.root.parent / "audit.sqlite"
        path = self.root / "received.log"
        for data in (b"original", b"changed"):
            path.write_bytes(data)
            self.run_audit("--index", str(index))
        path.write_bytes(b"original")

        result, report = self.run_audit("--index", str(index), "--full")

        self.assertEqual(result.returncode, 1)
        self.assertTrue(report["index"]["reused"])
        self.assertEqual(report["index"]["revisions"], 2)
        self.assertEqual(report["counts"]["diagnostics"], 1)
        self.assertEqual(report["diagnostics"], [{"code": "archive_revision_conflict", "path": "."}])

    def test_index_records_an_unlisted_file_as_an_inventory_change(self) -> None:
        data = b"receipted evidence\n"
        (self.root / "received.log").write_bytes(data)
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1,
            "archive_id": "indexed",
            "files": [{"path": "received.log", "sha256": hashlib.sha256(data).hexdigest()}],
        }), encoding="utf-8")
        options = ("--index", str(self.root.parent / "index.sqlite"))
        first, original = self.run_audit(*options)
        (self.root / "unlisted.log").write_bytes(b"unreceipted data")
        changed, conflict = self.run_audit(*options)
        rerun, repeated = self.run_audit(*options)

        self.assertEqual((first.returncode, changed.returncode, rerun.returncode), (0, 1, 1))
        self.assertEqual(original["counts"]["unlisted_files"], 0)
        self.assertEqual(conflict["counts"]["unlisted_files"], 1)
        self.assertFalse(conflict["index"]["reused"])
        self.assertTrue(repeated["index"]["reused"])
        self.assertEqual(repeated["index"]["revisions"], 2)
        self.assertEqual({item["code"] for item in repeated["diagnostics"]},
                         {"unlisted_member", "archive_revision_conflict"})

    def test_index_refuses_archive_paths_and_unrelated_databases(self) -> None:
        inside = self.root / "index.sqlite"
        result, report = self.run_audit("--index", str(inside))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(report["error"], "index_must_be_outside_archive")
        self.assertFalse(inside.exists())

        other = self.root.parent / "other.sqlite"
        db = sqlite3.connect(other)
        try:
            db.execute("CREATE TABLE unrelated (value TEXT)")
        finally:
            db.close()
        before = other.read_bytes()
        result, report = self.run_audit("--index", str(other))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(report["error"], "foreign_index_database")
        self.assertEqual(other.read_bytes(), before)


class JobReportTests(AuditCase):
    def test_job_report_keeps_attempts_and_host_observations_independent(self) -> None:
        first = {"job_id": "job-1", "case_index": 3, "attempt_id": "first"}
        second = {**first, "attempt_id": "second"}
        self.write_job_receipt({
            "case/verdict.json": (first, first),
            "case/verdict-refined-2.json": (second, second),
            "case/case.json": ({"job_id": "job-1"}, None),
            "case/l2.log": (b"archived guest log\n", None),
            "case/l1_events.json": ({
                "events": [
                    {"id": 2, "time": "2026-12-29T00:00:00.0000002Z", "message": "raw message"},
                    {"id": 1, "time": "2026-12-29T01:00:00.0000001+01:00"},
                    {"id": 3, "time": "2026-12-29T00:00:00"},
                ],
                "raw": {"ts": "2026-12-29T00:00:01Z", "events": [{"id": 9}]},
                "vm_state": "Running",
                "dump_files": [{"source": "dump"}],
            }, None),
            "linked/l1_events.json": ({
                **first, "ts": "2026-12-29T00:00:02Z",
                "events": [{"id": 4, "time": "2026-12-29T00:00:03Z"}],
            }, first),
        })
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        result, report = self.run_audit("--job-report")

        self.assertEqual(result.returncode, 0)
        self.assertEqual([attempt["owner"] for attempt in report["attempts"]], [first, second])
        self.assertEqual(
            [[ref["path"] for ref in attempt["evidence"]] for attempt in report["attempts"]],
            [["case/verdict.json", "linked/l1_events.json"], ["case/verdict-refined-2.json"]],
        )
        self.assertEqual(
            {entry["path"]: entry["attribution"] for entry in report["unconfirmed_evidence"]},
            {name: "unlinked" for name in ("case/case.json", "case/l2.log", "case/l1_events.json")},
        )
        timeline = report["host_timeline"]
        self.assertEqual(
            [(entry["kind"], entry.get("id"), entry["attribution"]) for entry in timeline["timed"]],
            [
                ("windows_event", 1, "unlinked"), ("windows_event", 2, "unlinked"),
                ("host_snapshot", None, "unlinked"), ("host_snapshot", None, "linked"),
                ("windows_event", 4, "unlinked"),
            ],
        )
        original = timeline["timed"][0]
        self.assertEqual(original["pointer"], "/events/1")
        self.assertEqual(original["source_time"]["pointer"], "/events/1/time")
        self.assertEqual(original["sha256"], hashlib.sha256(before[self.root / original["path"]]).hexdigest())
        self.assertEqual(timeline["timed"][2]["source_time"]["pointer"], "/raw/ts")
        self.assertEqual([entry["pointer"] for entry in timeline["undated"]], ["/events/2", "/dump_files/0"])
        self.assertNotIn(b"raw message", result.stdout)
        self.assertEqual({p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}, before)

    def test_job_report_keeps_conflicts_and_skips_timeline_from_changed_members(self) -> None:
        owner = {"job_id": "job-1", "case_index": 3, "attempt_id": "first"}
        self.write_job_receipt({
            "verdict.json": ({**owner, "attempt_id": "other"}, owner),
            "l1_events.json": ({"vm_state": "Running"}, None),
        })
        (self.root / "l1_events.json").write_text('{"vm_state":"Off"}', encoding="utf-8")

        result, report = self.run_audit("--job-report")

        self.assertEqual(result.returncode, 1)
        self.assertEqual(report["attempts"], [])
        self.assertEqual(report["host_timeline"]["timed"], [])
        self.assertEqual(report["host_timeline"]["undated"], [])
        snapshot, verdict = report["unconfirmed_evidence"]
        self.assertEqual(snapshot["integrity"], "mismatch")
        self.assertEqual(verdict["attribution"], "conflict")
        self.assertEqual(verdict["expected_owner"], owner)
        self.assertEqual(verdict["reported_owner"]["attempt_id"], "other")

    def test_job_report_requires_a_manifest_and_cannot_write_an_index(self) -> None:
        result, report = self.run_audit("--job-report")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(report["error"], "job_report_requires_manifest")

        self.write_job_receipt({"record.json": ({"timestamp": "2026-12-29T00:00:00Z"}, None)})
        index = self.root.parent / "index.sqlite"
        result = self.run_cli("--job-report", "--index", str(index))
        self.assertEqual(result.returncode, 2)
        self.assertFalse(index.exists())


class ManifestTests(AuditCase):
    def test_manifest_checks_ownership_even_when_input_hash_is_shared(self) -> None:
        members = []
        for path, expected_job in (("old.json", "old-job"), ("new.json", "new-job")):
            owner = {"job_id": "new-job", "case_index": 1, "attempt_id": "first"}
            data = json.dumps({**owner, "case_sha256": "a" * 64}).encode()
            (self.root / path).write_bytes(data)
            members.append({
                "path": path,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "owner": {**owner, "job_id": expected_job},
            })
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1,
            "archive_id": "received-1",
            "files": members,
        }), encoding="utf-8")

        result, report = self.run_audit("--full")

        self.assertEqual(result.returncode, 1)
        self.assertEqual(report["completeness"], "complete")
        self.assertEqual(report["integrity"], "verified")
        self.assertEqual(report["counts"]["attribution"], {"linked": 1, "conflict": 1})
        self.assertEqual(report["counts"]["distinct_content"], 1)
        self.assertEqual(report["diagnostics"][0]["code"], "ownership_conflict")
        self.assertEqual(report["diagnostics"][0]["path"], "old.json")

    def test_manifest_uses_exact_spelling_on_case_sensitive_filesystems(self) -> None:
        self.write_job_receipt({"record.log": (b"received", None)})
        original = self.root / "record.log"
        renamed = self.root / "Record.log"
        if renamed.exists():
            self.skipTest("archive filesystem does not distinguish case")
        original.rename(renamed)

        result, report = self.run_audit("--full")

        self.assertEqual(result.returncode, 1)
        self.assertEqual(report["completeness"], "partial")
        self.assertEqual(report["diagnostics"], [
            {"code": "unlisted_member", "path": "Record.log"},
            {"code": "missing_member", "path": "record.log"},
        ])

    def test_missing_and_changed_members_have_distinct_diagnostics(self) -> None:
        (self.root / "received.log").write_bytes(b"current")
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1,
            "archive_id": "receipt-2",
            "files": [
                {"path": "missing.log"},
                {"path": "received.log", "size": 7, "sha256": "0" * 64},
            ],
        }), encoding="utf-8")

        result, report = self.run_audit("--full")

        self.assertEqual(result.returncode, 1)
        self.assertEqual(report["completeness"], "partial")
        self.assertEqual(report["integrity"], "mismatch")
        self.assertEqual(report["counts"]["readable_files"], 1)
        self.assertEqual(report["counts"]["missing_files"], 1)
        self.assertEqual(
            [(item["path"], item["code"]) for item in report["diagnostics"]],
            [("missing.log", "missing_member"), ("received.log", "hash_mismatch")],
        )

    def test_manifest_rejects_paths_outside_the_archive(self) -> None:
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1,
            "archive_id": "receipt-3",
            "files": [{"path": "../external.log"}],
        }), encoding="utf-8")

        result, report = self.run_audit()

        self.assertEqual(result.returncode, 2)
        self.assertEqual(report, {"ok": False, "error": "invalid_manifest_member_path"})

    def test_manifest_reports_nested_unlisted_files_without_reading_them(self) -> None:
        data = b"receipted evidence\n"
        (self.root / "received.log").write_bytes(data)
        (self.root / "logs").mkdir()
        (self.root / "logs" / "unlisted.json").write_bytes(b"not valid JSON")
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1,
            "archive_id": "with-extra",
            "files": [{"path": "received.log", "sha256": hashlib.sha256(data).hexdigest()}],
        }), encoding="utf-8")

        result, report = self.run_audit("--full")

        self.assertEqual(result.returncode, 1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["completeness"], "partial")
        self.assertEqual(report["integrity"], "verified")
        self.assertEqual(report["counts"]["unlisted_files"], 1)
        self.assertEqual([file["path"] for file in report["files"]], ["received.log"])
        self.assertEqual(report["diagnostics"], [
            {"code": "unlisted_member", "path": "logs/unlisted.json"},
        ])

    def test_directory_scan_errors_keep_the_audit_report(self) -> None:
        from hyperv_harness.evidence import audit

        def failing_walk(root, *, onerror):
            onerror(PermissionError(13, "access denied", root / "logs"))
            onerror(OSError("unknown location"))
            onerror(PermissionError(13, "access denied", root.parent / "outside"))
            return []

        with mock.patch("hyperv_harness.evidence.os.walk", side_effect=failing_walk):
            report = audit(self.root)

        self.assertFalse(report["ok"])
        self.assertEqual(report["diagnostics"], [
            {"code": "unreadable_directory", "path": "logs"},
            {"code": "unreadable_directory", "path": "."},
            {"code": "unreadable_directory", "path": "."},
        ])

    def test_empty_manifest_is_distinct_from_a_complete_archive(self) -> None:
        (self.root / "archive-manifest.json").write_text(json.dumps({
            "schema_version": 1, "archive_id": "empty", "files": [],
        }), encoding="utf-8")
        empty, empty_report = self.run_audit()
        (self.root / "unlisted.log").write_bytes(b"unreceipted data")
        unlisted, unlisted_report = self.run_audit()

        self.assertEqual((empty.returncode, unlisted.returncode), (1, 1))
        self.assertEqual(empty_report["completeness"], "unverified")
        self.assertEqual(empty_report["counts"]["files"], 0)
        self.assertEqual(empty_report["counts"]["unlisted_files"], 0)
        self.assertEqual(empty_report["diagnostics"][0]["code"], "empty_manifest")
        self.assertEqual(unlisted_report["completeness"], "partial")
        self.assertEqual(unlisted_report["counts"]["files"], 0)
        self.assertEqual(unlisted_report["counts"]["unlisted_files"], 1)
        self.assertEqual({item["code"] for item in unlisted_report["diagnostics"]},
                         {"empty_manifest", "unlisted_member"})


class RecordAndSummaryTests(AuditCase):
    def test_invalid_json_and_jsonl_keep_source_locations(self) -> None:
        (self.root / "summary.json").write_bytes(b'{"state":')
        (self.root / "records.jsonl").write_bytes(
            b'{"ts":1}\n{"bad":}\n{"ts":3}\n{"tail":'
        )

        result, report = self.run_audit("--full")

        self.assertEqual(result.returncode, 1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["completeness"], "unverified")
        self.assertEqual(
            [(x["path"], x["line"], x["code"]) for x in report["diagnostics"]],
            [
                ("records.jsonl", 2, "invalid_jsonl_record"),
                ("records.jsonl", 4, "invalid_jsonl_tail"),
                ("summary.json", 1, "invalid_json_document"),
            ],
        )
        self.assertEqual([r["line"] for r in report["files"][0]["records"]], [1, 3])
        self.assertEqual(report["files"][0]["records"][1]["byte_offset"], 18)

    def test_saved_graph_reports_duplicate_ids_and_dangling_references(self) -> None:
        (self.root / "exploration_graph.json").write_text(json.dumps({
            "source_task_id": 7,
            "source_exploration_id": 8,
            "nodes": [{"id": 1}, {"id": 1}],
            "edges": [{"src_id": 1, "dst_id": 2, "rel": "example"}],
            "anchors": [{"node_id": 1, "asset_id": 4}],
            "assets": [{"id": 3}],
        }), encoding="utf-8")

        result, report = self.run_audit("--full")

        self.assertEqual(result.returncode, 1)
        graph = report["files"][0]["graph"]
        self.assertEqual(graph["task_id"], 7)
        self.assertEqual(graph["exploration_id"], 8)
        self.assertEqual(graph["counts"], {"nodes": 2, "edges": 1, "anchors": 1, "assets": 1})
        self.assertEqual(
            {(item["code"], item["pointer"]) for item in report["diagnostics"]},
            {
                ("duplicate_graph_id", "/nodes/1/id"),
                ("dangling_graph_reference", "/edges/0/dst_id"),
                ("dangling_graph_reference", "/anchors/0/asset_id"),
            },
        )

    def test_default_report_has_a_utf8_byte_limit_and_explicit_omissions(self) -> None:
        for i in range(40):
            (self.root / f"{i:02}-{'日本語' * 20}.json").write_bytes(b"")

        result, report = self.run_audit()

        self.assertEqual(result.returncode, 1)
        self.assertLessEqual(len(result.stdout), 2048)
        self.assertTrue(result.stdout.endswith(b"\n"))
        self.assertTrue(report["truncated"])
        self.assertEqual(report["counts"]["diagnostics"], 40)
        self.assertEqual(report["diagnostics_shown"], len(report["diagnostics"]))
        self.assertLess(report["diagnostics_shown"], 40)


if __name__ == "__main__":
    unittest.main()
