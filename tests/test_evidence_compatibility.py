"""Read synthetic records and expected reports captured with a848f65."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from hyperv_harness.evidence import AuditError, audit

FIXTURE = Path(__file__).parent / "fixtures" / "evidence_v1.json"


class EvidenceCompatibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = json.loads(FIXTURE.read_text(encoding="utf-8"))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "received"
        self.root.mkdir()
        for path, data in self.sample["files"].items():
            (self.root / path).write_bytes(data.encode("utf-8"))

    def test_v1_full_report_and_cli_summary(self) -> None:
        self.assertEqual(audit(self.root), self.sample["report"])
        summary = subprocess.check_output(
            [sys.executable, "-B", "-m", "hyperv_harness.evidence", self.root],
            cwd=FIXTURE.parents[2],
        )
        self.assertEqual(json.loads(summary), self.sample["summary"])

    def test_v1_snapshot_is_reused_without_rewriting_history(self) -> None:
        path = self.root.parent / "v1.sqlite"
        digest = self.sample["snapshot_sha256"]
        saved = json.dumps(self.sample["report"])
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                PRAGMA application_id = 0x41525458;
                PRAGMA user_version = 1;
                CREATE TABLE audit_snapshots (
                    archive_key TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    PRIMARY KEY (archive_key, snapshot_sha256)
                );
            """)
            db.execute("INSERT INTO audit_snapshots VALUES (?, ?, ?)", ("manifest:sample-v1", digest, saved))

        report = audit(self.root, index_path=path)
        self.assertEqual(report["index"], {"snapshot_sha256": digest, "reused": True, "revisions": 1})
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT report_json FROM audit_snapshots").fetchall(), [(saved,)])

    def test_legacy_archive_does_not_acquire_verified_ownership(self) -> None:
        (self.root / "archive-manifest.json").unlink()
        report = audit(self.root)
        self.assertEqual(report["receipt"], {})
        self.assertEqual(report["completeness"], "unverified")
        self.assertEqual(report["integrity"], "unverified")
        self.assertEqual(report["counts"]["attribution"], {"unlinked": 1})

    def test_unknown_manifest_version_is_rejected_before_index_creation(self) -> None:
        path = self.root / "archive-manifest.json"
        data = json.loads(path.read_bytes())
        data["schema_version"] = 2
        path.write_text(json.dumps(data), encoding="utf-8")
        index = self.root.parent / "index.sqlite"
        with self.assertRaisesRegex(AuditError, "^unsupported_manifest_schema$"):
            audit(self.root, index_path=index)
        self.assertFalse(index.exists())
