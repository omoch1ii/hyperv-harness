from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from hyperv_harness.audit_review import main, review


class AuditReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = {"target": "report-1", "action": "archive", "impact": "change"}
        self.approval = dict(self.scope, actor="operator", request_id="r1", approval_id="a1")
        self.event: dict[str, Any] = {
            **self.approval,
            "timestamp": "2026-12-30T20:00:00+09:00",
            "transport": "stdio",
            "category": "MUTATE",
            "read_only": False,
            "decision": "allow",
            "reason": "approved",
            "outcome": "success",
            "observed": self.scope.copy(),
        }
        self.response: dict[str, Any] = {
            "request_id": "r1",
            "text": '{"ok":true}',
            "omitted": False,
            "retrieved": True,
            "verified": True,
        }
        self.doc = {"events": [self.event], "responses": [self.response]}
        self.register = {"approvals": [self.approval]}

    def row(self) -> dict[str, Any]:
        return review(self.doc, self.register)["results"][0]

    def test_exact_approval_and_observation_on_both_transports(self) -> None:
        for transport in ("http", "stdio"):
            self.event["transport"] = transport
            self.assertEqual(self.row()["status"], "consistent")

    def test_read_only_and_non_mutating_categories(self) -> None:
        self.event["read_only"] = True
        self.assertIn("read_only_conflict", self.row()["issues"])
        for category in ("READ", "WAIT"):
            self.event.update(category=category, impact="none", read_only=False)
            self.assertIn("unexpected_change", self.row()["issues"])

    def test_approval_must_match_exact_scope_including_loss(self) -> None:
        for field in ("action", "target", "actor", "request_id", "impact"):
            with self.subTest(field=field):
                changed = {**self.approval, field: "data_loss" if field == "impact" else "other"}
                row = review(self.doc, {"approvals": [changed]})["results"][0]
                self.assertIn("approval_scope_conflict", row["issues"])
        self.event["observed"]["impact"] = "data_loss"
        self.assertIn("impact_conflict", self.row()["issues"])
        self.event["observed"]["target"] = "report-2"
        self.assertIn("observed_scope_conflict", self.row()["issues"])

    def test_missing_approval_is_unverified(self) -> None:
        self.assertEqual(review(self.doc)["status"], "unverified")

    def test_denial_requires_no_observed_change_and_error_details(self) -> None:
        self.event.update(decision="deny", outcome="denied", read_only=True)
        self.assertIn("response_outcome_conflict", self.row()["issues"])
        self.response["text"] = '{"ok":false}'
        self.assertIn("incomplete_error", self.row()["issues"])
        self.response["text"] = json.dumps(
            {
                "ok": False,
                "error_kind": "denied",
                "error": "denied",
                "retryable": False,
                "next_action": "review",
            }
        )
        self.assertIn("unexpected_change", self.row()["issues"])
        self.event["observed"]["impact"] = "none"
        self.assertEqual(review(self.doc)["status"], "consistent")

    def test_unknown_outcome_and_missing_observation_survive_summary(self) -> None:
        self.event.update(outcome="unknown", observed=None)
        self.doc["responses"].clear()
        row = self.row()
        self.assertEqual(row["status"], "unverified")
        self.assertEqual(set(row["unverified"]), {"outcome_unknown", "effect_unverified", "response_missing"})

    def test_no_input_values_in_findings(self) -> None:
        self.event["arguments"] = {"secret": "DO_NOT_PRINT"}
        self.event["actor"] = "DO_NOT_PRINT"
        self.response["text"] = '{"ok":true,"value":"DO_NOT_PRINT"}'
        result = review(self.doc, self.register)
        self.assertNotIn("DO_NOT_PRINT", json.dumps(result))
        self.assertIn("unexpected_audit_fields", result["results"][0]["issues"])

    def test_missing_trace_and_invalid_time(self) -> None:
        self.event["timestamp"] = "2026-12-30T20:00:00"
        self.assertIn("incomplete_trace", self.row()["unverified"])
        del self.event["actor"]
        self.assertEqual(self.row()["status"], "inconsistent")

    def test_empty_requires_complete_verified_results(self) -> None:
        self.response["count"] = 0
        self.assertEqual(self.row()["labels"], ["empty"])
        self.response["retrieved"] = False
        self.assertEqual(self.row()["labels"], ["not_retrieved", "unverified"])
        self.response.update(omitted=True, retrieved=True, verified=False)
        self.assertEqual(self.row()["labels"], ["omitted", "unverified"])
        self.response.update(omitted=False, verified=True, text='{"ok":true,"truncated":true}')
        self.assertIn("omission_conflict", self.row()["issues"])
        self.assertNotIn("empty", self.row()["labels"])

    def test_boundary_uses_original_utf8_bytes_including_spaces(self) -> None:
        text = '{"ok": true,"value":"監査"}'
        self.response["text"] = text + " " * (2048 - len(text.encode()))
        self.assertEqual(self.row()["status"], "consistent")
        self.response["text"] += " "
        self.assertIn("response_over_limit", self.row()["issues"])
        self.response["max_bytes"] = 16384
        self.assertEqual(self.row()["status"], "unverified")

    def test_repeated_keys_and_unmatched_sample_are_rejected(self) -> None:
        self.response["text"] = '{"ok":true,"ok":false}'
        self.assertIn("invalid_response_json", self.row()["issues"])
        self.response["request_id"] = "unrelated"
        with self.assertRaises(ValueError):
            review(self.doc, self.register)
        with self.assertRaises(ValueError):
            review({"events": [self.event, self.event]})
        with self.assertRaises(ValueError):
            review({"events": [self.event]}, {"approvals": [self.approval, self.approval]})

    def test_saved_counts_are_recomputed_and_do_not_certify_authorization(self) -> None:
        data = {"total": 1, "passed": 1, "failed": 0, "wall_ms": 20, "checks": [{"ok": True}]}
        result = review(data)
        self.assertEqual(result["status"], "unverified")
        self.assertIn("authorization", result["unverified"])
        self.assertEqual(review({**data, "passed": True})["status"], "inconsistent")
        self.assertEqual(review({**data, "wall_ms": -1})["status"], "inconsistent")

    def test_documented_example_is_consistent_only_with_the_register(self) -> None:
        folder = Path(__file__).parent / "fixtures" / "audit-review"
        records = json.loads((folder / "records.json").read_bytes())
        register = json.loads((folder / "approvals.json").read_bytes())
        self.assertEqual(review(records, register)["status"], "consistent")
        self.assertEqual(review(records)["status"], "unverified")

    def test_cli_reads_only_and_returns_distinct_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "records.json"
            approvals = Path(d) / "approvals.json"
            data = json.dumps(self.doc).encode()
            path.write_bytes(data)
            approvals.write_text(json.dumps(self.register), encoding="utf-8")
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main([str(path), "--approvals", str(approvals)]), 0)
                record = json.loads(output.getvalue())
                self.assertEqual(record["records_sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(
                    record["approvals_sha256"], hashlib.sha256(approvals.read_bytes()).hexdigest()
                )
                self.assertEqual(main([str(path)]), 1)
                self.assertEqual(path.read_bytes(), data)
                path.write_bytes(b'{"events":[],"events":[]}')
                self.assertEqual(main([str(path)]), 2)
            self.assertEqual(set(Path(d).iterdir()), {path, approvals})
