from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"
sys.path.insert(0, str(ROOT))


class AuditFixTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-audit-")
        self.home = Path(self.tmp.name)
        self.env = os.environ.copy()
        self.env.update({
            "HVLAB_HARNESS_HOME": str(self.home),
            "HVLAB_BACKEND": "sim",
            "PYTHONPATH": str(ROOT),
        })
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)
        os.environ["HVLAB_BACKEND"] = "sim"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def cli(self, *args: str) -> tuple[int, str, str]:
        r = subprocess.run([str(HVLABCTL), *args], capture_output=True,
                           text=True, env=self.env, timeout=60, cwd=str(ROOT))
        return r.returncode, r.stdout, r.stderr

    def test_no_result_is_inconclusive_not_negative(self) -> None:
        from hyperv_harness.oracle import classify_case
        case = {"target": "synthvid", "params": {"msg_type": 1}}
        cfg = {"target": "synthvid", "oracle": {}}
        for result in ({"rc": None, "error": "no result from backend"},
                       {"rc": 0, "error": "transport exploded"},
                       {"rc": None}):
            v = classify_case(case, result, None, cfg)
            self.assertEqual(v["verdict"], "inconclusive", result)
        v = classify_case(case, {"rc": 0, "error": ""}, None, cfg)
        self.assertEqual(v["verdict"], "negative")

    def test_controls_positive_mandatory_and_strict(self) -> None:
        from hyperv_harness.runner import run_controls

        class FakeBackend:
            def __init__(self, results):
                self.results = list(results)

            def iter_execute_batch(self, job_id, cfg, cases, batch_idx):
                if self.results:
                    yield self.results.pop(0)

        cfg = {"target": "synthvid", "controls": {}}
        out = run_controls("job-x", cfg, FakeBackend([]))
        self.assertFalse(out["ok"])
        self.assertEqual(out["positive"], "fail")

        # Positive with no result must not pass.
        cfg = {"target": "synthvid", "controls": {"positive": __file__}}
        # _load_control_params would fail on this file; use a real one.
        pos = self.home / "pos.json"
        pos.write_text(json.dumps({"msg_type": 1}))
        cfg["controls"]["positive"] = str(pos)
        out = run_controls("job-x", cfg, FakeBackend([]))
        self.assertEqual(out["positive"], "fail")
        out = run_controls("job-x", cfg, FakeBackend(
            [{"rc": 0, "error": "", "status": {"a": 1}}]))
        self.assertEqual(out["positive"], "pass")

        # Negative control that wedges is a failure, not a rejection.
        neg = self.home / "neg.json"
        neg.write_text(json.dumps({"msg_type": 1}))
        cfg["controls"]["negative"] = str(neg)
        out = run_controls("job-x", cfg, FakeBackend([
            {"rc": 0, "error": "", "status": {}},
            {"rc": 124, "timed_out": True, "host_signal": "host_wedge"},
        ]))
        self.assertEqual(out["negative"], "fail")
        self.assertFalse(out["ok"])

    def test_evidence_path_job_index_and_refined_append(self) -> None:
        from hyperv_harness import db
        from hyperv_harness.runner import record_case
        db.init_db()
        cfg = {"id": "audit-ev", "target": "synthvid", "sensitivity": "none"}
        case = {"index": 3, "case_id": "c3", "case_sha256": "abc123",
                "target": "synthvid", "params": {"msg_type": 1}}
        state: dict = {}
        verdict = {"verdict": "negative", "signature": None, "known": False,
                   "new_signal": False, "is_signal": False, "reason": ""}
        result = {"rc": 0, "error": "", "status": {}}
        d1 = record_case("job-aaa", cfg, case, result, verdict, state)
        self.assertIn("job-aaa", str(d1))
        self.assertIn("00003-abc123", str(d1))
        first = (d1 / "verdict.json").read_text()
        verdict2 = dict(verdict, verdict="host_wedge",
                        signature="synthvid-wedge-x", new_signal=True,
                        is_signal=True)
        record_case("job-aaa", cfg, case, result, verdict2, state)
        self.assertEqual((d1 / "verdict.json").read_text(), first)
        self.assertTrue((d1 / "verdict-refined-01.json").exists())
        d2 = record_case("job-bbb", cfg, case, result, verdict, {})
        self.assertNotEqual(d1, d2)

    def test_repro_attempts_count_non_signal_executions(self) -> None:
        from hyperv_harness import db
        from hyperv_harness.runner import record_case
        db.init_db()
        cfg = {"id": "audit-repro", "target": "synthvid", "sensitivity": "none"}
        state: dict = {}
        result = {"rc": 0, "error": "", "status": {}}
        neg = {"verdict": "negative", "signature": None, "known": False,
               "new_signal": False, "is_signal": False, "reason": ""}
        sig = {"verdict": "host_wedge", "signature": "synthvid-wedge-x",
               "known": False, "new_signal": True, "is_signal": True,
               "reason": ""}
        for i, verdict in enumerate((neg, neg, sig)):
            case = {"index": i, "case_id": f"c{i}", "case_sha256": "same-sha",
                    "target": "synthvid", "params": {"msg_type": 1}}
            record_case("job-repro", cfg, case, result, verdict, state)
        entry = state["signal_repro"]["synthvid-wedge-x"]
        self.assertEqual(entry["attempts"], 3)
        self.assertEqual(entry["successes"], 1)

    def test_lab_anomaly_blocks_jobs_until_recover(self) -> None:
        state_dir = self.home / ".state"
        state_dir.mkdir(parents=True)
        (state_dir / "lab_anomaly.json").write_text(json.dumps(
            {"reason": "recovery failed", "detail": {}, "ts": "2026-12-29T00:00:00Z"}))
        y = self.home / "camp.yaml"
        y.write_text("""
id: audit-anomaly
target: synthvid
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {mode: structured, seed: 7}
cases: 3
batch: 3
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {known_signatures: [], collect_dumps: false}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertNotEqual(rc, 0, out + err)
        self.assertIn("lab anomaly", out + err + json.dumps(
            json.loads(out) if out.strip().startswith("{") else {}))
        rc, out, err = self.cli("recover", "--no-collect")
        self.assertEqual(rc, 0, out + err)
        self.assertFalse((state_dir / "lab_anomaly.json").exists())
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["state"], "done")

    def test_l2_cache_key_includes_batch_and_index(self) -> None:
        src = (ROOT / "bin" / "hvlab-l2run").read_text()
        self.assertIn('done[(str(rec.get("batch")), rec.get("index")', src)
        self.assertIn('cache_key = (str(args.batch), case.get("index"), sha)', src)


if __name__ == "__main__":
    unittest.main()
