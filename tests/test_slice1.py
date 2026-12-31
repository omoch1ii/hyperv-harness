from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"
sys.path.insert(0, str(ROOT))


class Slice1Test(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-slice1-")
        self.home = Path(self.tmp.name)
        self.env = os.environ.copy()
        self.env.update({
            "HVLAB_HARNESS_HOME": str(self.home),
            "HVLAB_BACKEND": "sim",
            "PYTHONPATH": str(ROOT),
        })
        for k in ("HVLAB_SIM_PREFLIGHT_FAIL", "HVLAB_SIM_CASE_DELAY_MS", "HVLAB_SIM_BATCH_DELAY_MS"):
            self.env.pop(k, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def cli(self, *args: str, timeout: float = 60.0) -> tuple[int, str, str]:
        r = subprocess.run([str(HVLABCTL), *args], capture_output=True, text=True,
                           env=self.env, timeout=timeout, cwd=str(ROOT))
        return r.returncode, r.stdout, r.stderr

    def write(self, name: str, text: str) -> Path:
        p = self.home / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def campaign(self, name: str = "s1", extra: str = "", cases: int = 10) -> Path:
        return self.write(f"{name}.yaml", f"""
id: {name}
engine: hypothesis
hypothesis:
  target_function: "HyperVideo!VspProcessMessage"
  pattern: "size boundary"
  reachability: "synthvid channel"
  refutation: "all negative"
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {{mode: structured, seed: 1337}}
budget: {{cases: {cases}, wall_min: 60, recoveries: 5}}
batch: 10
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {{known_signatures: [synthvid-wedge-msg0-size8], collect_dumps: false}}
{extra}
""")

    def test_go_contract_and_heartbeat_and_cli_calls(self) -> None:
        y = self.campaign()
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        self.assertLessEqual(len(out.encode()), 2048)
        data = json.loads(out)
        self.assertEqual(data["state"], "done")
        self.assertEqual(data["engine"], "hypothesis")
        self.assertIn("fact_draft", data)
        self.assertIn("next", data)
        self.assertIn("cases_per_min", data["metrics"])
        self.assertIn("inconclusive_rate", data["metrics"])
        # Controls auto-fill from the surface manifest; positive is
        # mandatory and must pass before exploration (audit fix).
        self.assertEqual(data["controls"]["positive"], "pass")
        hb = json.loads((self.home / ".state" / "heartbeat.json").read_text())
        self.assertEqual(hb["job_id"], data["job_id"])
        conn = sqlite3.connect(self.home / ".state" / "state.db")
        n, b = conn.execute("SELECT COUNT(*), COALESCE(SUM(output_bytes),0) FROM cli_calls").fetchone()
        self.assertGreaterEqual(n, 1)
        self.assertGreater(b, 0)

    def test_go_batch_and_unattended(self) -> None:
        a = self.campaign("s1a", cases=5)
        b = self.campaign("s1b", cases=5)
        rc, out, err = self.cli("go", "--batch", str(a), str(b), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(len(data["results"]), 2)
        c = self.campaign("s1c", cases=5)
        rc, out, err = self.cli("go", str(c), "--unattended")
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertIn(data["state"], ("queued", "running", "done"))
        rc, out, err = self.cli("wait", data["job_id"], "--timeout", "60")
        self.assertEqual(rc, 0, out + err)

    def test_old_yaml_accepted(self) -> None:
        y = self.write("old.yaml", """
id: old-style
hypothesis: "plain string hypothesis"
target: synthvid
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {mode: structured, seed: 7}
cases: 5
batch: 5
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {known_signatures: [synthvid-wedge-msg0-size8], collect_dumps: false}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["state"], "done")

    def test_controls_fail_exit2_and_pass(self) -> None:
        pos = self.write("pos.json", json.dumps({"msg_type": 1, "declared_size": 16, "wire_len": 16}))
        neg_bad = self.write("neg.json", json.dumps({"msg_type": 1, "declared_size": 16, "wire_len": 16}))
        y = self.campaign("ctl-fail", extra=f"""
controls: {{positive: {pos}, negative: {neg_bad}}}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 2, out + err)
        data = json.loads(out)
        self.assertEqual(data["state"], "controls_failed")
        self.assertEqual(data["controls"]["negative"], "fail")

        neg_ok = self.write("neg2.json", json.dumps({"_sim_verdict": "inconclusive"}))
        y2 = self.campaign("ctl-pass", extra=f"""
controls: {{positive: {pos}, negative: {neg_ok}, probe_field: declared_size}}
""", cases=5)
        rc, out, err = self.cli("go", str(y2), "--wait", "60")
        # probe: declared_size 16->17 in sim gives same response, so probe may fail;
        # accept either pass (done) or probe-driven controls_failed, but controls ran.
        data = json.loads(out)
        self.assertEqual(data["controls"]["positive"], "pass")
        self.assertEqual(data["controls"]["negative"], "pass")
        self.assertIn(data["controls"]["probe"], ("pass", "fail"))

    def test_budget_recoveries_stop_is_normal(self) -> None:
        cases = self.write("wedge.jsonl", "\n".join(
            json.dumps({"target": "synthvid",
                        "params": {"msg_type": 0, "declared_size": 8, "wire_len": 16}})
            for _ in range(6)) + "\n")
        y = self.write("budget.yaml", f"""
id: budget-stop
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
cases_from: {cases}
budget: {{cases: 6, wall_min: 60, recoveries: 1}}
batch: 1
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {{known_signatures: [synthvid-wedge-msg0-size8], collect_dumps: false}}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(data["state"], "budget_stop")
        self.assertEqual(data["budget_stop"], "recoveries")
        self.assertLess(data["cases_done"], 6)

    def test_inspect_latest_signal_and_input_error(self) -> None:
        cases = self.write("bug.jsonl", json.dumps(
            {"target": "synthvid", "params": {"_sim_verdict": "host_bugcheck"}}) + "\n")
        y = self.write("sig.yaml", f"""
id: sig-test
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
cases_from: {cases}
budget: {{cases: 1, wall_min: 60, recoveries: 5}}
batch: 1
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {{known_signatures: [], collect_dumps: false}}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(json.loads(out)["new_signals"])
        rc, out, err = self.cli("inspect", "--latest-signal")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("latest_signal", json.loads(out))
        bad = self.write("bad.yaml", "id: bad\ntarget: synthvid\nengine: nope\n")
        rc, out, err = self.cli("go", str(bad))
        self.assertEqual(rc, 4, out + err)


if __name__ == "__main__":
    unittest.main()
