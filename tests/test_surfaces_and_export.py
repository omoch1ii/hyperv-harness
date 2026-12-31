from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"


class SurfacesExportCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-surf-")
        self.home = Path(self.tmp.name)
        self.env = os.environ.copy()
        self.env.update({
            "HVLAB_HARNESS_HOME": str(self.home),
            "HVLAB_BACKEND": "sim",
            "PYTHONPATH": str(ROOT),
        })
        self.env.pop("HVLAB_SIM_SENSITIVITY", None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def cli(self, *args: str, env_extra: dict | None = None,
            timeout: float = 90.0) -> tuple[int, str, str]:
        env = dict(self.env)
        if env_extra:
            env.update(env_extra)
        r = subprocess.run([str(HVLABCTL), *args], capture_output=True, text=True,
                           env=env, timeout=timeout, cwd=str(ROOT))
        return r.returncode, r.stdout, r.stderr

    def write(self, name: str, text: str) -> Path:
        p = self.home / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_new_surface_plugins_run_in_sim(self) -> None:
        for plugin, target in (("balloon", "balloon"),
                               ("vmbus_unbound", "vmbus_unbound")):
            y = self.write(f"{plugin}.yaml", f"""
id: sim-{plugin}-01
plugin: {plugin}
target: {target}
mutation: {{mode: structured, ops: [int_edge, count_len, type_enum], seed: 7}}
budget: {{cases: 4, wall_min: 5, recoveries: 2}}
batch: 4
sensitivity: none
""")
            rc, out, err = self.cli("go", str(y), "--wait", "60")
            self.assertEqual(rc, 0, out + err)
            data = json.loads(out)
            self.assertTrue(data["ok"], out)
            self.assertEqual(data["cases_done"], 4)
            self.assertEqual(data["controls"]["positive"], "pass")
            self.assertEqual(data["controls"]["negative"], "pass")

    def test_export_repro_bundle_audits_and_rejects_nonempty(self) -> None:
        cases = self.write("one-signal.jsonl", json.dumps({
            "target": "synthvid",
            "params": {"msg_type": 9, "declared_size": 12, "wire_len": 24,
                       "_sim_verdict": "host_wedge"},
        }) + "\n")
        y = self.write("exp.yaml", f"""
id: exp-repro-01
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
cases_from: {cases}
cases: 1
batch: 1
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {{known_signatures: [], collect_dumps: false}}
budget: {{cases: 1, wall_min: 30, recoveries: 3}}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        job_id = json.loads(out)["job_id"]
        bundle_dir = self.home / "bundle"
        rc, out, err = self.cli("export-repro", job_id, "0", "--out", str(bundle_dir))
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertTrue(data["ok"], out)
        self.assertEqual(data["integrity"], "verified")
        for name in ("case.json", "environment.json", "triage.json",
                     "l1_events.json", "l2.log", "REPORT_TEMPLATE.md",
                     "archive-manifest.json"):
            self.assertTrue((bundle_dir / name).exists(), name)
        rc, out, err = self.cli("export-repro", job_id, "0", "--out", str(bundle_dir))
        self.assertEqual(rc, 2)
        self.assertFalse(json.loads(out)["ok"])

    def test_known_signature_skips_auto_repro_and_repro_restores_sensitivity(self) -> None:
        # Known signature: must not queue a sensitivity-off repro job.
        known_cases = self.write("known-signal.jsonl", json.dumps({
            "target": "synthvid",
            "params": {"msg_type": 0, "declared_size": 8, "wire_len": 16,
                       "_sim_verdict": "host_wedge"},
        }) + "\n")
        yk = self.write("known.yaml", f"""
id: known-signal-01
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
cases_from: {known_cases}
cases: 1
batch: 1
per_case_timeout_s: 1
checkpoint: null
sensitivity: pageheap
oracle: {{known_signatures: [], collect_dumps: false}}
budget: {{cases: 1, wall_min: 30, recoveries: 3}}
""")
        rc, out, err = self.cli("go", str(yk), "--wait", "60",
                                env_extra={"HVLAB_SIM_SENSITIVITY": "pageheap"})
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(data["repro_jobs"], [], out)

        # Unknown signature: auto repro runs with sensitivity none, then restores.
        cases = self.write("new-signal.jsonl", json.dumps({
            "target": "synthvid",
            "params": {"msg_type": 9, "declared_size": 0, "wire_len": 0,
                       "_sim_verdict": "host_wedge"},
        }) + "\n")
        yn = self.write("new.yaml", f"""
id: new-signal-01
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
cases_from: {cases}
cases: 1
batch: 1
per_case_timeout_s: 1
checkpoint: null
sensitivity: pageheap
oracle: {{known_signatures: [], collect_dumps: false}}
budget: {{cases: 1, wall_min: 30, recoveries: 3}}
""")
        rc, out, err = self.cli("go", str(yn), "--wait", "60",
                                env_extra={"HVLAB_SIM_SENSITIVITY": "pageheap"})
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(len(data["repro_jobs"]), 1, out)
        repro_id = data["repro_jobs"][0]["job_id"]
        rc, out, err = self.cli("wait", repro_id, "--timeout", "60")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["state"], "done")
        sim_file = next(self.home.rglob("sim_sensitivity.txt"))
        self.assertEqual(sim_file.read_text(encoding="utf-8").strip(), "pageheap")
        parent_state = json.loads(
            (self.home / "jobs" / data["job_id"] / "state.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(parent_state["repro_results"]), 1)
        restore = parent_state["repro_results"][0].get("parent_sensitivity_restore")
        self.assertTrue(restore and restore.get("ok"), parent_state["repro_results"])


if __name__ == "__main__":
    unittest.main()
