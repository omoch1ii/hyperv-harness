from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hyperv_harness.campaign import load_campaign  # noqa: E402
from hyperv_harness.mutator import generate_cases  # noqa: E402
from hyperv_harness.plugin import find_manifest, l2_spec  # noqa: E402

NEW_SURFACES = (
    "netvsc_rndis",
    "storvsp",
    "vpcivsp",
    "vsmb_plan9",
    "ic_services",
    "uefi_vtpm",
    "hvsocket",
)


class PythonSurfacePluginTest(unittest.TestCase):
    def test_python_surface_manifests_validate(self) -> None:
        for name in NEW_SURFACES:
            m = find_manifest(name)
            self.assertIsNotNone(m, name)
            self.assertEqual(m["l2"]["runner"], "python", name)
            self.assertTrue(Path(m["_module_path"]).exists(), name)
            self.assertEqual(Path(m["_module_path"]).suffix, ".py", name)
            self.assertTrue(Path(m["_schema_path"]).exists(), name)
            self.assertTrue(Path(m["_corpus_path"]).exists(), name)
            for key in ("positive", "negative"):
                self.assertTrue(Path(m["controls"][key]).exists(), (name, key))
            spec = l2_spec(m)
            self.assertEqual(spec["module_file"], f"{name}.py")
            self.assertEqual(spec["l2"]["runner"], "python")
            self.assertEqual(spec["l2"]["opened_param"], "opened")

    def test_schema_mutation_generation(self) -> None:
        for name in NEW_SURFACES:
            m = find_manifest(name)
            cases = generate_cases(m["_schema_path"], m["_corpus_path"], 24, seed=11)
            self.assertEqual(len(cases), 24, name)
            for c in cases:
                self.assertEqual(c.get("target"), name, name)
                self.assertIsInstance(c.get("params"), dict, name)

    def test_python_surface_campaigns_run_in_sim(self) -> None:
        for name in NEW_SURFACES:
            with tempfile.TemporaryDirectory() as td:
                camp = Path(td) / "camp.yaml"
                camp.write_text(
                    f"""\
id: sim-{name.replace('_', '-')}-01
plugin: {name}
target: {name}
mutation: {{mode: structured, ops: [int_edge, count_len, type_enum], seed: 7}}
budget: {{cases: 4, wall_min: 5, recoveries: 2}}
batch: 4
sensitivity: both
""",
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env.update({
                    "HVLAB_BACKEND": "sim",
                    "HVLAB_HARNESS_HOME": td,
                    "HVLAB_SIM_SENSITIVITY": "both",
                })
                r = subprocess.run(
                    [str(ROOT / "bin" / "hvlabctl"), "go", str(camp), "--wait", "60"],
                    capture_output=True, text=True, env=env, timeout=120, cwd=str(ROOT),
                )
                self.assertEqual(r.returncode, 0, (name, r.stdout, r.stderr))
                out = json.loads(r.stdout)
                self.assertTrue(out["ok"], (name, out))
                self.assertEqual(out["controls"]["positive"], "pass", name)
                self.assertEqual(out["controls"]["negative"], "pass", name)
                self.assertEqual(out["controls"]["probe"], "pass", name)
                self.assertEqual(out["cases_done"], 4, name)

    def test_batch_tar_carries_python_script_spec(self) -> None:
        os.environ["HVLAB_BACKEND"] = "sim"
        with tempfile.TemporaryDirectory() as td:
            os.environ["HVLAB_HARNESS_HOME"] = td
            from hyperv_harness.backend import SSHBackend

            cfg = load_campaign(ROOT / "examples" / "storvsp-01.yaml")
            backend = SSHBackend.__new__(SSHBackend)
            case = {"index": 0, "case_id": "x", "case_sha256": "x" * 64,
                    "target": "storvsp", "params": {"command": "inquiry"}}
            tar_path = backend._build_batch_tar("job-test-py", cfg, [case], 0)
            with tarfile.open(tar_path) as tf:
                names = tf.getnames()
                spec = json.loads(tf.extractfile("plugin.json").read())
            self.assertIn("l2/storvsp.py", names)
            self.assertNotIn("l2/synthvid_fuzz.ko", names)
            self.assertEqual(spec["l2"]["runner"], "python")
            self.assertEqual(spec["module_file"], "storvsp.py")

    def test_python_scripts_reject_negative_inputs(self) -> None:
        for name in NEW_SURFACES:
            script = ROOT / "assets" / "l2" / f"{name}.py"
            r = subprocess.run(
                [sys.executable, str(script)],
                input=json.dumps({"_expect_reject": True}),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r.returncode, 22, (name, r.stdout, r.stderr))
            obj = json.loads(r.stdout.strip().splitlines()[-1])
            self.assertFalse(obj.get("ok"), name)
            invalid = {"op": "no_such_op"} if name != "storvsp" else {"command": "no_such_cmd"}
            r = subprocess.run(
                [sys.executable, str(script)],
                input=json.dumps(invalid),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r.returncode, 22, (name, r.stdout, r.stderr))


if __name__ == "__main__":
    unittest.main()
