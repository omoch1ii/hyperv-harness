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

from hyperv_harness.minimize import minimize, shrink_candidates  # noqa: E402
from hyperv_harness.oracle import (  # noqa: E402
    classify_case,
    load_registry,
    repro_assessment,
    signature_v1,
)
from hyperv_harness.sensitivity import assess, parse_sensitivity_query  # noqa: E402


class SensitivityUnitTest(unittest.TestCase):
    def test_parse_measured_both_on(self) -> None:
        # Shape measured on the real lab 2026-12-29.
        state = parse_sensitivity_query({
            "ifeo": {"vmwp.exe": {"GlobalFlag": "33554432", "PageHeapFlags": "3"},
                     "vmms.exe": None},
            "verify_drivers": "vmswitch.sys storvsp.sys vmbus.sys HyperVideo.sys vpcivsp.sys",
            "verify_driver_level": "1",
        })
        self.assertEqual(state["profile"], "both")
        self.assertTrue(state["pageheap"]["on"])
        self.assertTrue(state["verifier"]["special_pool"])

    def test_assess_mismatch_needs_reboot_for_verifier(self) -> None:
        actual = {"profile": "both",
                  "pageheap": {"on": True}, "verifier": {"on": True}}
        out = assess("none", actual)
        self.assertFalse(out["match"])
        self.assertTrue(out["needs_reboot"])
        self.assertTrue(out["needs_vm_restart"])
        self.assertIn("--allow-reboot", out["next"])
        self.assertTrue(assess("verifier", {
            "profile": "verifier",
            "pageheap": {"on": False}, "verifier": {"on": True}})["match"])


class SignatureTest(unittest.TestCase):
    def test_signature_v1_stable_and_frame_sensitive(self) -> None:
        a = signature_v1("host_wedge", frames=["HyperVideo!Foo+0x1A", "vmbus!Bar+0x20"])
        b = signature_v1("host_wedge", frames=["HyperVideo!Foo+0x1a", "vmbus!Bar+0x20"])
        c = signature_v1("host_wedge", frames=["HyperVideo!Baz+0x1a"])
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("sigv1-"))

    def test_registry_migrates_known_wedges(self) -> None:
        registry = load_registry(ROOT / "signatures.yaml")
        for sig in ("synthvid-wedge-msg0-size8", "synthvid-wedge-msg1-decl0-wire0",
                    "synthvid-wedge-msg13-decl0-wire0", "synthvid-wedge-msg8-decl0-wire0"):
            self.assertIn(sig, registry)
        case = {"target": "synthvid",
                "params": {"msg_type": 1, "declared_size": 0, "wire_len": 0}}
        verdict = classify_case(case, {"timed_out": True, "rc": 124}, None,
                                {"target": "synthvid", "oracle": {}})
        self.assertEqual(verdict["signature"], "synthvid-wedge-msg1-decl0-wire0")
        self.assertTrue(verdict["known"])
        self.assertFalse(verdict["new_signal"])
        self.assertTrue(verdict["signature_v1"].startswith("sigv1-"))

    def test_repro_quarantine_below_third(self) -> None:
        self.assertTrue(repro_assessment(24, 1)["quarantined"])
        self.assertFalse(repro_assessment(24, 1)["finding_candidate"])
        self.assertTrue(repro_assessment(3, 1)["finding_candidate"])
        self.assertFalse(repro_assessment(0, 0)["finding_candidate"])


class MinimizeTest(unittest.TestCase):
    def test_shrink_ops_first_and_budget(self) -> None:
        params = {"msg_type": 9, "declared_size": 64, "wire_len": 64,
                  "_ops": [{"op": "send"}, {"op": "send"}, {"op": "close"}]}
        cands = shrink_candidates(params)
        self.assertTrue(any(len(c.get("_ops", [])) == 2 for c in cands))
        calls = {"n": 0}

        def always_signal(p: dict) -> bool:
            calls["n"] += 1
            return True

        out = minimize(params, always_signal, max_trials=3, wall_s=600)
        self.assertEqual(out["trials"], 3)
        self.assertEqual(out["stopped"], "trial_budget")

    def test_wall_budget_uses_estimate(self) -> None:
        out = minimize({"msg_type": 9}, lambda p: True,
                       max_trials=20, wall_s=10, est_trial_s=25)
        self.assertEqual(out["trials"], 0)
        self.assertEqual(out["stopped"], "wall_budget")


class Slice3CliTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-slice3-")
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

    def campaign(self, name: str, sensitivity: str = "none", extra: str = "") -> Path:
        return self.write(f"{name}.yaml", f"""
id: {name}
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {{mode: structured, seed: 1337}}
budget: {{cases: 5, wall_min: 60, recoveries: 5}}
batch: 5
per_case_timeout_s: 1
checkpoint: null
sensitivity: {sensitivity}
oracle: {{known_signatures: [], collect_dumps: false}}
{extra}
""")

    def test_ensure_mismatch_then_allow_reboot(self) -> None:
        env = {"HVLAB_SIM_SENSITIVITY": "both"}
        rc, out, err = self.cli("ensure", "sensitivity-status", env_extra=env)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["actual_state"]["profile"], "both")
        rc, out, err = self.cli("ensure", "sensitivity-none", env_extra=env)
        self.assertEqual(rc, 2, out + err)
        data = json.loads(out)
        self.assertFalse(data["match"])
        self.assertTrue(data["needs_reboot"])
        rc, out, err = self.cli("ensure", "sensitivity-none", "--allow-reboot",
                                env_extra=env)
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(json.loads(out)["changed"])

    def test_campaign_sensitivity_mismatch_stops(self) -> None:
        y = self.campaign("sens-mismatch", sensitivity="none")
        rc, out, err = self.cli("go", str(y), "--wait", "60",
                                env_extra={"HVLAB_SIM_SENSITIVITY": "both"})
        self.assertEqual(rc, 3, out + err)
        data = json.loads(out)
        self.assertEqual(data["state"], "failed")
        self.assertEqual(data["sensitivity"]["actual"], "both")
        self.assertEqual(data["cases_done"], 0)

    def test_ab_template_generates_three(self) -> None:
        y = self.campaign("ab-base")
        out_dir = self.home / "ab"
        rc, out, err = self.cli("ab-template", str(y), "--cases", "500",
                                "--out-dir", str(out_dir))
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(len(data["campaigns"]), 3)
        self.assertEqual(data["cases_each"], 500)
        for p in data["campaigns"]:
            text = Path(p).read_text()
            self.assertIn("sensitivity_allow_reboot: true", text)
            self.assertIn("cases: 500", text)

    def test_signal_triage_bundle_and_repro_job(self) -> None:
        cases = self.write("signal-cases.jsonl", json.dumps({
            "target": "synthvid",
            "params": {"msg_type": 9, "declared_size": 0, "wire_len": 0,
                       "_sim_verdict": "host_wedge"},
        }) + "\n")
        y = self.write("sens-signal.yaml", f"""
id: sens-signal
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
budget: {{cases: 1, wall_min: 60, recoveries: 5}}
""")
        rc, out, err = self.cli("go", str(y), "--wait", "60",
                                env_extra={"HVLAB_SIM_SENSITIVITY": "pageheap"})
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(data["sensitivity"]["actual"], "pageheap")
        self.assertEqual(len(data["repro_jobs"]), 1, out)
        rc, out, err = self.cli("inspect", "--latest-signal")
        self.assertEqual(rc, 0, out + err)
        bundle = json.loads(out)["triage_bundle"]
        self.assertEqual(bundle["signature"], "synthvid-wedge-msg9-decl0-wire0")
        self.assertTrue(bundle["signature_v1"].startswith("sigv1-"))
        self.assertEqual(bundle["repro"]["attempts"], 1)
        # Latest signal may already be the sensitivity-off repro job.
        self.assertIn(bundle["sensitivity"]["actual"], ("pageheap", "none"))
        self.assertIn("case_dir", bundle["evidence"])
        # Repro job runs with sensitivity none (toggle via allow_reboot).
        repro_id = data["repro_jobs"][0]["job_id"]
        rc, out, err = self.cli("wait", repro_id, "--timeout", "60")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["state"], "done")


if __name__ == "__main__":
    unittest.main()
