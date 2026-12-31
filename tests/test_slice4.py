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
HVLABCTL = ROOT / "bin" / "hvlabctl"
sys.path.insert(0, str(ROOT))

from hyperv_harness.campaign import CampaignError, load_campaign  # noqa: E402
from hyperv_harness.plugin import (  # noqa: E402
    PluginError,
    find_manifest,
    l2_spec,
    list_manifests,
    load_manifest,
    validate_manifest,
)
from hyperv_harness.sensitivity import assess, desired_flags  # noqa: E402


class ManifestTest(unittest.TestCase):
    def test_all_surfaces_have_manifests(self) -> None:
        names = {m["name"] for m in list_manifests()}
        expected = {
            "synthvid", "hvcall", "vmbus_core", "balloon", "vmbus_unbound",
            "netvsc_rndis", "storvsp", "vpcivsp", "vsmb_plan9",
            "ic_services", "uefi_vtpm", "hvsocket",
        }
        self.assertTrue(expected <= names)
        for name in sorted(expected):
            m = find_manifest(name)
            self.assertIsNotNone(m)
            self.assertTrue(Path(m["_module_path"]).exists(), name)
            self.assertTrue(Path(m["_schema_path"]).exists(), name)
            self.assertTrue(Path(m["_corpus_path"]).exists(), name)
            for key in ("positive", "negative"):
                self.assertTrue(Path(m["controls"][key]).exists(), (name, key))
            self.assertTrue(m["controls"]["probe_field"])
            self.assertTrue(m["resources"])

    def test_vmbus_core_manifest_shape(self) -> None:
        m = find_manifest("vmbus_core")
        self.assertEqual(m["resources"], ["channel", "gpadl", "ring"])
        self.assertEqual(m["cleanup"], "channel_close")
        spec = l2_spec(m)
        self.assertEqual(spec["module_name"], "vmbus_core_fuzz")
        self.assertEqual(spec["module_file"], "vmbus_core_fuzz.ko")
        self.assertEqual(spec["l2"]["opened_param"], "opened")
        # Nonexistent-reference seeds are part of the standard corpus.
        corpus = Path(m["_corpus_path"])
        names = {p.name for p in corpus.glob("*.json")}
        self.assertIn("0003_gpadl_teardown_nonexistent.json", names)
        self.assertIn("0007_gpadl_restore_nonexistent.json", names)

    def test_new_surface_manifest_shapes(self) -> None:
        balloon = find_manifest("balloon")
        self.assertEqual(balloon["l2"]["unbind_driver"], "hv_balloon")
        bspec = l2_spec(balloon)
        self.assertEqual(bspec["module_name"], "hv_balloon_fuzz")
        self.assertIn("handshake=0", balloon["l2"]["insmod_params"])
        self.assertIn("send_on_probe=0", balloon["l2"]["insmod_params"])
        self.assertIn("opened", balloon["l2"]["status_keys"])
        unbound = find_manifest("vmbus_unbound")
        usize = l2_spec(unbound)
        self.assertEqual(usize["module_name"], "unbound_vmbus_fuzz")
        self.assertEqual(unbound["l2"]["opened_param"], "opened")
        self.assertEqual(unbound["l2"]["cleanup_trigger_op"], 2)
        self.assertTrue(unbound["l2"]["cleanup_each_case"])
        self.assertGreater(unbound["l2"]["post_case_settle_s"], 0)
        self.assertIn("opened_mask", unbound["l2"]["status_keys"])
        for name in ("balloon", "vmbus_unbound"):
            m = find_manifest(name)
            self.assertIsNotNone(m)
            self.assertTrue(m["controls"]["positive"])
            self.assertTrue(Path(m["controls"]["negative"]).exists())

    def test_manifest_validation_rejects_missing_controls(self) -> None:
        raw = {
            "name": "x", "module": "assets/l2/hvcall_fuzz.ko",
            "schema": "schemas/hvcall.yaml", "corpus": "corpus/hvcall/baseline",
            "controls": {"positive": "corpus/hvcall/baseline/0002_get_partition_id.json"},
            "cleanup": "param_reset", "resources": ["channel"],
        }
        with self.assertRaises(PluginError):
            validate_manifest(raw)
        raw["controls"] = {
            "positive": "corpus/hvcall/baseline/0002_get_partition_id.json",
            "negative": "corpus/hvcall/controls/negative.json",
            "probe_field": "code",
        }
        raw["module"] = "assets/l2/does_not_exist.ko"
        with self.assertRaises(PluginError):
            validate_manifest(raw)

    def test_unknown_target_has_no_manifest(self) -> None:
        self.assertIsNone(find_manifest("no_such_surface"))


class CampaignPluginTest(unittest.TestCase):
    def test_plugin_campaign_fills_defaults(self) -> None:
        cfg = load_campaign(ROOT / "examples" / "vmbus-core-01.yaml")
        self.assertEqual(cfg["plugin"], "vmbus_core")
        self.assertEqual(cfg["target"], "vmbus_core")
        self.assertTrue(cfg["_schema_path"].endswith("schemas/vmbus_core.yaml"))
        self.assertTrue(cfg["_seeds_path"].endswith("corpus/vmbus_core"))
        self.assertIn("positive", cfg["controls"])
        self.assertIn("negative", cfg["controls"])
        self.assertEqual(cfg["controls"]["probe_field"], "op")
        self.assertEqual(cfg["sensitivity"], "both")

    def test_legacy_campaign_unchanged(self) -> None:
        cfg = load_campaign(ROOT / "examples" / "synthvid-valid-size-01.yaml")
        self.assertEqual(cfg["target"], "synthvid")
        # Manifest is discovered and controls auto-fill even for
        # legacy campaigns without explicit plugin: (audit fix:
        # no positive control, no exploration).
        self.assertIn("positive", cfg["controls"])
        self.assertEqual(cfg["sensitivity"], "both")

    def test_plugin_target_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.yaml"
            p.write_text(
                "id: bad-01\nplugin: hvcall\ntarget: synthvid\ncases: 1\n",
                encoding="utf-8")
            with self.assertRaises(CampaignError):
                load_campaign(p)


class SensitivityBothTest(unittest.TestCase):
    def test_both_profile_matches_measured_state(self) -> None:
        self.assertEqual(desired_flags("both"), (True, True))
        actual = {"profile": "both",
                  "pageheap": {"on": True}, "verifier": {"on": True}}
        out = assess("both", actual)
        self.assertTrue(out["match"])
        self.assertFalse(out["needs_reboot"])


class SimPluginRunTest(unittest.TestCase):
    def _go(self, td: str, yaml_text: str) -> tuple[int, dict]:
        camp = Path(td) / "camp.yaml"
        camp.write_text(yaml_text, encoding="utf-8")
        env = dict(os.environ)
        env["HVLAB_BACKEND"] = "sim"
        env["HVLAB_HARNESS_HOME"] = td
        env["HVLAB_SIM_SENSITIVITY"] = "both"
        r = subprocess.run(
            [sys.executable, str(HVLABCTL), "go", str(camp), "--wait", "60"],
            capture_output=True, text=True, env=env, timeout=120)
        return r.returncode, json.loads(r.stdout)

    def test_vmbus_core_campaign_runs_in_sim(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc, out = self._go(td, """\
id: vmbus-sim-01
plugin: vmbus_core
target: vmbus_core
mutation: {mode: structured, ops: [int_edge, type_enum], seed: 7}
budget: {cases: 8, wall_min: 5, recoveries: 2}
batch: 4
sensitivity: both
""")
            self.assertEqual(rc, 0, out)
            self.assertTrue(out["ok"], out)
            self.assertEqual(out["controls"]["positive"], "pass")
            self.assertEqual(out["controls"]["negative"], "pass")
            self.assertEqual(out["controls"]["probe"], "pass")
            self.assertEqual(out["metrics"]["cases"], 8)

    def test_controls_failure_blocks_surface(self) -> None:
        # Positive control that the module rejects: surface must not run.
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad_positive.json"
            bad.write_text(json.dumps(
                {"params": {"op": "invalid_op", "_expect_reject": True}}),
                encoding="utf-8")
            rc, out = self._go(td, f"""\
id: vmbus-sim-bad-01
plugin: vmbus_core
target: vmbus_core
controls: {{positive: {bad}, negative: corpus/vmbus_core/controls/negative.json, probe_field: op}}
budget: {{cases: 4, wall_min: 5, recoveries: 2}}
sensitivity: both
""")
            self.assertEqual(rc, 2, out)
            self.assertEqual(out["controls"]["positive"], "fail")
            self.assertEqual(out["metrics"]["cases"], 0)

    def test_batch_tar_carries_plugin_spec(self) -> None:
        os.environ["HVLAB_BACKEND"] = "sim"
        with tempfile.TemporaryDirectory() as td:
            os.environ["HVLAB_HARNESS_HOME"] = td
            from hyperv_harness import config
            from hyperv_harness.backend import SSHBackend

            cfg = load_campaign(ROOT / "examples" / "vmbus-core-01.yaml")
            backend = SSHBackend.__new__(SSHBackend)
            case = {"index": 0, "case_id": "x", "case_sha256": "x" * 64,
                    "target": "vmbus_core", "params": {"op": "open"}}
            tar_path = backend._build_batch_tar("job-test", cfg, [case], 0)
            with tarfile.open(tar_path) as tf:
                names = tf.getnames()
                spec = json.loads(tf.extractfile("plugin.json").read())
            self.assertIn("l2/vmbus_core_fuzz.ko", names)
            self.assertNotIn("l2/synthvid_fuzz.ko", names)
            self.assertEqual(spec["name"], "vmbus_core")
            self.assertTrue(config.ROOT.exists())


if __name__ == "__main__":
    unittest.main()
