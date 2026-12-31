from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hyperv_harness.backend import PS_ENSURE_CHECKPOINT, SSHBackend  # noqa: E402
from hyperv_harness.campaign import load_campaign  # noqa: E402


def load_l2run():
    spec = importlib.util.spec_from_loader("hvlab_l2run", loader=None)
    mod = importlib.util.module_from_spec(spec)
    code = (ROOT / "bin" / "hvlab-l2run").read_text(encoding="utf-8")
    exec(compile(code, "hvlab-l2run", "exec"), mod.__dict__)
    return mod


class Fix2Test(unittest.TestCase):
    def test_checkpoint_ensure_polls_after_create(self) -> None:
        # Regression: Checkpoint-VM returned before the checkpoint was
        # visible, so a single immediate lookup reported ok=false.
        self.assertIn("AddSeconds(60)", PS_ENSURE_CHECKPOINT)
        self.assertIn("Start-Sleep -Seconds 2", PS_ENSURE_CHECKPOINT)

    def test_setup_timeout_default_and_override(self) -> None:
        example = ROOT / "examples" / "synthvid-valid-size-01.yaml"
        cfg = load_campaign(example)
        self.assertEqual(cfg["setup_timeout_s"], 30)
        self.assertEqual(cfg["per_case_timeout_s"], 3)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.yaml"
            text = example.read_text(encoding="utf-8").replace(
                "per_case_timeout_s: 3", "per_case_timeout_s: 3\nsetup_timeout_s: 45"
            )
            # Relative grammar/seeds paths resolve from the campaign dir;
            # keep the file next to the example instead.
            p = example.parent / "tmp-fix2-campaign.yaml"
            try:
                p.write_text(text, encoding="utf-8")
                cfg = load_campaign(p)
            finally:
                p.unlink(missing_ok=True)
        self.assertEqual(cfg["setup_timeout_s"], 45)

    def test_insmod_uses_setup_timeout_not_per_case(self) -> None:
        mod = load_l2run()
        calls: list[tuple[list[str], float]] = []

        def fake_run_cmd(argv, timeout=10.0, **kw):
            calls.append((list(argv), timeout))
            return 0, "", "", False

        mod.run_cmd = fake_run_cmd
        mod.dmesg_clear = lambda: None
        with tempfile.TemporaryDirectory() as td:
            ko_dir = Path(td)
            (ko_dir / "hvcall_fuzz.ko").write_bytes(b"dummy")
            mod.setup_module("hvcall", ko_dir, 30000)
        insmod = [c for c in calls if c[0][0] == "insmod"]
        self.assertEqual(len(insmod), 1)
        self.assertEqual(insmod[0][1], 30.0)

    def test_parse_json_tolerates_invalid_escape(self) -> None:
        obj = SSHBackend._parse_json(r'{"message":"bad \x escape","ok":true}', "L1")
        self.assertTrue(obj["ok"])
        self.assertIn("bad", obj["message"])


if __name__ == "__main__":
    unittest.main()
