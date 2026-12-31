from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hyperv_harness import backend as backend_mod  # noqa: E402
from hyperv_harness.backend import SSHBackend, batch_idle_timeouts  # noqa: E402
from hyperv_harness.campaign import load_campaign  # noqa: E402


class IdleTimeoutValuesTest(unittest.TestCase):
    def test_defaults(self) -> None:
        # Regression (2026-12-29): the setup-sized idle limit (58s) was
        # also applied between cases, so every wedge cost ~55s of
        # silence while normal cases took ~37ms.
        setup_idle, case_idle = batch_idle_timeouts(
            {"per_case_timeout_s": 3, "setup_timeout_s": 30}
        )
        self.assertEqual(setup_idle, 58.0)
        self.assertEqual(case_idle, 10.0)

    def test_override_and_clamp(self) -> None:
        _, case_idle = batch_idle_timeouts(
            {"per_case_timeout_s": 3, "setup_timeout_s": 30, "idle_timeout_s": 20}
        )
        self.assertEqual(case_idle, 20.0)
        # Below per_case + 5 the L2 runner's own timed_out result
        # (per_case + kill wait + dmesg) could lose the race; clamp.
        _, case_idle = batch_idle_timeouts(
            {"per_case_timeout_s": 3, "setup_timeout_s": 30, "idle_timeout_s": 4}
        )
        self.assertEqual(case_idle, 8.0)

    def test_campaign_idle_timeout_parsing(self) -> None:
        example = ROOT / "examples" / "synthvid-valid-size-01.yaml"
        cfg = load_campaign(example)
        self.assertIsNone(cfg["idle_timeout_s"])
        p = example.parent / "tmp-idle-campaign.yaml"
        text = example.read_text(encoding="utf-8").replace(
            "per_case_timeout_s: 3", "per_case_timeout_s: 3\nidle_timeout_s: 12"
        )
        try:
            p.write_text(text, encoding="utf-8")
            cfg = load_campaign(p)
        finally:
            p.unlink(missing_ok=True)
        self.assertEqual(cfg["idle_timeout_s"], 12)


FAKE_WEDGE_AFTER_FIRST = """
import json, sys, time
print(json.dumps({"_setup_done": True}), flush=True)
print(json.dumps({"index": 0, "case_id": "a", "case_sha256": "a" * 64,
                  "rc": 0, "timed_out": False}), flush=True)
time.sleep(30)
"""

FAKE_SILENT_SETUP = """
import time
time.sleep(30)
"""


class IdleWatchdogBehaviorTest(unittest.TestCase):
    def _run_fake(self, script: str, timeouts: tuple[float, float]):
        backend = SSHBackend.__new__(SSHBackend)
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "fake_l2.py"
            fake.write_text(script, encoding="utf-8")
            tar = Path(td) / "batch.tar.gz"
            tar.write_bytes(b"")
            backend._base = [sys.executable, str(fake)]
            backend._build_batch_tar = lambda *a, **kw: tar  # type: ignore[method-assign]
            orig = backend_mod.batch_idle_timeouts
            backend_mod.batch_idle_timeouts = lambda campaign: timeouts
            try:
                campaign = {
                    "target": "synthvid",
                    "per_case_timeout_s": 3,
                    "setup_timeout_s": 30,
                }
                cases = [
                    {"index": 0, "case_id": "a", "case_sha256": "a" * 64},
                    {"index": 1, "case_id": "b", "case_sha256": "b" * 64},
                ]
                started = time.monotonic()
                results = list(
                    backend.iter_execute_batch("job-test", campaign, cases, 0)
                )
                elapsed = time.monotonic() - started
            finally:
                backend_mod.batch_idle_timeouts = orig
        return results, elapsed

    def test_case_phase_idle_is_short_after_first_output(self) -> None:
        # Setup limit is long (30s) but once output flows the wedge
        # must be declared at the short case-phase limit.
        results, elapsed = self._run_fake(FAKE_WEDGE_AFTER_FIRST, (30.0, 0.5))
        self.assertLess(elapsed, 5.0)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["index"], 0)
        self.assertFalse(results[0]["timed_out"])
        self.assertEqual(results[1]["index"], 1)
        self.assertTrue(results[1]["timed_out"])
        self.assertIn("host watchdog", results[1]["error"])

    def test_setup_phase_idle_applies_before_first_output(self) -> None:
        results, elapsed = self._run_fake(FAKE_SILENT_SETUP, (0.5, 30.0))
        self.assertLess(elapsed, 5.0)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["index"], 0)
        self.assertTrue(results[0]["timed_out"])


if __name__ == "__main__":
    unittest.main()
