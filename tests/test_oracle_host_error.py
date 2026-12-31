from __future__ import annotations
import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from hyperv_harness.oracle import classify_case, l1_delta_signal

CASE = {"target": "synthvid", "params": {"msg_type": 1, "declared_size": 12, "wire_len": 20}}
CFG = {"target": "synthvid", "oracle": {"use_registry": False}}
DELTA_32701 = {"new_events": [{"id": 32701, "log": "Microsoft-Windows-Hyper-V-Worker-Admin",
                               "message": "UiDevices error 0x80004005"}]}

class HostErrorTest(unittest.TestCase):
    def test_32701_alone_is_host_error_not_wedge(self):
        self.assertEqual(l1_delta_signal(DELTA_32701), ("host_error", "host-error:event32701"))
        v = classify_case(CASE, {"rc": 0, "error": "", "duration_ms": 24}, DELTA_32701, CFG)
        self.assertEqual(v["verdict"], "host_error")
        self.assertFalse(v["is_signal"])
        self.assertFalse(v["new_signal"])

    def test_timeout_with_32701_is_real_wedge(self):
        v = classify_case(CASE, {"rc": 124, "timed_out": True, "error": "timeout"}, DELTA_32701, CFG)
        self.assertEqual(v["verdict"], "host_wedge")
        self.assertTrue(v["is_signal"])

    def test_timeout_without_event_is_wedge(self):
        v = classify_case(CASE, {"rc": 124, "timed_out": True, "error": "timeout"}, None, CFG)
        self.assertEqual(v["verdict"], "host_wedge")

    def test_bugcheck_still_wins_over_32701(self):
        delta = {"new_events": DELTA_32701["new_events"] + [
            {"id": 1001, "log": "System", "provider": "Microsoft-Windows-WER-SystemErrorReporting", "message": "bugcheck 0x0000000a"}]}
        v = classify_case(CASE, {"rc": 0, "error": ""}, delta, CFG)
        self.assertEqual(v["verdict"], "host_bugcheck")

if __name__ == "__main__":
    unittest.main()
