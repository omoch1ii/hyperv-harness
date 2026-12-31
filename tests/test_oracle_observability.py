from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hyperv_harness.oracle import (  # noqa: E402
    classify_case,
    l1_delta_signal,
    load_known_signatures,
    load_registry,
    parse_cdb_analyze,
    signature_v1,
    validate_signatures_registry,
)

CASE = {"target": "synthvid", "params": {"msg_type": 9, "declared_size": 12, "wire_len": 24}}
CFG_NO_REG = {"target": "synthvid", "oracle": {"use_registry": False}}
CFG_WITH_REG = {"target": "synthvid", "oracle": {"use_registry": True}}

SAMPLE_BUGCHECK_CDB = """
PAGE_FAULT_IN_NONPAGED_AREA (50)
Invalid system memory was referenced.
BUGCHECK_CODE: 50
IMAGE_NAME:  HyperVideo.sys
MODULE_NAME: HyperVideo
SYMBOL_NAME:  HyperVideo!VspHandleMessage+1a2
FAILURE_BUCKET_ID:  AV_R_(null)_HyperVideo!VspHandleMessage+1a2
STACK_TEXT:
fffff800`11111111 fffff800`22222222 : nt!KeBugCheckEx+0x0
fffff800`11111112 fffff800`22222223 : nt!KiBugCheckDispatch+0x69
fffff800`11111113 fffff800`22222224 : HyperVideo!VspHandleMessage+0x1a2
fffff800`11111114 fffff800`22222225 : vmbusr!KmclProcessPacket+0x88
fffff800`11111115 fffff800`22222226 : vmbus!ChmDispatch+0x14
"""

SAMPLE_VMWP_CDB = """
EXCEPTION_CODE_STR:  c0000005
MODULE_NAME: vmwp
IMAGE_NAME:  vmwp.exe
SYMBOL_NAME:  vmwp!SynthVidVsp::OnMessage+44
FAILURE_BUCKET_ID:  NULL_CLASS_PTR_READ_c0000005_vmwp.exe!SynthVidVsp::OnMessage
STACK_TEXT:
00000001`00000000 00000000`00000000 : vmwp!SynthVidVsp::OnMessage+0x44
00000001`00000010 00000000`00000000 : vmbusr!ChannelDispatch+0x20
"""


class OracleObservabilityTest(unittest.TestCase):
    def test_registry_validation_cli_reports_invalid_config_without_creating_state(self) -> None:
        with tempfile.TemporaryDirectory() as workdir:
            home = Path(workdir)
            registry = home / "signatures.yaml"
            command = [sys.executable, "-B", str(ROOT / "bin" / "hvlabctl"), "validate-signatures"]
            env = {**os.environ, "HVLAB_HARNESS_HOME": workdir}
            registry.write_text("signatures: []\n", encoding="utf-8")
            valid = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(valid.returncode, 0, valid.stderr or valid.stdout)
            self.assertEqual(json.loads(valid.stdout), {"ok": True, "entries": 0, "path": str(registry)})

            registry.write_text("signatures:\n  - signature: incomplete\n", encoding="utf-8")
            invalid = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 4, invalid.stderr or invalid.stdout)
            report = json.loads(invalid.stdout)
            self.assertFalse(report["ok"])
            self.assertIn("missing required key: kind", report["error"])
            self.assertFalse((home / ".state").exists())

    def test_wer_event_1000_vmwp_classifies_as_vmwp_crash(self) -> None:
        delta = {
            "new_events": [
                {
                    "log": "Application",
                    "id": 1000,
                    "provider": "Application Error",
                    "message": (
                        "Faulting application name: vmwp.exe, version: 10.0.26100.1\n"
                        "Faulting module name: vmcompute.dll, version: 10.0.26100.1\n"
                        "Exception code: 0xc0000005"
                    ),
                }
            ]
        }
        verdict, sig = l1_delta_signal(delta)
        self.assertEqual(verdict, "vmwp_crash")
        self.assertIn("wer1000", sig)
        self.assertIn("vmwp", sig)
        self.assertIn("0xc0000005", sig)

        out = classify_case(CASE, {"rc": 0, "error": ""}, delta, CFG_NO_REG)
        self.assertEqual(out["verdict"], "vmwp_crash")
        self.assertTrue(out["is_signal"])
        self.assertTrue(out["new_signal"])
        self.assertEqual(out["signature"], sig)
        self.assertTrue(out["signature_v1"].startswith("sigv1-"))

    def test_wer_event_1001_vmwp_and_vmms_and_kernel(self) -> None:
        delta_vmwp = {
            "new_events": [
                {
                    "log": "Application",
                    "id": 1001,
                    "provider": "Windows Error Reporting",
                    "message": "Fault bucket 12345, type 5 Event Name: APPCRASH P1: vmwp.exe",
                }
            ]
        }
        self.assertEqual(l1_delta_signal(delta_vmwp)[0], "vmwp_crash")

        delta_vmms = {
            "new_events": [
                {
                    "log": "Application",
                    "id": 1000,
                    "provider": "Application Error",
                    "message": "Faulting application name: vmms.exe Exception code: 0xc0000374",
                }
            ]
        }
        v_vmms, sig_vmms = l1_delta_signal(delta_vmms)
        self.assertEqual(v_vmms, "vmwp_crash")
        self.assertIn("vmms", sig_vmms)

        delta_kernel = {
            "new_events": [
                {
                    "log": "Application",
                    "id": 1001,
                    "provider": "Windows Error Reporting",
                    "message": "Event Name: LiveKernelEvent P1: 144 vmbus.sys 0x00000144",
                }
            ]
        }
        v_kern, sig_kern = l1_delta_signal(delta_kernel)
        self.assertEqual(v_kern, "host_bugcheck")
        self.assertEqual(sig_kern, "host-bugcheck:0x00000144")

        delta_unrelated = {
            "new_events": [
                {
                    "log": "Application",
                    "id": 1001,
                    "provider": "Windows Error Reporting",
                    "message": "Event Name: APPCRASH P1: notepad.exe",
                }
            ]
        }
        self.assertEqual(l1_delta_signal(delta_unrelated), (None, None))

    def test_new_live_kernel_reports_and_memory_dmp_detection(self) -> None:
        delta_lkr = {
            "new_events": [],
            "new_dump_files": [
                {
                    "path": r"C:\Windows\LiveKernelReports\WATCHDOG\WATCHDOG-20261230-1200.dmp",
                    "length": 4096,
                    "source": "live_kernel_report",
                }
            ],
        }
        verdict, sig = l1_delta_signal(delta_lkr)
        self.assertEqual(verdict, "host_bugcheck")
        self.assertIn("livekernelreport", sig)
        out = classify_case(CASE, {"rc": 0, "error": ""}, delta_lkr, CFG_NO_REG)
        self.assertEqual(out["verdict"], "host_bugcheck")
        self.assertTrue(out["is_signal"])
        self.assertEqual(out["signature"], sig)

        delta_mem = {
            "new_dumps": [{"path": r"C:\Windows\MEMORY.DMP", "source": "memory_dmp"}]
        }
        self.assertEqual(l1_delta_signal(delta_mem), ("host_bugcheck", "host-bugcheck:memory-dmp"))

        delta_vmwp_dump = {
            "dump_files": [{"path": r"C:\CrashDumps\vmwp.exe.1234.dmp", "source": "dump"}]
        }
        v_dump, s_dump = l1_delta_signal(delta_vmwp_dump)
        self.assertEqual(v_dump, "vmwp_crash")
        self.assertIn("vmwp.exe.1234.dmp", s_dump)

    def test_ssh_only_disconnect_without_l1_delta_is_inconclusive(self) -> None:
        empty_delta = {
            "new_events": [],
            "vmms_restarted": False,
            "vmwp_crashed": False,
            "vm_not_running": False,
            "vm_state": "Running",
            "new_dump_files": [],
        }
        for res in (
            {"rc": 255, "timed_out": False, "connection_lost": True, "error": "ssh connection closed"},
            {"rc": 255, "timed_out": False, "error": "ssh: Connection closed by remote host"},
            {"rc": 0, "timed_out": False, "error": "ssh disconnect during read"},
        ):
            out = classify_case(CASE, res, empty_delta, CFG_NO_REG)
            self.assertEqual(out["verdict"], "inconclusive", res)
            self.assertFalse(out["is_signal"])
            self.assertFalse(out["new_signal"])

    def test_known_vs_unknown_signature_classification(self) -> None:
        known_case = {
            "target": "synthvid",
            "params": {"msg_type": 1, "declared_size": 0, "wire_len": 0},
        }
        v_known = classify_case(known_case, {"rc": 124, "timed_out": True}, None, CFG_WITH_REG)
        self.assertEqual(v_known["verdict"], "host_wedge")
        self.assertEqual(v_known["signature"], "synthvid-wedge-msg1-decl0-wire0")
        self.assertTrue(v_known["known"])
        self.assertFalse(v_known["new_signal"])

        v_unknown = classify_case(CASE, {"rc": 124, "timed_out": True}, None, CFG_WITH_REG)
        self.assertEqual(v_unknown["verdict"], "host_wedge")
        self.assertEqual(v_unknown["signature"], "synthvid-wedge-msg9-decl12-wire24")
        self.assertFalse(v_unknown["known"])
        self.assertTrue(v_unknown["new_signal"])

    def test_parse_cdb_analyze_signature_v1_consistency_with_classify_case(self) -> None:
        bc = parse_cdb_analyze(SAMPLE_BUGCHECK_CDB, verdict="host_bugcheck")
        self.assertEqual(bc["bugcheck_code"], "0x00000050")
        self.assertEqual(bc["module_name"], "HyperVideo")
        self.assertEqual(bc["module"], "HyperVideo")
        self.assertEqual(bc["faulting_module_offset"], "HyperVideo!VspHandleMessage+0x1a2")
        self.assertEqual(bc["offset"], "0x1a2")
        self.assertEqual(len(bc["top3_frames"]), 3)
        self.assertEqual(bc["top3_frames"], bc["stack_frames"][:3])
        self.assertEqual(
            bc["signature_v1"],
            signature_v1(
                "host_bugcheck",
                frames=bc["top3_frames"],
                module_offset=bc["faulting_module_offset"],
            ),
        )

        delta_bc = {
            "new_events": [{"id": 1001, "log": "System", "provider": "Microsoft-Windows-WER-SystemErrorReporting", "message": "bugcheck 0x00000050"}]
        }
        c_bc = classify_case(CASE, {"rc": 0, "error": ""}, delta_bc, CFG_NO_REG, cdb_analysis=bc)
        self.assertEqual(c_bc["verdict"], "host_bugcheck")
        self.assertEqual(c_bc["signature_v1"], bc["signature_v1"])

        vmwp = parse_cdb_analyze(SAMPLE_VMWP_CDB, verdict="vmwp_crash")
        self.assertEqual(vmwp["exception_code"], "0xc0000005")
        self.assertEqual(vmwp["module"], "vmwp")
        self.assertEqual(vmwp["faulting_module_offset"], "vmwp!SynthVidVsp::OnMessage+0x44")
        self.assertEqual(vmwp["offset"], "0x44")
        self.assertEqual(vmwp["top3_frames"][0], "vmwp!SynthVidVsp::OnMessage+0x44")

        c_vmwp = classify_case(
            CASE,
            {"rc": 0, "error": "", "cdb_analysis": vmwp},
            {"vmwp_crashed": True},
            CFG_NO_REG,
        )
        self.assertEqual(c_vmwp["verdict"], "vmwp_crash")
        self.assertEqual(c_vmwp["signature_v1"], vmwp["signature_v1"])

    def test_validate_signatures_registry_valid_and_invalid(self) -> None:
        validated = validate_signatures_registry(ROOT / "signatures.yaml")
        self.assertIn("synthvid-wedge-msg0-size8", validated)
        self.assertIn("synthvid-wedge-msg0-size8", load_known_signatures(ROOT / "signatures.yaml", strict=True))
        self.assertIn("synthvid-wedge-msg0-size8", load_registry(ROOT / "signatures.yaml", strict=True))

        with self.assertRaises(ValueError):
            validate_signatures_registry({"signatures": [{"signature": "only-sig"}]})

        with self.assertRaises(ValueError):
            validate_signatures_registry({
                "signatures": [
                    {
                        "signature": "bad-kind",
                        "kind": "not_a_real_verdict",
                        "description": "invalid kind",
                        "first_seen": "2026-12-30",
                    }
                ]
            })

        with self.assertRaises(ValueError):
            validate_signatures_registry({
                "signatures": [
                    {
                        "signature": "dup-sig",
                        "kind": "host_wedge",
                        "description": "first",
                        "first_seen": "2026-12-30",
                    },
                    {
                        "signature": "dup-sig",
                        "kind": "host_wedge",
                        "description": "second",
                        "first_seen": "2026-12-30",
                    },
                ]
            })

        with tempfile.TemporaryDirectory(prefix="hvlab-sig-") as tmpdir:
            bad_path = Path(tmpdir) / "bad.yaml"
            bad_path.write_text("signatures:\n  - signature: incomplete\n    kind: host_wedge\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_signatures_registry(bad_path)
            with self.assertRaises(ValueError):
                load_registry(bad_path, strict=True)


if __name__ == "__main__":
    unittest.main()
