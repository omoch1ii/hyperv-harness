from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from hyperv_harness import backend, config, oracle, probe, sensitivity, win_debug


class LogAuditFixesTest(unittest.TestCase):
    def test_diagnostic_live_dumps_ignored_in_oracle_and_probe(self) -> None:
        live_dump = {
            "path": r"C:\CrashDumps\vmwp-live-20261231T035231Z.dmp",
            "length": 104958681,
            "source": "dump",
        }
        temp_cdb_dump = {
            "path": r"C:\CrashDumps\hvlab-a1b2c3d4-vmwp.dmp",
            "length": 104958681,
            "source": "dump",
        }
        real_vmwp_dump = {
            "path": r"C:\CrashDumps\vmwp.exe.4321.dmp",
            "length": 50000000,
            "source": "dump",
        }
        real_minidump = {
            "path": r"C:\Windows\Minidump\123126-12345-01.dmp",
            "length": 2000000,
            "source": "minidump",
        }

        self.assertTrue(oracle.is_diagnostic_dump(live_dump))
        self.assertTrue(oracle.is_diagnostic_dump(temp_cdb_dump))
        self.assertFalse(oracle.is_diagnostic_dump(real_vmwp_dump))
        self.assertFalse(oracle.is_diagnostic_dump(real_minidump))

        delta_live = {
            "new_dump_files": [live_dump, temp_cdb_dump],
            "new_events": [],
            "vmwp_crashed": False,
            "vm_not_running": False,
            "vmms_restarted": False,
        }
        self.assertEqual(oracle.l1_delta_signal(delta_live), (None, None))
        self.assertEqual(
            probe._classify_probe_status({"ok": False, "status": "timeout", "timed_out": True}, delta_live),
            "timeout",
        )
        self.assertEqual(probe._l1_delta_summary(delta_live)["new_dump_count"], 0)
        self.assertFalse(probe._delta_is_dirty(delta_live))

        # Genuine crash dumps must still be classified as vmwp_crash / host_bugcheck.
        delta_vmwp = {**delta_live, "new_dump_files": [real_vmwp_dump]}
        self.assertEqual(
            probe._classify_probe_status({"ok": True, "status": "ok"}, delta_vmwp),
            "vmwp_crash",
        )
        delta_mini = {**delta_live, "new_dump_files": [real_minidump]}
        self.assertEqual(
            probe._classify_probe_status({"ok": True, "status": "ok"}, delta_mini),
            "host_bugcheck",
        )

    def test_linux_probe_ssh_rc255_is_guest_unreachable_with_nonempty_stderr(self) -> None:
        be = backend.SSHBackend(guest="l2")
        payload = {"target": "l2", "kind": "c_kmod", "probe_id": "p-test", "settle_ms": 0}
        with (
            mock.patch.object(be, "_ssh", return_value=(255, "", "")),
            mock.patch.object(be, "_reset_mux") as reset_mux,
        ):
            res = be._run_probe_linux_exec(payload, timeout_s=10.0)
        self.assertEqual(res["status"], "guest_unreachable")
        self.assertEqual(res["exit_code"], 255)
        self.assertIn("rc=255", res["stderr"])
        reset_mux.assert_called_once_with(be.l2_host)

        with mock.patch.object(be, "_ssh", return_value=(2, "", "python3: syntax error")):
            res2 = be._run_probe_linux_exec(payload, timeout_s=10.0)
        self.assertEqual(res2["status"], "setup_error")
        self.assertEqual(res2["exit_code"], 2)

    def test_windows_probe_ssh_connect_timeout_vs_exec_timeout(self) -> None:
        be = backend.SSHBackend(guest="l2-win")
        payload = {"target": "l2-win", "kind": "script", "probe_id": "p-win", "settle_ms": 0}
        conn_err = backend.BackendError(
            "L2 Windows PowerShell failed rc=255: ssh: connect to host 192.0.2.12 port 22: Connection timed out"
        )
        with (
            mock.patch.object(be, "_l2_win_ps", side_effect=conn_err),
            mock.patch.object(be, "_reset_mux") as reset_mux,
        ):
            res = be._run_probe_windows_guest(payload, timeout_s=30.0)
        self.assertEqual(res["status"], "guest_unreachable")
        self.assertFalse(res["timed_out"])
        reset_mux.assert_called_once_with(be.l2_host)

        exec_timeout = backend.BackendError("ssh hvlab-l2-win timed out after 55.0s")
        with mock.patch.object(be, "_l2_win_ps", side_effect=exec_timeout):
            res2 = be._run_probe_windows_guest(payload, timeout_s=30.0)
        self.assertEqual(res2["status"], "timeout")
        self.assertTrue(res2["timed_out"])

    def test_l2_win_post_restore_gate_does_not_require_linux_runner(self) -> None:
        be = backend.SSHBackend(guest="l2-win")
        with mock.patch.object(
            be, "_l2_win_ps", return_value={"ok": True, "workdir": False, "runner": False}
        ):
            gate = be.post_restore_gate()
        self.assertTrue(gate["ok"], msg=gate)

    def test_decode_win_bytes_cp932_and_utf16(self) -> None:
        jp = "ユーザーによって取り消されました。"
        self.assertEqual(win_debug._decode_win_bytes(jp.encode("cp932")), jp)
        self.assertNotIn("\ufffd", win_debug._decode_win_bytes(jp.encode("cp932")))
        self.assertEqual(win_debug._decode_win_bytes(jp.encode("utf-16")), jp)
        self.assertEqual(win_debug._decode_win_bytes(jp.encode("utf-8-sig")), jp)

    def test_sensitivity_assess_reports_missing_drivers(self) -> None:
        actual = {
            "profile": "both",
            "verifier": {"on": True, "drivers": ["vmbus.sys", "vmbusr.sys"]},
            "pageheap": {
                "on": True,
                "targets": {
                    "vmwp.exe": {"on": True},
                    "vmms.exe": {"on": True},
                    "vmcompute.exe": {"on": True},
                },
            },
        }
        res = sensitivity.assess(
            "both",
            actual,
            verifier_drivers=["vmbusr.sys", "vmbkmclr.sys", "vmbus.sys"],
        )
        self.assertFalse(res["match"])
        self.assertFalse(res["drivers_match"])
        self.assertEqual(res["missing_drivers"], ["vmbkmclr.sys"])
        self.assertEqual(res["missing_exes"], [])

    def test_live_dump_cleans_remote_file_after_scp(self) -> None:
        be = backend.SSHBackend(guest="l2")
        with tempfile.TemporaryDirectory(prefix="hvlab-ld-") as td:
            out_dir = Path(td)
            remote_path = r"C:\CrashDumps\vmwp-live-20261231T040000Z.dmp"

            def fake_ps(ps: str, *args, **kwargs):
                if "procdump64.exe" in ps:
                    return {"ok": True, "process": "vmwp", "pid": 1234, "remote_path": remote_path, "size": 10}
                return {"ok": True}

            def fake_scp(argv, **kwargs):
                dst = Path(argv[-1])
                dst.write_bytes(b"MINIDUMP00")
                return mock.Mock(returncode=0, stderr=b"")

            with (
                mock.patch.object(be, "_ps_json", side_effect=fake_ps) as ps_mock,
                mock.patch("subprocess.run", side_effect=fake_scp),
                mock.patch.dict(os.environ, {"HVLAB_KEEP_L1_LIVE_DUMPS": "0"}),
            ):
                res = be.live_dump("vmwp", out_dir=out_dir)

            self.assertTrue(res["ok"])
            self.assertTrue(res.get("remote_cleaned"))
            self.assertEqual(ps_mock.call_count, 2)
            self.assertIn("Remove-Item", ps_mock.call_args_list[1].args[0])

    def test_balloon_plugin_has_post_case_settle(self) -> None:
        data = yaml.safe_load((config.ROOT / "plugins" / "balloon.yaml").read_text(encoding="utf-8"))
        self.assertGreater(float(data["l2"]["post_case_settle_s"]), 0.0)


if __name__ == "__main__":
    unittest.main()
