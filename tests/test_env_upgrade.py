from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from hyperv_harness import cli, config, sensitivity, win_debug
from hyperv_harness.backend import BackendError, SSHBackend, SimBackend, get_backend
from hyperv_harness.campaign import CampaignError, load_campaign


class EnvUpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(
            os.environ,
            {
                "HVLAB_HARNESS_HOME": self._tmp.name,
                "HVLAB_BACKEND": "sim",
                "HVLAB_SIM_SENSITIVITY": "both",
            },
            clear=False,
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(argv)
        return rc, json.loads(buf.getvalue().strip().splitlines()[-1])

    def test_guest_registry_and_validation(self) -> None:
        self.assertEqual(config.get_guest("l2")["vm_name"], "HVLab-L2")
        self.assertEqual(config.get_guest("l2-vtpm")["vm_name"], "HVLab-L2-vTPM")
        self.assertEqual(config.get_guest("l2-win")["vm_name"], "HVLab-L2-Win")
        with self.assertRaises(ValueError):
            config.get_guest("nonexistent-vm")

    def test_sensitivity_8_drivers_and_3_pageheap_exes(self) -> None:
        self.assertEqual(len(sensitivity.VERIFIER_DRIVERS), 8)
        self.assertIn("vmbusr.sys", sensitivity.VERIFIER_DRIVERS)
        self.assertIn("vid.sys", sensitivity.VERIFIER_DRIVERS)
        self.assertIn("hvsocket.sys", sensitivity.VERIFIER_DRIVERS)
        self.assertEqual(sensitivity.PAGEHEAP_EXES, ("vmwp.exe", "vmms.exe", "vmcompute.exe"))
        ps = sensitivity.ps_sensitivity_apply("both")
        for exe in sensitivity.PAGEHEAP_EXES:
            self.assertIn(exe, ps)
        parsed = sensitivity.parse_sensitivity_query({
            "verify_drivers": " ".join(sensitivity.VERIFIER_DRIVERS),
            "verify_driver_level": "1",
            "ifeo": {
                exe: {"GlobalFlag": str(0x02000000), "PageHeapFlags": "3"}
                for exe in sensitivity.PAGEHEAP_EXES
            },
        })
        self.assertEqual(parsed["profile"], "both")
        self.assertTrue(parsed["pageheap"]["on"])
        for exe in sensitivity.PAGEHEAP_EXES:
            self.assertTrue(parsed["pageheap"]["targets"][exe]["on"])

    def test_sim_preflight_guests(self) -> None:
        rc, out = self._run_cli(["preflight", "--guest", "l2-vtpm"])
        self.assertEqual(rc, 0)
        self.assertTrue(out["ok"])
        self.assertEqual(out["guest"], "l2-vtpm")
        names = {c["name"] for c in out["checks"]}
        self.assertIn("secureboot_on", names)
        self.assertIn("vtpm_present", names)

    def test_preflight_reports_unavailable_guest_time(self) -> None:
        backend = SSHBackend(guest="l2")
        host = {"epoch": 20, "sensitivity_raw": {}}
        for response in ("", "TS=nan", "TS=inf", "TS=21.0"):
            with (
                self.subTest(response=response),
                mock.patch.object(backend, "_ps_json", return_value=host),
                mock.patch.object(backend, "_l2", return_value=(0, response, "")),
            ):
                report = backend.preflight()
                check = next(row for row in report["checks"] if row["name"] == "time_sync")
                expected = "1.00s" if response == "TS=21.0" else "unavailable"
                self.assertEqual(check["detail"], expected)
                self.assertEqual(check["ok"], response == "TS=21.0")

    def test_unknown_ensure_action_does_not_create_checkpoint(self) -> None:
        backend = SSHBackend(guest="l2")
        with mock.patch.object(backend, "_ps_json") as command:
            with self.assertRaisesRegex(BackendError, "unknown ensure action"):
                backend.ensure("unknown")
            command.assert_not_called()
            backend.ensure("checkpoint", "keep-this-name")
            self.assertEqual(command.call_args.args[1]["Name"], "keep-this-name")
        with self.assertRaisesRegex(BackendError, "unknown ensure action"):
            SimBackend(guest="l2").ensure("unknown")

    def test_mok_reports_invalid_enrollment_output(self) -> None:
        backend = SSHBackend(guest="l2")
        for count in ("unknown", "-1", "2"):
            with (
                self.subTest(count=count),
                mock.patch.object(backend, "_ps_json", return_value={"secureboot": "On"}),
                mock.patch.object(backend, "_l2", return_value=(0, f"SB=SecureBoot enabled\nENROLLED={count}", "")),
            ):
                report = backend.ensure("mok")
                self.assertEqual(report["ok"], count == "2")
                self.assertEqual(report["enrolled_count"], 2 if count == "2" else None)

    def test_kd_status_reports_kernel_flags_as_unknown_on_query_failure(self) -> None:
        backend = SSHBackend(guest="l2")
        for status in (-1, 0):
            raw = {"nt_status": status, "kernel_enabled": False, "debugger_present": True}
            with self.subTest(status=status), mock.patch.object(backend, "_ps_json", return_value=raw):
                report = backend.kd_status()
            self.assertEqual(report["nt_status"], status)
            self.assertIs(report["kernel_enabled"], False if status == 0 else None)
            self.assertIs(report["debugger_present"], True if status == 0 else None)

    def test_failed_lab_mode_script_does_not_reboot(self) -> None:
        backend = SSHBackend(guest="l2")
        with mock.patch.object(
            backend, "_ps_json", return_value={"ok": True, "exit_code": 1, "reboot_required": True}
        ) as command:
            report = backend.set_lab_mode("clean", allow_reboot=True)

        self.assertFalse(report["ok"])
        self.assertFalse(report["reboot_required"])
        command.assert_called_once()

    def test_capture_screen_rejects_missing_or_invalid_png(self) -> None:
        backend = SSHBackend(guest="l2")
        vm_name = backend.vm_name
        output_dir = Path(self._tmp.name)
        for payload in ("", "bad%", "bm90LXBuZw=="):
            with self.subTest(payload=payload), mock.patch.object(
                backend, "_ps_json", return_value={"ok": True, "png_b64": payload}
            ):
                report = backend.capture_screen(vm_name, output_dir)
                self.assertFalse(report["ok"])
                self.assertFalse((output_dir / f"{vm_name}-screen.png").exists())

    def test_new_cli_subcommands_sim(self) -> None:
        rc, st = self._run_cli(["lab-status", "--full"])
        self.assertEqual(rc, 0)
        self.assertTrue(st["ok"])
        self.assertEqual(len(st["vms"]), 3)

        rc, kd = self._run_cli(["kd", "status"])
        self.assertEqual(rc, 0)
        self.assertEqual(kd["debug_type"], "NET")

        rc, cs = self._run_cli(["containers", "status"])
        self.assertEqual(rc, 0)
        self.assertTrue(cs["installed"])

        rc, sm = self._run_cli(["containers", "smoke", "--image", "servercore"])
        self.assertEqual(rc, 0)
        self.assertEqual(sm["isolation"], "hyperv")

        out_dir = Path(self._tmp.name) / "dumps_out"
        rc, ld = self._run_cli(["live-dump", "--process", "vmcompute", "--out", str(out_dir)])
        self.assertEqual(rc, 0)
        self.assertTrue(Path(ld["local_path"]).exists())

        rc, ts = self._run_cli(["ttd", "status"])
        self.assertEqual(rc, 0)
        self.assertTrue(ts["installed"])

        rc, tc = self._run_cli(["ttd", "capture", "--process", "vmwp", "--duration", "1", "--out", str(out_dir)])
        self.assertEqual(rc, 0)
        self.assertTrue(Path(tc["local_path"]).exists())

    def test_new_example_campaigns_validate(self) -> None:
        vtpm_cfg = load_campaign(config.ROOT / "examples" / "vtpm-live-01.yaml")
        self.assertEqual(vtpm_cfg["guest"], "l2-vtpm")
        self.assertEqual(vtpm_cfg["sensitivity"], "both")
        balloon_cfg = load_campaign(config.ROOT / "examples" / "balloon-dynmem-01.yaml")
        self.assertEqual(balloon_cfg["guest"], "l2")
        self.assertEqual(balloon_cfg["sensitivity"], "both")

    def test_campaign_rejects_windows_guest_l2_win(self) -> None:
        bad = Path(self._tmp.name) / "win.yaml"
        bad.write_text("id: win-1\ntarget: synthvid\nguest: l2-win\ncases: 1\n", encoding="utf-8")
        with self.assertRaises(CampaignError):
            load_campaign(bad)

    def test_triage_reports_cdb_available_without_dump(self) -> None:
        cdir = Path(self._tmp.name) / "case_nodump"
        cdir.mkdir(parents=True)
        (cdir / "verdict.json").write_text(json.dumps({"verdict": "negative"}), encoding="utf-8")
        with (
            mock.patch("shutil.which", return_value=None),
            mock.patch.object(win_debug, "find_win_ps", return_value="/fake/win-ps"),
            mock.patch.object(win_debug, "find_windbg_tool", return_value=r"C:\cdb.exe"),
        ):
            rc, out = self._run_cli(["triage", str(cdir), "--run-cdb"])
        self.assertEqual(rc, 0)
        self.assertEqual(out["cdb_mode"], "wsl_win_ps")
        self.assertTrue(out["cdb_available"])

    def test_campaign_rejects_unknown_guest(self) -> None:
        bad = Path(self._tmp.name) / "bad.yaml"
        bad.write_text("id: bad-1\ntarget: synthvid\nguest: mars\ncases: 1\n", encoding="utf-8")
        with self.assertRaises(CampaignError):
            load_campaign(bad)

    def test_triage_wsl_cdb_fallback(self) -> None:
        cdir = Path(self._tmp.name) / "case"
        ddir = cdir / "dumps"
        ddir.mkdir(parents=True)
        (ddir / "test.dmp").write_bytes(b"MDMP")
        (cdir / "verdict.json").write_text(json.dumps({"verdict": "vmwp_crash"}), encoding="utf-8")
        with (
            mock.patch("shutil.which", return_value=None),
            mock.patch.object(win_debug, "find_win_ps", return_value="/fake/win-ps"),
            mock.patch.object(win_debug, "find_windbg_tool", return_value=r"C:\cdb.exe"),
            mock.patch.object(
                win_debug, "run_cdb_analyze", return_value=(True, "Call Site\nvmwp!Run+0x1\n")
            ) as m_cdb,
        ):
            rc, out = self._run_cli(["triage", str(cdir), "--run-cdb"])
        self.assertEqual(rc, 0)
        self.assertEqual(out["cdb_mode"], "wsl_win_ps")
        self.assertTrue(out["cdb_available"])
        m_cdb.assert_called_once()

    def test_win_debug_path_conversion(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(win_debug.to_windows_path("/mnt/w/HyperV-Lab/a.dmp"), r"W:\HyperV-Lab\a.dmp")
            self.assertEqual(win_debug.to_windows_path(r"C:\CrashDumps\a.dmp"), r"C:\CrashDumps\a.dmp")

    def test_get_backend_passes_guest(self) -> None:
        b = get_backend({"guest": "l2-win"})
        self.assertIsInstance(b, SimBackend)
        self.assertEqual(b.vm_name, "HVLab-L2-Win")
        self.assertEqual(b.l2_host, "hvlab-l2-win")
