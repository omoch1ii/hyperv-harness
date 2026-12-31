from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from hyperv_harness.regression import (
    SIM_CHECKPOINT_ID,
    CheckpointObservation,
    HyperVBackend,
    RegressionError,
    SimBackend,
    main,
    run_suite,
)

ROOT = Path(__file__).resolve().parent.parent


class SimulationTests(unittest.TestCase):
    def test_harness_cli_runs_regression_without_creating_state(self) -> None:
        with tempfile.TemporaryDirectory() as workdir:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "bin" / "hvlabctl"), "regression", "--sim"],
                cwd=ROOT,
                env={**os.environ, "HVLAB_HARNESS_HOME": workdir},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            report = json.loads(result.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(report["backend"], "sim")
            self.assertFalse((Path(workdir) / ".state").exists())

    def test_sim_runs_the_full_lifecycle(self) -> None:
        result = subprocess.run(
            [sys.executable, "-B", "-m", "hyperv_harness.regression", "--backend", "sim"],
            cwd=ROOT,
            capture_output=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["backend"], "sim")
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(list(checks), [
            "preflight", "start", "stop", "restore", "guest_tcp", "cleanup",
        ])
        self.assertTrue(all(item["status"] == "passed" for item in checks.values()))
        self.assertEqual(checks["start"]["observed"], "Running")
        self.assertEqual(checks["stop"]["observed"], "Off")
        self.assertEqual(
            checks["restore"]["observed"]["checkpoint_id"], report["checkpoint_id"]
        )
        self.assertEqual(checks["guest_tcp"]["observed"], {"state": "Running", "connected": True})
        self.assertEqual(checks["cleanup"]["observed"], "Off")

    def test_sim_uses_neither_powershell_nor_tcp(self) -> None:
        with (
            patch("hyperv_harness.regression.subprocess.run") as process,
            patch("hyperv_harness.regression.socket.create_connection") as connection,
            patch("builtins.print"),
        ):
            self.assertEqual(main(["--backend", "sim"]), 0)
        process.assert_not_called()
        connection.assert_not_called()


class AdapterTests(unittest.TestCase):
    def test_unusable_guest_connection_timeout_skips_socket(self) -> None:
        backend = HyperVBackend(
            "fake-powershell", "hyperv.test", UUID(int=42), SIM_CHECKPOINT_ID, "192.0.2.12", 22
        )
        with patch("hyperv_harness.regression.socket.create_connection") as connection:
            for timeout in (-1, 0, float("nan"), float("inf")):
                with self.subTest(timeout=timeout):
                    self.assertFalse(backend.guest_connected(timeout))
            connection.assert_not_called()

    def test_powershell_invocation_closes_stdin(self) -> None:
        backend = HyperVBackend(
            "fake-powershell", "hyperv.test", UUID(int=42), SIM_CHECKPOINT_ID, "192.0.2.12", 22
        )
        with patch("hyperv_harness.regression.subprocess.run") as process:
            process.return_value.stdout = '{"state":"Off"}'
            self.assertEqual(backend.state(1), "Off")
            self.assertEqual(process.call_args.kwargs["stdin"], subprocess.DEVNULL)

    def test_live_adapter_observations_use_the_common_suite_contract(self) -> None:
        vm_id = UUID(int=42)
        checkpoint_id = UUID(int=43)
        backend = HyperVBackend(
            "fake-powershell", "hyperv.test", vm_id, checkpoint_id, "192.0.2.12", 22
        )
        state = "Off"
        restored = False

        def powershell(command, **options):
            nonlocal state, restored
            self.assertEqual(command[command.index("-VmId") + 1], str(vm_id))
            self.assertEqual(command[command.index("-CheckpointId") + 1], str(checkpoint_id))
            self.assertEqual(command[command.index("-ComputerName") + 1], "hyperv.test")
            self.assertGreater(options["timeout"], 0)
            operation = command[command.index("-Operation") + 1]
            if operation == "start":
                self.assertIn(state, {"Off", "Saved"})
                state = "Running"
            elif operation == "stop":
                self.assertEqual(state, "Running")
                state = "Off"
            elif operation == "restore":
                self.assertEqual(state, "Off")
                restored = True
                state = "Saved"
            observations = {
                "preflight": {"state": state, "checkpoint_id": str(checkpoint_id)},
                "state": {"state": state},
                "start": {"completed": True},
                "stop": {"completed": True},
                "restore": {"checkpoint_id": str(checkpoint_id)},
                "restored": {"state": state, "checkpoint_id": str(checkpoint_id) if restored else None},
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(observations[operation]), "")

        def tcp(endpoint, *, timeout):
            self.assertTrue(restored)
            self.assertEqual(state, "Running")
            self.assertEqual(endpoint, ("192.0.2.12", 22))
            self.assertGreater(timeout, 0)
            return unittest.mock.MagicMock()

        with (
            patch("hyperv_harness.regression.subprocess.run", side_effect=powershell),
            patch("hyperv_harness.regression.socket.create_connection", side_effect=tcp),
        ):
            report = run_suite(backend, checkpoint_id)

        self.assertTrue(report["ok"], report)
        self.assertEqual(report["backend"], "hyperv")
        self.assertEqual(state, "Off")
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(checks["restore"]["observed"]["state"], "Saved")
        self.assertEqual(checks["guest_tcp"]["observed"], {"state": "Running", "connected": True})

    def test_live_stop_waits_for_the_guest_shutdown_component(self) -> None:
        backend = HyperVBackend(
            "fake-powershell", "hyperv.test", UUID(int=42), UUID(int=43), "192.0.2.12", 22
        )
        first = subprocess.CompletedProcess(
            [], 0, '{"completed":false,"waiting_for":"shutdown_integration"}', ""
        )
        second = subprocess.CompletedProcess([], 0, '{"completed":true}', "")

        with (
            patch("hyperv_harness.regression.subprocess.run", side_effect=[first, second]) as process,
            patch("hyperv_harness.regression.time.sleep"),
        ):
            backend.stop(2.0)

        self.assertEqual(process.call_count, 2)
        self.assertTrue(all(call.args[0][-2:] == ["-Operation", "stop"]
                            for call in process.call_args_list))


class ReconciliationTests(unittest.TestCase):
    def test_start_response_loss_reobserves_a_delayed_start_and_stops_the_vm(self) -> None:
        class DelayedStart(SimBackend):
            pending_reads = 0
            starts = 0

            def start(self, timeout: float) -> None:
                self.starts += 1
                self.pending_reads = 2
                raise RegressionError("hyperv_command_timed_out", {"operation": "start"})

            def state(self, timeout: float) -> str:
                if self.pending_reads:
                    self.pending_reads -= 1
                    if not self.pending_reads:
                        super().start(timeout)
                return super().state(timeout)

        backend = DelayedStart()
        report = run_suite(backend, SIM_CHECKPOINT_ID, timeout=2.0)

        checks = {item["name"]: item for item in report["checks"]}
        self.assertFalse(report["ok"])
        self.assertEqual(checks["start"]["error"], "hyperv_command_timed_out")
        self.assertEqual(checks["restore"]["status"], "skipped")
        self.assertEqual(checks["cleanup"]["status"], "passed")
        self.assertEqual(checks["cleanup"]["observed"], "Off")
        self.assertEqual(backend.state(1), "Off")
        self.assertEqual(checks["cleanup"]["reconciliation"]["observed"]["state"], "Running")
        self.assertEqual(backend.starts, 1)

    def test_start_response_loss_with_no_transition_reports_unconfirmed(self) -> None:
        class UnobservedStart(SimBackend):
            def start(self, timeout: float) -> None:
                raise RegressionError("hyperv_command_timed_out", {"operation": "start"})

            def stop(self, timeout: float) -> None:
                raise AssertionError("an unconfirmed start reached shutdown")

        report = run_suite(UnobservedStart(), SIM_CHECKPOINT_ID, timeout=0.1)

        cleanup = report["checks"][-1]
        self.assertFalse(report["ok"])
        self.assertEqual(cleanup["status"], "failed")
        self.assertEqual(cleanup["error"], "operation_outcome_unverified")
        self.assertEqual(cleanup["observed"]["state"], "Off")
        self.assertEqual(cleanup["reconciliation"]["status"], "unconfirmed")

    def test_start_refused_after_external_state_change_leaves_the_vm_alone(self) -> None:
        backend = HyperVBackend(
            "fake-powershell", "hyperv.test", UUID(int=42), SIM_CHECKPOINT_ID, "192.0.2.12", 22
        )
        state = "Off"

        def powershell(command, **options):
            nonlocal state
            operation = command[command.index("-Operation") + 1]
            if operation == "start":
                state = "Running"
            observations = {
                "preflight": {"state": state, "checkpoint_id": str(SIM_CHECKPOINT_ID)},
                "state": {"state": state},
                "start": {"refused": True, "state": state},
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(observations[operation]), "")

        with patch("hyperv_harness.regression.subprocess.run", side_effect=powershell):
            report = run_suite(backend, SIM_CHECKPOINT_ID)

        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(checks["start"]["error"], "vm_operation_refused")
        self.assertEqual(checks["cleanup"]["error"], "vm_not_stopped")
        self.assertEqual(checks["cleanup"]["observed"], "Running")
        self.assertEqual(state, "Running")

    def test_lost_restore_receipt_stops_only_after_checkpoint_transition(self) -> None:
        vm_id = UUID(int=42)
        checkpoint_id = UUID(int=43)
        expected_id = str(checkpoint_id)
        other_id = str(UUID(int=44))
        backend = HyperVBackend(
            "fake-powershell", "hyperv.test", vm_id, checkpoint_id, "192.0.2.12", 22
        )

        for prior, readback, confirmed in [
            (None, expected_id, True),
            (expected_id, expected_id, False),
            (None, other_id, False),
        ]:
            with self.subTest(prior=prior, readback=readback):
                state = "Off"
                active_checkpoint = prior
                restores = 0

                def powershell(command, **options):
                    nonlocal state, active_checkpoint, restores
                    operation = command[command.index("-Operation") + 1]
                    if operation == "start":
                        self.assertEqual(restores, 0)
                        state = "Running"
                    elif operation == "stop":
                        self.assertEqual(state, "Running")
                        self.assertTrue(confirmed or not restores)
                        state = "Off"
                    elif operation == "restore":
                        self.assertEqual(state, "Off")
                        restores += 1
                        state = "Running"
                        active_checkpoint = readback
                    observations = {
                        "preflight": {"state": state, "checkpoint_id": expected_id},
                        "state": {"state": state},
                        "start": {"completed": True},
                        "stop": {"completed": True},
                        "restore": {},
                        "restored": {"state": state, "checkpoint_id": active_checkpoint},
                    }
                    return subprocess.CompletedProcess(command, 0, json.dumps(observations[operation]), "")

                with (
                    patch("hyperv_harness.regression.subprocess.run", side_effect=powershell),
                    patch("hyperv_harness.regression.socket.create_connection") as connect,
                ):
                    report = run_suite(backend, checkpoint_id, timeout=0.1)

                connect.assert_not_called()
                checks = {item["name"]: item for item in report["checks"]}
                self.assertFalse(report["ok"])
                self.assertEqual(checks["restore"]["error"], "invalid_hyperv_response")
                self.assertEqual(checks["guest_tcp"]["status"], "skipped")
                self.assertEqual(restores, 1)
                cleanup = checks["cleanup"]
                self.assertEqual(cleanup["reconciliation"]["before"]["checkpoint_id"], prior)
                self.assertEqual(cleanup["reconciliation"]["observed"]["checkpoint_id"], readback)
                if confirmed:
                    self.assertEqual(cleanup["reconciliation"]["status"], "confirmed")
                    self.assertEqual(cleanup["status"], "passed")
                    self.assertEqual(cleanup["observed"], "Off")
                    self.assertEqual(state, "Off")
                else:
                    self.assertEqual(cleanup["reconciliation"]["status"], "unconfirmed")
                    self.assertEqual(cleanup["error"], "operation_outcome_unverified")
                    self.assertEqual(state, "Running")


class LifecycleTests(unittest.TestCase):
    def test_missing_checkpoint_leaves_the_vm_untouched(self) -> None:
        class UntouchedVm(SimBackend):
            def start(self, timeout: float) -> None:
                raise AssertionError("preflight failure reached a VM action")

        report = run_suite(UntouchedVm(), UUID(int=15))

        checks = {item["name"]: item for item in report["checks"]}
        self.assertFalse(report["ok"])
        self.assertEqual(checks["preflight"]["status"], "failed")
        self.assertEqual(checks["start"]["status"], "skipped")
        self.assertEqual(checks["cleanup"]["status"], "skipped")

    def test_wrong_active_checkpoint_skips_the_guest_probe(self) -> None:
        class WrongCheckpoint(SimBackend):
            def restored_checkpoint(self, timeout: float) -> CheckpointObservation:
                return CheckpointObservation("Off", str(UUID(int=93)))

            def guest_connected(self, timeout: float) -> bool:
                raise AssertionError("a failed restore reached the guest probe")

        report = run_suite(WrongCheckpoint(), SIM_CHECKPOINT_ID, timeout=0.1)

        checks = {item["name"]: item for item in report["checks"]}
        self.assertFalse(report["ok"])
        self.assertEqual(checks["restore"]["error"], "checkpoint_not_observed")
        self.assertEqual(checks["restore"]["observed"]["checkpoint_id"], str(UUID(int=93)))
        self.assertEqual(checks["guest_tcp"]["status"], "skipped")
        self.assertEqual(checks["cleanup"]["observed"], "Off")

    def test_failed_guest_connectivity_is_reported_and_vm_is_stopped(self) -> None:
        class UnreachableGuest(SimBackend):
            def guest_connected(self, timeout: float) -> bool:
                return False

        report = run_suite(UnreachableGuest(), SIM_CHECKPOINT_ID, timeout=0.1)

        checks = {item["name"]: item for item in report["checks"]}
        self.assertFalse(report["ok"])
        self.assertEqual(checks["restore"]["status"], "passed")
        self.assertEqual(checks["guest_tcp"]["error"], "guest_tcp_unreachable")
        self.assertFalse(checks["guest_tcp"]["observed"])
        self.assertEqual(checks["cleanup"]["status"], "passed")
        self.assertEqual(checks["cleanup"]["observed"], "Off")

    def test_late_running_state_is_reported_but_cannot_pass_the_start_check(self) -> None:
        now = 0.0

        class SlowObservation(SimBackend):
            def state(self, timeout: float) -> str:
                nonlocal now
                state = super().state(timeout)
                if state == "Running" and now == 0.0:
                    now += timeout + 1
                return state

        with patch("hyperv_harness.regression.time.monotonic", side_effect=lambda: now):
            report = run_suite(SlowObservation(), SIM_CHECKPOINT_ID, timeout=2.0)

        checks = {item["name"]: item for item in report["checks"]}
        self.assertFalse(report["ok"])
        self.assertEqual(checks["start"]["error"], "vm_not_running")
        self.assertEqual(checks["start"]["observed"], "Running")
        self.assertEqual(checks["stop"]["status"], "skipped")
        self.assertEqual(checks["cleanup"]["observed"], "Off")

    def test_opt_in_startup_tcp_check_runs_before_the_first_stop(self) -> None:
        class StartupProbe(SimBackend):
            probed_before_stop = False
            stopped = False

            def guest_connected(self, timeout: float) -> bool:
                if not self.stopped:
                    self.probed_before_stop = True
                return super().guest_connected(timeout)

            def stop(self, timeout: float) -> None:
                if not self.stopped and not self.probed_before_stop:
                    raise AssertionError("first stop ran before the startup TCP probe")
                self.stopped = True
                super().stop(timeout)

        report = run_suite(StartupProbe(), SIM_CHECKPOINT_ID, wait_for_startup_tcp=True)

        self.assertTrue(report["ok"], report)
        self.assertEqual(report["checks"][1]["expected"], {"state": "Running", "connected": True})
