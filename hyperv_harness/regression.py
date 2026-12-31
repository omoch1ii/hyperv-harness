"""Run normal VM lifecycle checks against a Hyper-V regression VM."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol, TypeVar
from uuid import UUID

SIM_VM_ID = UUID(int=1)
SIM_CHECKPOINT_ID = UUID(int=2)
BOOTABLE_STATES = {"Off", "Saved", "Running"}
UNCERTAIN_MUTATION_ERRORS = {
    "hyperv_command_timed_out", "hyperv_command_failed", "invalid_hyperv_response",
}
T = TypeVar("T")


class RegressionError(RuntimeError):
    def __init__(self, code: str, observed: Any = None) -> None:
        super().__init__(code)
        self.observed = observed


@dataclass(frozen=True)
class CheckpointObservation:
    state: str
    checkpoint_id: str | None


class RegressionBackend(Protocol):
    name: str
    vm_id: UUID

    def preflight(self, timeout: float) -> CheckpointObservation: ...
    def state(self, timeout: float) -> str: ...
    def start(self, timeout: float) -> None: ...
    def stop(self, timeout: float) -> None: ...
    def restore(self, timeout: float) -> None: ...
    def restored_checkpoint(self, timeout: float) -> CheckpointObservation: ...
    def guest_connected(self, timeout: float) -> bool: ...


class SimBackend:
    name = "sim"
    vm_id = SIM_VM_ID

    def __init__(self) -> None:
        self._state = "Off"
        self._restored: str | None = None

    def preflight(self, timeout: float) -> CheckpointObservation:
        return CheckpointObservation(self._state, str(SIM_CHECKPOINT_ID))

    def state(self, timeout: float) -> str:
        return self._state

    def start(self, timeout: float) -> None:
        if self._state not in {"Off", "Saved"}:
            raise RegressionError("vm_not_stopped", self._state)
        self._state = "Running"

    def stop(self, timeout: float) -> None:
        if self._state != "Running":
            raise RegressionError("vm_not_running", self._state)
        self._state = "Off"

    def restore(self, timeout: float) -> None:
        if self._state != "Off":
            raise RegressionError("restore_requires_stopped_vm", self._state)
        self._restored = str(SIM_CHECKPOINT_ID)

    def restored_checkpoint(self, timeout: float) -> CheckpointObservation:
        return CheckpointObservation(self._state, self._restored)

    def guest_connected(self, timeout: float) -> bool:
        return self._state == "Running"


class HyperVBackend:
    name = "hyperv"

    def __init__(
        self, powershell: str, computer_name: str, vm_id: UUID,
        checkpoint_id: UUID, guest_ip: str, guest_port: int,
    ) -> None:
        self.vm_id = vm_id
        self._checkpoint_id = str(checkpoint_id)
        self._guest_endpoint = guest_ip, guest_port
        self._command = [
            powershell, "-NoLogo", "-NoProfile", "-NonInteractive",
            "-File", str(Path(__file__).with_name("hyperv_regression.ps1").resolve()),
            "-ComputerName", computer_name,
            "-VmId", str(vm_id),
            "-CheckpointId", self._checkpoint_id,
        ]

    def _invoke(self, operation: str, timeout: float) -> dict[str, Any]:
        try:
            result = subprocess.run(
                [*self._command, "-Operation", operation],
                stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=timeout,
                encoding="utf-8-sig", errors="replace",
            )
        except subprocess.TimeoutExpired as error:
            raise RegressionError("hyperv_command_timed_out", {"operation": operation}) from error
        except subprocess.CalledProcessError as error:
            raise RegressionError("hyperv_command_failed", {
                "operation": operation, "detail": (error.stderr or "").strip()[:1024],
            }) from error
        except OSError as error:
            raise RegressionError("powershell_unavailable") from error
        try:
            data = json.loads(result.stdout)
        except ValueError as error:
            raise RegressionError("invalid_hyperv_response", {"operation": operation}) from error
        if not isinstance(data, dict):
            raise RegressionError("invalid_hyperv_response", {"operation": operation})
        if operation in {"start", "restore"} and data.get("refused") is True:
            raise RegressionError("vm_operation_refused", {"operation": operation, "state": data.get("state")})
        return data

    def _checkpoint_observation(self, operation: str, timeout: float) -> CheckpointObservation:
        data = self._invoke(operation, timeout)
        state, checkpoint_id = data.get("state"), data.get("checkpoint_id")
        if not isinstance(state, str) or not (checkpoint_id is None or isinstance(checkpoint_id, str)):
            raise RegressionError("invalid_hyperv_response", {"operation": operation})
        return CheckpointObservation(state, checkpoint_id)

    def preflight(self, timeout: float) -> CheckpointObservation:
        return self._checkpoint_observation("preflight", timeout)

    def state(self, timeout: float) -> str:
        state = self._invoke("state", timeout).get("state")
        if not isinstance(state, str):
            raise RegressionError("invalid_hyperv_response", {"operation": "state"})
        return state

    def _change_state(self, operation: str, timeout: float) -> None:
        if self._invoke(operation, timeout).get("completed") is not True:
            raise RegressionError("invalid_hyperv_response", {"operation": operation})

    def start(self, timeout: float) -> None:
        self._change_state("start", timeout)

    def stop(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RegressionError("guest_shutdown_integration_not_ready")
            result = self._invoke("stop", remaining)
            if result.get("completed") is True:
                return
            if result.get("waiting_for") != "shutdown_integration":
                raise RegressionError("invalid_hyperv_response", {"operation": "stop"})
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))

    def restore(self, timeout: float) -> None:
        result = self._invoke("restore", timeout)
        if not isinstance(result.get("checkpoint_id"), str):
            raise RegressionError("invalid_hyperv_response", {"operation": "restore"})
        if result.get("checkpoint_id") != self._checkpoint_id:
            raise RegressionError("unexpected_restore_receipt", {
                "checkpoint_id": result.get("checkpoint_id"),
            })

    def restored_checkpoint(self, timeout: float) -> CheckpointObservation:
        return self._checkpoint_observation("restored", timeout)

    def guest_connected(self, timeout: float) -> bool:
        if not math.isfinite(timeout) or timeout <= 0:
            return False
        try:
            with socket.create_connection(self._guest_endpoint, timeout=min(timeout, 1.0)):
                return True
        except OSError:
            return False


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RegressionError("step_timed_out")
    return remaining


def _wait_for(
    deadline: float,
    read: Callable[[float], T],
    matches: Callable[[T], bool],
    error_code: str,
) -> T:
    observed: Any = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if isinstance(observed, CheckpointObservation):
                observed = asdict(observed)
            raise RegressionError(error_code, observed)
        observed = read(remaining)
        if matches(observed) and time.monotonic() <= deadline:
            return observed
        time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))


@dataclass
class _Lifecycle:
    """Track which VM changes this run owns, including operations with lost replies."""

    backend: RegressionBackend
    expected_checkpoint: str
    wait_for_startup_tcp: bool
    owns_state: bool = False
    reconciliation: dict[str, Any] | None = None

    def preflight(self, deadline: float) -> dict[str, Any]:
        observation = self.backend.preflight(_remaining(deadline))
        if observation.state != "Off" or observation.checkpoint_id != self.expected_checkpoint:
            raise RegressionError("preflight_expectation_not_met", asdict(observation))
        return asdict(observation)

    def mutate(
        self, name: str, action: Callable[[float], None], before: CheckpointObservation, deadline: float
    ) -> None:
        remaining = _remaining(deadline)
        try:
            action(remaining)
        except RegressionError as error:
            if str(error) in UNCERTAIN_MUTATION_ERRORS:
                self.reconciliation = {"operation": name, "before": asdict(before), "observed": None}
            raise
        self.owns_state = True

    def start(self, deadline: float, before: str) -> str:
        if before not in {"Off", "Saved"}:
            raise RegressionError("vm_not_stopped", before)
        self.mutate("start", self.backend.start, CheckpointObservation(before, None), deadline)
        return _wait_for(deadline, self.backend.state, lambda s: s == "Running", "vm_not_running")

    def wait_for_tcp(self, deadline: float, error_code: str) -> bool:
        return _wait_for(deadline, self.backend.guest_connected, lambda value: value is True, error_code)

    def start_check(self, deadline: float) -> str | dict[str, Any]:
        state = self.start(deadline, self.backend.state(_remaining(deadline)))
        if not self.wait_for_startup_tcp:
            return state
        connected = self.wait_for_tcp(deadline, "startup_tcp_unreachable")
        return {"state": state, "connected": connected}

    def stop(self, deadline: float) -> str:
        self.backend.stop(_remaining(deadline))
        state = _wait_for(deadline, self.backend.state, lambda s: s == "Off", "vm_not_stopped")
        self.owns_state = False
        return state

    def checkpoint_ready(self, observation: CheckpointObservation) -> bool:
        return observation.checkpoint_id == self.expected_checkpoint and observation.state in BOOTABLE_STATES

    def restore(self, deadline: float) -> dict[str, Any]:
        before = self.backend.restored_checkpoint(_remaining(deadline))
        if before.state != "Off":
            raise RegressionError("restore_requires_stopped_vm", asdict(before))
        self.mutate("restore", self.backend.restore, before, deadline)
        observed = _wait_for(
            deadline,
            self.backend.restored_checkpoint,
            self.checkpoint_ready,
            "checkpoint_not_observed",
        )
        return asdict(observed)

    def guest_tcp(self, deadline: float) -> dict[str, Any]:
        state = self.backend.state(_remaining(deadline))
        if state in {"Off", "Saved"}:
            self.start(deadline, state)
        _wait_for(deadline, self.backend.state, lambda s: s == "Running", "vm_not_running")
        connected = self.wait_for_tcp(deadline, "guest_tcp_unreachable")
        state = self.backend.state(_remaining(deadline))
        if state != "Running":
            raise RegressionError("vm_not_running", state)
        return {"state": state, "connected": connected}

    def reconcile(self, deadline: float, result: dict[str, Any]) -> str:
        starting = result["operation"] == "start"

        def observe(remaining: float) -> CheckpointObservation:
            if starting:
                observed = CheckpointObservation(self.backend.state(remaining), None)
            else:
                observed = self.backend.restored_checkpoint(remaining)
            result["observed"] = asdict(observed)
            return observed

        def matches(observed: CheckpointObservation) -> bool:
            if starting:
                return observed.state == "Running"
            return self.checkpoint_ready(observed)

        try:
            # An already-active checkpoint cannot demonstrate that another restore ran.
            if not starting and result["before"]["checkpoint_id"] == self.expected_checkpoint:
                observe(_remaining(deadline))
                raise RegressionError("checkpoint_already_active_before_restore")
            observed = _wait_for(deadline, observe, matches, "operation_effect_not_observed")
        except RegressionError as error:
            result.update(status="unconfirmed", error=str(error))
            raise RegressionError("operation_outcome_unverified", result["observed"]) from error
        result["status"] = "confirmed"
        self.owns_state = True
        return observed.state

    def cleanup(self, deadline: float) -> str:
        if self.reconciliation is not None:
            state = self.reconcile(deadline, self.reconciliation)
        else:
            state = _wait_for(
                deadline, self.backend.state, BOOTABLE_STATES.__contains__, "vm_state_not_settled"
            )
        if state == "Running" and self.owns_state:
            return self.stop(deadline)
        if state != "Off":
            raise RegressionError("vm_not_stopped", state)
        return state


def run_suite(
    backend: RegressionBackend,
    checkpoint_id: UUID,
    *,
    timeout: float = 90.0,
    wait_for_startup_tcp: bool = False,
) -> dict[str, Any]:
    """Apply the same expected observations to the simulated and live backends."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be finite and positive")
    expected_checkpoint = str(checkpoint_id)
    checks: list[dict[str, Any]] = []
    lifecycle = _Lifecycle(backend, expected_checkpoint, wait_for_startup_tcp)

    def check(name: str, expected: Any, operation: Callable[[float], Any]) -> bool:
        entry: dict[str, Any] = {"name": name, "expected": expected}
        checks.append(entry)
        try:
            entry["observed"] = operation(time.monotonic() + timeout)
        except RegressionError as error:
            entry.update(status="failed", error=str(error), observed=error.observed)
            return False
        entry["status"] = "passed"
        return True

    ready = check(
        "preflight", {"state": "Off", "checkpoint_id": expected_checkpoint}, lifecycle.preflight
    )
    proceed = ready
    expected_start = {"state": "Running", "connected": True} if wait_for_startup_tcp else "Running"
    steps: list[tuple[str, Any, Callable[[float], Any]]] = [
        ("start", expected_start, lifecycle.start_check),
        ("stop", "Off", lifecycle.stop),
        (
            "restore",
            {"checkpoint_id": expected_checkpoint, "state": sorted(BOOTABLE_STATES)},
            lifecycle.restore,
        ),
        ("guest_tcp", {"state": "Running", "connected": True}, lifecycle.guest_tcp),
    ]
    try:
        for name, expected, operation in steps:
            if proceed:
                proceed = check(name, expected, operation)
            else:
                checks.append({"name": name, "expected": expected, "status": "skipped"})
    finally:
        if ready:
            check("cleanup", "Off", lifecycle.cleanup)
            if lifecycle.reconciliation is not None:
                checks[-1]["reconciliation"] = lifecycle.reconciliation
        else:
            checks.append({"name": "cleanup", "expected": "Off", "status": "skipped"})
    return {
        "ok": all(item["status"] == "passed" for item in checks),
        "backend": backend.name,
        "vm_id": str(backend.vm_id),
        "checkpoint_id": expected_checkpoint,
        "checks": checks,
    }


def _computer_name(value: str) -> str:
    if re.fullmatch(r"\.|[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", value):
        return value
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected one Hyper-V computer name or IP address") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("sim", "hyperv"), default="sim")
    parser.add_argument("--timeout", type=float, default=90.0, help="seconds per check")
    parser.add_argument(
        "--wait-for-startup-tcp", action="store_true",
        help="wait for the guest TCP service before the first shutdown",
    )
    parser.add_argument("--computer-name", type=_computer_name, help="Hyper-V host, defaults to localhost")
    parser.add_argument("--vm-id", type=UUID, help="regression VM GUID")
    parser.add_argument("--checkpoint-id", type=UUID, help="checkpoint GUID of that VM")
    parser.add_argument("--guest-ip", type=ipaddress.ip_address, help="guest IP reachable from this machine")
    parser.add_argument("--guest-port", type=int, help="guest TCP service port")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    live_args = (args.vm_id, args.checkpoint_id, args.guest_ip, args.guest_port)
    backend: RegressionBackend
    if args.backend == "sim":
        if args.computer_name is not None or any(value is not None for value in live_args):
            parser.error("VM and guest connection options require --backend hyperv")
        backend, checkpoint_id = SimBackend(), SIM_CHECKPOINT_ID
    else:
        if any(value is None for value in live_args):
            parser.error("--backend hyperv requires --vm-id, --checkpoint-id, --guest-ip and --guest-port")
        if args.vm_id.int == 0 or args.checkpoint_id.int == 0:
            parser.error("VM and checkpoint IDs must be nonzero GUIDs")
        if args.guest_ip.is_unspecified or args.guest_ip.is_multicast:
            parser.error("--guest-ip must identify one guest")
        if not 1 <= args.guest_port <= 65535:
            parser.error("--guest-port must be between 1 and 65535")
        powershell = shutil.which("powershell.exe") if sys.platform == "win32" else None
        if not powershell:
            parser.error("--backend hyperv requires Windows PowerShell with the Hyper-V module")
        checkpoint_id = args.checkpoint_id
        backend = HyperVBackend(
            powershell, args.computer_name or "localhost", args.vm_id, checkpoint_id,
            str(args.guest_ip), args.guest_port,
        )
    report = run_suite(
        backend, checkpoint_id, timeout=args.timeout, wait_for_startup_tcp=args.wait_for_startup_tcp
    )
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
