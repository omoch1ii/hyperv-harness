from __future__ import annotations

import base64
import glob
import io
import json
import math
import os
import re
import secrets
import selectors
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

from . import config
from .sensitivity import (
    PAGEHEAP_EXES,
    PS_SENSITIVITY_QUERY,
    VERIFIER_DRIVERS,
    assess,
    parse_sensitivity_query,
    ps_sensitivity_apply,
)
from .util import ensure_dir, file_sha256, iso, now_utc

CONTAINER_SMOKE_IMAGES = ("nanoserver", "servercore")
PROBE_TARGETS = ("l2", "l2-vtpm", "l2-win", "container:nanoserver", "container:servercore")
PROBE_KINDS = ("cmd", "script", "c_exec", "c_kmod")
PROBE_LANGS = ("sh", "py", "ps1", "cmd", "bat")
_ENSURE_ACTIONS = ("checkpoint", "mok", "secureboot-on", "secureboot-off")
_ALLOWED_CFLAG_EXACT = frozenset({
    "-O0", "-O1", "-O2", "-O3", "-g", "-Wall", "-Wextra",
    "-pthread", "-lpthread", "-lm", "-lrt", "-ldl",
    "-std=c11", "-std=gnu11", "-std=c99", "-std=gnu99",
})
_ALLOWED_CFLAG_DEFINE_RE = re.compile(r"^-D[A-Za-z_][A-Za-z0-9_]*(=[A-Za-z0-9_.-]+)?$")


def validate_probe_file_name(value: Any) -> str:
    name = str(value or "").strip().replace("\\", "/")
    path = PurePosixPath(name)
    if not path.parts or path.is_absolute() or ".." in path.parts or ":" in name or "\x00" in name:
        raise ValueError(f"invalid staged file name: {name!r}")
    return name


def validate_probe_cflags(cflags: list[str] | None) -> list[str]:
    out: list[str] = []
    for raw in cflags or []:
        tok = str(raw).strip()
        if not tok:
            continue
        if tok in _ALLOWED_CFLAG_EXACT or _ALLOWED_CFLAG_DEFINE_RE.match(tok):
            out.append(tok)
        else:
            raise ValueError(f"disallowed cflag: {tok!r}")
    return out


class BackendError(RuntimeError):
    pass


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _container_smoke_tag(image: str) -> str:
    if image not in CONTAINER_SMOKE_IMAGES:
        raise ValueError("container smoke image must be nanoserver or servercore")
    return f"mcr.microsoft.com/windows/{image}:ltsc2025"


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def tr(s: str, n: int = 500) -> str:
    s = str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def ps_encoded_command(script: str) -> str:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoProfile -NonInteractive -EncodedCommand {enc}"


def l1_vm_name() -> str:
    return os.environ.get("HVLAB_L1_VM_NAME") or "HVLab-L1"


def batch_idle_timeouts(campaign: dict[str, Any]) -> tuple[float, float]:
    """Idle watchdog limits for one L2 batch: (setup_idle_s, case_idle_s).

    No stdout arrives until module setup finishes (insmod plus the host
    handshake), so before the first output the limit must cover
    setup_timeout_s. Once results flow, a wedge shows up as silence
    between results; keeping the setup-sized limit there made every
    wedge cost ~58s of waiting (measured 2026-12-29: ~55s gap per
    wedge, normal cases ~37ms). The case-phase limit only has to stay
    above the L2 runner's own per-case timeout path, which emits a
    timed_out result after per_case_timeout_s plus kill wait (1s) and
    dmesg collection (up to ~2s), so per_case + 7 (10s at the default
    3s) leaves margin without racing it. Campaigns may override with
    idle_timeout_s; values below per_case + 5 are clamped so the L2
    timed_out result still wins.
    """
    per_case = float(campaign.get("per_case_timeout_s", 3))
    setup_timeout_s = float(campaign.get("setup_timeout_s", 30))
    setup_idle = max(30.0, setup_timeout_s + per_case + 25.0)
    override = campaign.get("idle_timeout_s")
    case_idle = float(override) if override else per_case + 7.0
    case_idle = max(case_idle, per_case + 5.0)
    return setup_idle, case_idle


class BaseBackend:
    vm_name: str = "HVLab-L2"
    l2_host: str = "hvlab-l2"
    _l2_session: Any = None
    _l1_ps_session: Any = None
    _l1_cursors: dict[str, int] | None = None
    _vmwp_cache: dict[str, str] | None = None
    _last_l1_collect_iso: str | None = None
    _session_stats: dict[str, int] | None = None
    _session_active: bool = False
    _session_job_id: str | None = None
    _session_campaign: dict[str, Any] | None = None

    def __init__(self, guest: str | None = None) -> None:
        self.guest = config.get_guest(guest)
        self.vm_name = str(self.guest["vm_name"])
        self.l2_host = str(self.guest["ssh_host"])
        self._l2_session = None
        self._l1_ps_session = None
        self._l1_cursors = None
        self._vmwp_cache = None
        self._last_l1_collect_iso = None
        self._l1_cdb_lock = threading.Lock()
        self._session_active = False
        self._session_job_id = None
        self._session_campaign = None
        self._session_stats = {
            "l2_session_starts": 0,
            "l2_session_reuses": 0,
            "l1_ps_reuses": 0,
            "l1_fast_collect_hits": 0,
            "l1_full_collect_calls": 0,
        }

    def open_session(self, job_id: str, campaign: dict[str, Any]) -> None:
        self._session_active = True
        self._session_job_id = job_id
        self._session_campaign = campaign

    def close_session(self) -> None:
        self._session_active = False
        self._session_job_id = None
        self._session_campaign = None

    def session_stats(self) -> dict[str, int]:
        st = getattr(self, "_session_stats", None)
        return dict(st) if isinstance(st, dict) else {}

    def collect_fast(
        self,
        since: str | None = None,
        last_collect: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.collect(since=since, include_l2=False, include_threads=False)

    def collect_etw(self, since: str | None = None) -> dict[str, int]:
        """Opt-in lightweight Hyper-V ETW/WPP event-ID histogram for a batch."""
        return {}

    def preflight(self) -> dict[str, Any]:
        raise NotImplementedError

    def lab_status(self) -> dict[str, Any]:
        raise NotImplementedError

    def kd_status(self) -> dict[str, Any]:
        raise NotImplementedError

    def containers_status(self) -> dict[str, Any]:
        raise NotImplementedError

    def containers_smoke(self, image: str = "nanoserver") -> dict[str, Any]:
        raise NotImplementedError

    def live_dump(self, process: str = "vmwp", out_dir: Path | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def ttd_status(self) -> dict[str, Any]:
        raise NotImplementedError

    def ttd_capture(
        self, process: str = "vmwp", duration_s: int = 10, out_dir: Path | None = None
    ) -> dict[str, Any]:
        raise NotImplementedError

    def ensure(self, action: str, name: str | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def sensitivity_state(self) -> dict[str, Any]:
        return {"profile": "unknown", "pageheap": {"on": False}, "verifier": {"on": False}}

    def ensure_sensitivity(
        self,
        profile: str,
        allow_reboot: bool = False,
        actual_state: dict[str, Any] | None = None,
        *,
        plugin: str | dict[str, Any] | None = None,
        verifier_drivers: list[str] | tuple[str, ...] | None = None,
        pageheap_exes: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        """Match check only by default; toggle+reboot needs the flag."""
        actual = (
            actual_state
            if isinstance(actual_state, dict)
            and actual_state.get("profile") not in (None, "", "unknown")
            else self.sensitivity_state()
        )
        verdict = assess(
            profile, actual, plugin=plugin,
            verifier_drivers=verifier_drivers, pageheap_exes=pageheap_exes,
        )
        return {
            "ok": bool(verdict["match"]),
            "resource": f"sensitivity-{profile}",
            "changed": False,
            "actual_state": actual,
            **verdict,
            "ts": iso(),
        }

    def checkpoint(self, action: str, name: str) -> dict[str, Any]:
        raise NotImplementedError

    def collect(
        self,
        since: str | None = None,
        case_dir: Path | None = None,
        copy_dumps: bool = False,
        include_l2: bool = True,
        include_threads: bool = True,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def iter_execute_batch(
        self,
        job_id: str,
        campaign: dict[str, Any],
        cases: list[dict[str, Any]],
        batch_idx: int,
    ) -> Iterator[dict[str, Any]]:
        raise NotImplementedError

    def recover(
        self, reason: str = "wedge", checkpoint: str | None = None,
        *, allow_host_wide_recovery: bool | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def post_restore_gate(self) -> dict[str, Any]:
        """Post-restore health gate: SSH, time sync and workdir/runner checks."""
        pre = self.preflight()
        return {
            "ok": bool(pre.get("ok")),
            "checks": pre.get("checks") or [],
            "error": pre.get("error"),
            "ts": iso(),
        }

    def checkpoint_prune(
        self, max_snapshots: int = 3, max_avhdx_gb: float = 20.0
    ) -> dict[str, Any]:
        return {"ok": True, "removed": [], "changed": False, "ts": iso()}

    def checkpoint_delete(self, names: list[str]) -> dict[str, Any]:
        return {"ok": True, "removed": [], "ts": iso()}

    def reap_orphan_containers(
        self, label_prefix: str = "hvlab-", ttl_s: int = 3600, dry_run: bool = False
    ) -> dict[str, Any]:
        return {"ok": True, "removed": [], "removed_count": 0, "dry_run": dry_run, "ts": iso()}

    def l1_storage_status(self) -> dict[str, Any]:
        return {"ok": True, "free_gb": None, "minidump_bytes": 0,
                "wer_bytes": 0, "avhdx_bytes": 0, "ts": iso()}

    def prune_l1_storage(self, keep_days: float = 7.0, dry_run: bool = False) -> dict[str, Any]:
        return {"ok": True, "removed": [], "freed_bytes": 0, "dry_run": dry_run, "ts": iso()}

    def checkpoint_list(self) -> dict[str, Any]:
        raise NotImplementedError

    def set_lab_mode(
        self, mode: str = "status", kd_transport: str = "net", allow_reboot: bool = False
    ) -> dict[str, Any]:
        raise NotImplementedError

    def capture_screen(
        self, vm_name: str = "HVLab-L1", out_dir: Path | None = None
    ) -> dict[str, Any]:
        raise NotImplementedError

    def run_probe(
        self,
        *,
        target: str,
        kind: str,
        argv: list[str] | None = None,
        lang: str | None = None,
        code: str | None = None,
        files: list[dict[str, Any]] | None = None,
        cflags: list[str] | None = None,
        settle_ms: int = 0,
        timeout_s: float = 30.0,
        probe_id: str | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def run_cdb_on_l1(
        self,
        dump_path: Path | str,
        *,
        symbol_path: str | None = None,
        commands: str = "!analyze -v; lm; ~*k; q",
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        return {
            "ok": False,
            "location": "l1",
            "error": "L1 cdb not supported by this backend",
        }

    def dump_hashes(self, case_dir: Path) -> dict[str, str]:
        out = {}
        d = case_dir / "dumps"
        if d.exists():
            for p in sorted(d.iterdir()):
                if p.is_file():
                    out[p.name] = file_sha256(p)
        return out


# ---------------------------------------------------------------------------
# Simulation backend (tests / dry runs; never touches the lab)
# ---------------------------------------------------------------------------
class SimBackend(BaseBackend):
    def __init__(self, guest: str | None = None) -> None:
        super().__init__(guest=guest)
        self._pending_events: list[dict[str, Any]] = []
        self._pending_signal: str | None = None
        # Simulated actual sensitivity; tests set HVLAB_SIM_SENSITIVITY
        # to none|pageheap|verifier|both. Persisted across backend
        # instances via a state file so detached runners and repro
        # jobs observe toggles like the real lab.
        self._sensitivity = os.environ.get("HVLAB_SIM_SENSITIVITY", "").strip().lower()
        if self._sensitivity not in ("none", "pageheap", "verifier", "both"):
            self._sensitivity = self._load_sim_sensitivity()

    def _sim_sensitivity_path(self) -> Path:
        return config.state_dir() / "sim_sensitivity.txt"

    def _load_sim_sensitivity(self) -> str:
        try:
            val = self._sim_sensitivity_path().read_text(encoding="utf-8").strip()
        except OSError:
            return "none"
        return val if val in ("none", "pageheap", "verifier", "both") else "none"

    def sensitivity_state(self) -> dict[str, Any]:
        profile = self._sensitivity
        ph_on = profile in ("pageheap", "both")
        vf_on = profile in ("verifier", "both")
        return {
            "profile": profile,
            "pageheap": {
                "on": ph_on, "exe": "vmwp.exe",
                "targets": {exe: {"on": ph_on} for exe in PAGEHEAP_EXES},
            },
            "verifier": {
                "on": vf_on,
                "drivers": (
                    sorted(set(VERIFIER_DRIVERS) | {"vmbkmclr.sys", "netvsc.sys", "storvsc.sys"})
                    if vf_on else []
                ),
            },
            "backend": "sim",
        }

    def ensure_sensitivity(
        self,
        profile: str,
        allow_reboot: bool = False,
        actual_state: dict[str, Any] | None = None,
        *,
        plugin: str | dict[str, Any] | None = None,
        verifier_drivers: list[str] | tuple[str, ...] | None = None,
        pageheap_exes: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        actual = (
            actual_state
            if isinstance(actual_state, dict)
            and actual_state.get("profile") not in (None, "", "unknown")
            else self.sensitivity_state()
        )
        verdict = assess(
            profile, actual, plugin=plugin,
            verifier_drivers=verifier_drivers, pageheap_exes=pageheap_exes,
        )
        if verdict["match"]:
            return {"ok": True, "resource": f"sensitivity-{profile}",
                    "changed": False, "actual_state": actual, **verdict, "ts": iso()}
        if not allow_reboot:
            return {"ok": False, "resource": f"sensitivity-{profile}",
                    "changed": False, "actual_state": actual, **verdict, "ts": iso()}
        pre_cp = None
        if verdict.get("needs_reboot"):
            # Phase B-3: verifier changes require an L0 checkpoint first.
            pre_cp = {
                "ok": True, "action": "save", "vm_name": l1_vm_name(),
                "name": "hvlab-pre-verifier", "backend": "sim", "ts": iso(),
            }
            if os.environ.get("HVLAB_SIM_VERIFIER_TIMEOUT") == "1":
                rb = {"ok": True, "action": "restore", "vm_name": l1_vm_name(),
                      "name": "hvlab-pre-verifier", "backend": "sim", "ts": iso()}
                return {"ok": False, "resource": f"sensitivity-{profile}",
                        "changed": True, "rolled_back": True, "rollback": rb,
                        "pre_verifier_checkpoint": pre_cp,
                        "error": "simulated L1 verifier timeout; rolled back from L0 checkpoint",
                        "actual_state": actual, **verdict, "ts": iso()}
        self._sensitivity = profile
        try:
            ensure_dir(config.state_dir())
            self._sim_sensitivity_path().write_text(profile + "\n", encoding="utf-8")
        except OSError:
            pass
        out = {"ok": True, "resource": f"sensitivity-{profile}", "changed": True,
               "actual_state": self.sensitivity_state(),
               **assess(profile, self.sensitivity_state()), "ts": iso()}
        if pre_cp is not None:
            out["pre_verifier_checkpoint"] = pre_cp
        return out

    def preflight(self) -> dict[str, Any]:
        fail = os.environ.get("HVLAB_SIM_PREFLIGHT_FAIL", "")
        sb_check_name = "secureboot_on" if self.guest.get("expect_secureboot") == "on" else "secureboot_off"
        checks = [
            {"name": "ssh_l1", "ok": not fail},
            {"name": "vmms_running", "ok": not fail},
            {"name": "vm_running", "ok": not fail},
            {"name": "ssh_l2", "ok": not fail},
            {"name": sb_check_name, "ok": not fail},
            {"name": "time_sync", "ok": not fail},
        ]
        if self.guest.get("expect_vtpm"):
            checks.append({"name": "vtpm_present", "ok": not fail})
        return {
            "ok": not bool(fail),
            "backend": "sim",
            "guest": self.guest["id"],
            "checks": checks,
            "details": {
                "l1": {
                    "build": "26100.34034",
                    "build_lab_ex": "26100.34029.amd64fre.lt_release_svc_prod1.261204-2004",
                    "vm_name": self.vm_name,
                    "vm_state": "Running",
                    "kernel_debug": {"enabled": True, "type": "NET"},
                    "containers": {"installed": True, "docker_running": True},
                    "pagefile_mb": 14336,
                    "data_disk_free_gb": 180.0,
                    "tools": {"ttd": True, "procdump": True, "livekd": True, "docker": True},
                },
                "sensitivity": self.sensitivity_state(),
            },
            "error": f"simulated failure: {fail}" if fail else None,
            "ts": iso(),
        }

    def lab_status(self) -> dict[str, Any]:
        port, key = config.kdnet_settings()
        return {
            "ok": True,
            "backend": "sim",
            "host": {
                "build": "26100.34034",
                "build_lab_ex": "26100.34029.amd64fre.lt_release_svc_prod1.261204-2004",
                "ram_gb": 18.0,
                "cpus": 6,
                "disk_c_free_gb": 31.0,
                "disk_d_free_gb": 180.0,
                "pagefile_mb": 14336,
                "kernel_debug": {"enabled": True, "type": "NET", "port": port, "key": key},
                "containers": {"installed": True, "docker_running": True, "images": [
                    "mcr.microsoft.com/windows/nanoserver:ltsc2025",
                    "mcr.microsoft.com/windows/servercore:ltsc2025",
                ]},
                "sensitivity": self.sensitivity_state(),
            },
            "vms": [
                {"name": g["vm_name"], "guest_id": g["id"], "state": "Running",
                 "tpm_enabled": bool(g["expect_vtpm"]),
                 "secureboot": "On" if g["expect_secureboot"] == "on" else "Off"}
                for g in config.GUESTS.values()
            ],
            "ts": iso(),
        }

    def kd_status(self) -> dict[str, Any]:
        port, key = config.kdnet_settings()
        return {
            "ok": True,
            "backend": "sim",
            "debug_enabled": True,
            "debug_type": "NET",
            "debugger_present": True,
            "port": port,
            "connect_cmd": f'WinDbgX -k net:port={port},key={key} -y "{config.symbol_path()}"',
            "ts": iso(),
        }

    def containers_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "backend": "sim",
            "installed": True,
            "docker_running": True,
            "images": [
                "mcr.microsoft.com/windows/nanoserver:ltsc2025",
                "mcr.microsoft.com/windows/servercore:ltsc2025",
            ],
            "ts": iso(),
        }

    def containers_smoke(self, image: str = "nanoserver") -> dict[str, Any]:
        return {
            "ok": True,
            "backend": "sim",
            "image": _container_smoke_tag(image),
            "isolation": "hyperv",
            "output": "Microsoft Windows [Version 10.0.26100.34034]",
            "rc": 0,
            "ts": iso(),
        }

    def live_dump(self, process: str = "vmwp", out_dir: Path | None = None) -> dict[str, Any]:
        name = f"{process}-sim.dmp"
        res: dict[str, Any] = {
            "ok": True,
            "backend": "sim",
            "process": process,
            "remote_path": f"C:\\CrashDumps\\{name}",
            "size": 1024,
            "ts": iso(),
        }
        if out_dir is not None:
            ensure_dir(out_dir)
            dest = Path(out_dir) / name
            dest.write_bytes(b"SIM_DUMP")
            res["local_path"] = str(dest)
            res["sha256"] = file_sha256(dest)
        return res

    def ttd_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "backend": "sim",
            "installed": True,
            "path": r"C:\Tools\TTD\TTD.exe",
            "trace_count": 0,
            "ts": iso(),
        }

    def ttd_capture(
        self, process: str = "vmwp", duration_s: int = 10, out_dir: Path | None = None
    ) -> dict[str, Any]:
        name = f"{process}01.run"
        res: dict[str, Any] = {
            "ok": True,
            "backend": "sim",
            "process": process,
            "duration_s": duration_s,
            "remote_path": f"C:\\CrashDumps\\ttd-sim\\{name}",
            "size": 2048,
            "ts": iso(),
        }
        if out_dir is not None:
            ensure_dir(out_dir)
            dest = Path(out_dir) / name
            dest.write_bytes(b"SIM_TTD")
            res["local_path"] = str(dest)
            res["sha256"] = file_sha256(dest)
        return res

    def ensure(self, action: str, name: str | None = None) -> dict[str, Any]:
        if action not in _ENSURE_ACTIONS:
            raise BackendError(f"unknown ensure action: {action}")
        if action == "mok":
            return {"ok": True, "resource": "mok", "changed": False, "state": "simulated-enrolled"}
        return {
            "ok": True,
            "resource": action,
            "name": name,
            "changed": False,
            "state": "simulated-ok",
            "ts": iso(),
        }

    def checkpoint(self, action: str, name: str) -> dict[str, Any]:
        return {"ok": True, "action": action, "name": name, "changed": False, "ts": iso()}

    def _maybe_events(self) -> list[dict[str, Any]]:
        events = list(self._pending_events)
        self._pending_events = []
        return events

    def collect(
        self,
        since: str | None = None,
        case_dir: Path | None = None,
        copy_dumps: bool = False,
        include_l2: bool = True,
        include_threads: bool = True,
    ) -> dict[str, Any]:
        events = self._maybe_events()
        data = {
            "ts": iso(),
            "backend": "sim",
            "l1": {
                "vm_state": "Running",
                "vmms_pids": [100],
                "vmwp_pids": [200],
                "events": events,
                "dump_files": [],
                "vmwp_crashed": False,
            },
            "l2": {"ok": True, "ts": iso(), "uptime": "100.0 1.0", "dmesg": []},
        }
        if case_dir is not None:
            ensure_dir(case_dir)
            (case_dir / "l1_events.json").write_text(
                json.dumps(data["l1"], ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return data

    def collect_etw(self, since: str | None = None) -> dict[str, int]:
        raw = os.environ.get("HVLAB_SIM_ETW_IDS", "").strip()
        if not raw:
            return {}
        try:
            if raw.startswith("{"):
                obj = json.loads(raw)
                return {str(k): int(v) for k, v in obj.items()} if isinstance(obj, dict) else {}
            parts = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
            out: dict[str, int] = {}
            for p in parts:
                if "=" in p:
                    k, v = p.split("=", 1)
                    out[k.strip()] = int(v)
                else:
                    out[p] = out.get(p, 0) + 1
            return out
        except Exception:
            return {}

    def iter_execute_batch(
        self,
        job_id: str,
        campaign: dict[str, Any],
        cases: list[dict[str, Any]],
        batch_idx: int,
    ) -> Iterator[dict[str, Any]]:
        delay_ms = int(os.environ.get("HVLAB_SIM_CASE_DELAY_MS", "0") or "0")
        batch_delay_ms = int(os.environ.get("HVLAB_SIM_BATCH_DELAY_MS", "0") or "0")
        if batch_delay_ms:
            time.sleep(batch_delay_ms / 1000.0)
        for case in cases:
            if delay_ms:
                time.sleep(delay_ms / 1000.0)
            params = case.get("params", {}) or {}
            target = str(case.get("target", campaign.get("target", "")))
            forced = params.get("_sim_verdict")
            op_val = params.get("op")
            schema_op_vals = (
                ((campaign.get("_schema") or {}).get("fields") or {})
                .get("op", {})
                .get("values")
            )
            allowed_ops = (
                set(schema_op_vals) | {"sleep", "thread"}
                if isinstance(schema_op_vals, list) and schema_op_vals
                else {
                    "open", "close", "reset", "rescind", "relid", "send",
                    "recv", "gpadl_create", "gpadl_teardown",
                    "gpadl_restore", "sleep", "thread",
                }
            )
            if params.get("_expect_reject") or (
                isinstance(op_val, str) and op_val not in allowed_ops
            ):
                # Negative control: the real module rejects this input
                # (bad uint param / unknown op); mirror that in sim.
                yield {
                    "index": case.get("index"),
                    "case_id": case.get("case_id"),
                    "case_sha256": case.get("case_sha256"),
                    "target": target,
                    "rc": 22,
                    "timed_out": False,
                    "duration_ms": 1,
                    "error": "simulated rejection (negative control)",
                    "status": {},
                    "l2_dmesg": ["hvlab-sim: input rejected"],
                    "l2_dmesg_count": 1,
                    "l2_dmesg_sha256": "",
                    "host_signal": None,
                    "guest_signal": None,
                    "ts": iso(),
                    "sim": True,
                }
                continue
            timed_out = False
            host_signal = None
            guest_signal = None
            rc = 0
            dmesg = ["hvlab-sim: case completed"]
            if forced in ("host_wedge", "host_bugcheck", "vmwp_crash", "guest_crash", "negative", "inconclusive"):
                if forced in ("host_wedge", "host_bugcheck", "vmwp_crash"):
                    host_signal = forced
                elif forced == "guest_crash":
                    guest_signal = "guest_crash"
                    dmesg.append("BUG: simulated guest kernel fault")
                elif forced == "inconclusive":
                    rc = 1
                if forced == "host_wedge":
                    timed_out = True
            elif (
                target == "synthvid"
                and _safe_int(params.get("msg_type", -1), -1) == 0
                and _safe_int(params.get("declared_size", -1), -1) == 8
                and _safe_int(params.get("wire_len", -1), -1) == 16
                and not isinstance(params.get("_ops"), list)
            ):
                timed_out = True
                host_signal = "host_wedge"
                dmesg.append("synthvid_fuzz: timeout waiting for host response (simulated wedge)")
            # Slice 2: ops sequence execution (simulated). Each send /
            # thread op is checked for the wedge shape; last_op_index
            # attributes the signal to the op that produced it.
            op_rcs: list[int] = []
            last_op_index = None
            cleanup_ok = None
            if isinstance(params.get("_ops"), list):
                cleanup_ok = not bool(params.get("_sim_cleanup_fail"))
                for j, op in enumerate(params["_ops"]):
                    last_op_index = j
                    op_rc = 0
                    if isinstance(op, dict) and op.get("op") in ("send", "thread"):
                        op_params = op.get("params") or {}
                        if (
                            target == "synthvid"
                            and _safe_int(op_params.get("msg_type", -1), -1) == 0
                            and _safe_int(op_params.get("declared_size", -1), -1) == 8
                            and _safe_int(op_params.get("wire_len", -1), -1) == 16
                        ) or op_params.get("_sim_verdict") == "host_wedge":
                            timed_out = True
                            host_signal = "host_wedge"
                            op_rc = 124
                            dmesg.append(
                                f"synthvid_fuzz: wedge at op {j} (simulated)"
                            )
                    op_rcs.append(op_rc)
                    if timed_out:
                        break
            if host_signal == "host_wedge":
                self._pending_events.append(
                    {
                        "log": "Microsoft-Windows-Hyper-V-Worker-Admin",
                        "id": 32701,
                        "provider": "Hyper-V-Worker",
                        "level": "Error",
                        "message": "simulated WA_32701 VSP wedge",
                    }
                )
            elif host_signal == "host_bugcheck":
                self._pending_events.append(
                    {
                        "log": "System",
                        "id": 1001,
                        "provider": "Microsoft-Windows-WER-SystemErrorReporting",
                        "level": "Error",
                        "message": "The computer has rebooted from a bugcheck. 0x0000000a (simulated)",
                    }
                )
            elif host_signal == "vmwp_crash":
                self._pending_events.append(
                    {
                        "log": "Microsoft-Windows-Hyper-V-Worker-Admin",
                        "id": 32719,
                        "provider": "Hyper-V-Worker",
                        "level": "Error",
                        "message": "simulated vmwp crash",
                    }
                )
            result = {
                "index": case.get("index"),
                "case_id": case.get("case_id"),
                "case_sha256": case.get("case_sha256"),
                "target": target,
                "rc": rc,
                "timed_out": timed_out,
                "duration_ms": 1,
                "error": "simulated trigger timeout" if timed_out else "",
                # Mirror module status keys changing with the sent
                # params so the sensitivity probe can observe a
                # response difference in sim as on the real lab.
                "status": {
                    k: v for k, v in params.items()
                    if not k.startswith("_") and isinstance(v, (int, float, str, bool))
                },
                "l2_dmesg": dmesg,
                "l2_dmesg_count": len(dmesg),
                "l2_dmesg_sha256": "",
                "host_signal": host_signal,
                "guest_signal": guest_signal,
                "ts": iso(),
                "sim": True,
            }
            # Phase 0-3 structured protocol feedback mirrors the real modules.
            if target == "hvcall":
                code_val = _safe_int(params.get("code", 1) or 0, 0)
                status_names = {
                    0: "HV_STATUS_SUCCESS", 1: "HV_STATUS_INVALID_HYPERCALL_CODE",
                    2: "HV_STATUS_INVALID_HYPERCALL_INPUT", 3: "HV_STATUS_INVALID_ALIGNMENT",
                    4: "HV_STATUS_INVALID_PARAMETER", 5: "HV_STATUS_ACCESS_DENIED",
                }
                result["hv_status_name"] = status_names.get(code_val & 0xffff, "HV_STATUS_UNKNOWN")
                result["reps_completed"] = _safe_int(params.get("repeats", 1) or 1, 1)
                result["out_hash"] = "sim-" + str((code_val * 2654435761) & 0xFFFFFFFF)
                result["out_nonzero"] = 1 if params.get("in_fill", 0) else 0
            elif target in ("synthvid", "vmbus_core", "vmbus_unbound", "balloon"):
                raw_msg_len = params.get("recv_len", params.get("msg_len", 0))
                raw_reply_type = params.get("msg_type", params.get("reply_msg_type", 0))
                raw_reply_status = params.get("reply_status", 0)
                result["recv_len"] = _safe_int(raw_msg_len, 0)
                result["reply_msg_type"] = _safe_int(raw_reply_type, 0)
                result["reply_status"] = _safe_int(raw_reply_status, 0)
                result["reply_head_hex"] = str(params.get("payload_hex", "") or "")[:128]
            if last_op_index is not None:
                result["last_op_index"] = last_op_index
                result["op_rcs"] = op_rcs
                result["cleanup_ok"] = cleanup_ok
            if host_signal == "host_bugcheck":
                result["bugcheck_code"] = "0x0000000a"
            if host_signal == "vmwp_crash":
                result["vmwp_signature"] = "simulated-vmwp-crash"
            yield result

    def recover(
        self, reason: str = "wedge", checkpoint: str | None = None,
        *, allow_host_wide_recovery: bool | None = None,
    ) -> dict[str, Any]:
        self._pending_events = []
        return {
            "ok": True,
            "backend": "sim",
            "reason": reason,
            "checkpoint": checkpoint,
            "actions": ["simulated vmms restart", "simulated VM restart"],
            "recovered": True,
            "ts": iso(),
        }

    def post_restore_gate(self) -> dict[str, Any]:
        return {
            "ok": True,
            "backend": "sim",
            "checks": [
                {"name": "ssh_l2", "ok": True},
                {"name": "time_sync", "ok": True, "detail": "0.00s"},
                {"name": "workdir_runner", "ok": True},
            ],
            "ts": iso(),
        }

    def checkpoint_prune(
        self, max_snapshots: int = 3, max_avhdx_gb: float = 20.0
    ) -> dict[str, Any]:
        return {"ok": True, "backend": "sim", "removed": [], "changed": False,
                "max_snapshots": max_snapshots, "max_avhdx_gb": max_avhdx_gb, "ts": iso()}

    def checkpoint_delete(self, names: list[str]) -> dict[str, Any]:
        return {"ok": True, "backend": "sim", "removed": list(names), "ts": iso()}

    def reap_orphan_containers(
        self, label_prefix: str = "hvlab-", ttl_s: int = 3600, dry_run: bool = False
    ) -> dict[str, Any]:
        return {"ok": True, "backend": "sim", "removed": [], "removed_count": 0,
                "dry_run": dry_run, "ts": iso()}

    def l1_storage_status(self) -> dict[str, Any]:
        free_gb = float(os.environ.get("HVLAB_SIM_L1_FREE_GB", "180") or 180)
        return {"ok": True, "backend": "sim", "free_gb": free_gb,
                "minidump_bytes": 0, "wer_bytes": 0, "avhdx_bytes": 0, "ts": iso()}

    def prune_l1_storage(self, keep_days: float = 7.0, dry_run: bool = False) -> dict[str, Any]:
        return {"ok": True, "backend": "sim", "removed": [], "freed_bytes": 0,
                "dry_run": dry_run, "ts": iso()}

    def checkpoint_list(self) -> dict[str, Any]:
        return {
            "ok": True,
            "backend": "sim",
            "vm_name": self.vm_name,
            "checkpoints": [
                {"name": "ready-fuzz-20261230", "type": "Standard", "created_at": "2026-12-30T00:00:00Z"},
                {"name": "clean-secureboot-on-mok-20261230", "type": "Standard", "created_at": "2026-12-30T00:00:00Z"},
            ],
            "ts": iso(),
        }

    def set_lab_mode(
        self, mode: str = "status", kd_transport: str = "net", allow_reboot: bool = False
    ) -> dict[str, Any]:
        if mode not in ("status", "fuzz", "clean"):
            raise BackendError(f"unsupported lab mode: {mode}")
        if kd_transport not in ("net", "serial"):
            raise BackendError(f"unsupported kd_transport: {kd_transport}")
        if mode == "status":
            return {
                "ok": True,
                "backend": "sim",
                "mode": "fuzz" if self._sensitivity == "both" else "clean",
                "kd_transport": kd_transport,
                "sensitivity": self.sensitivity_state(),
                "ts": iso(),
            }
        if not allow_reboot:
            return {
                "ok": False,
                "backend": "sim",
                "mode": mode,
                "kd_transport": kd_transport,
                "reboot_required": True,
                "error": "reboot_required: pass allow_reboot=true to apply mode change",
                "ts": iso(),
            }
        new_prof = "both" if mode == "fuzz" else "none"
        self._sensitivity = new_prof
        try:
            self._sim_sensitivity_path().parent.mkdir(parents=True, exist_ok=True)
            self._sim_sensitivity_path().write_text(new_prof + "\n", encoding="utf-8")
        except OSError:
            pass
        return {
            "ok": True,
            "backend": "sim",
            "mode": mode,
            "kd_transport": kd_transport,
            "reboot_required": False,
            "applied": True,
            "sensitivity": self.sensitivity_state(),
            "ts": iso(),
        }

    def run_cdb_on_l1(
        self,
        dump_path: Path | str,
        *,
        symbol_path: str | None = None,
        commands: str = "!analyze -v; lm; ~*k; q",
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        text = f"SIMULATED CDB ({dump_path}): {commands}"
        return {
            "ok": True,
            "backend": "sim",
            "location": "l1",
            "text": text,
            "excerpt": text,
            "remote_dump_path": str(dump_path),
            "ts": iso(),
        }

    def capture_screen(
        self, vm_name: str = "HVLab-L1", out_dir: Path | None = None
    ) -> dict[str, Any]:
        if vm_name not in ("HVLab-L1", "HVLab-L2", "HVLab-L2-vTPM", "HVLab-L2-Win"):
            return {
                "ok": False,
                "backend": "sim",
                "vm_name": vm_name,
                "error": f"unsupported vm_name {vm_name!r}",
            }
        png_bytes = b"\x89PNG\r\n\x1a\nSIMSCREEN"
        res: dict[str, Any] = {
            "ok": True,
            "backend": "sim",
            "vm_name": vm_name,
            "remote_path": f"{os.environ.get('HVLAB_LAB_ROOT') or r'C:\\HyperV-Lab'}\\work\\{vm_name}-screen.png",
            "size": len(png_bytes),
            "ts": iso(),
        }
        if out_dir is not None:
            ensure_dir(out_dir)
            dest = Path(out_dir) / f"{vm_name}-screen.png"
            dest.write_bytes(png_bytes)
            res["local_path"] = str(dest)
            res["sha256"] = file_sha256(dest)
        return res

    def run_probe(
        self,
        *,
        target: str,
        kind: str,
        argv: list[str] | None = None,
        lang: str | None = None,
        code: str | None = None,
        files: list[dict[str, Any]] | None = None,
        cflags: list[str] | None = None,
        settle_ms: int = 0,
        timeout_s: float = 30.0,
        probe_id: str | None = None,
    ) -> dict[str, Any]:
        if target not in PROBE_TARGETS:
            raise BackendError(f"unsupported probe target: {target}")
        if kind not in PROBE_KINDS:
            raise BackendError(f"unsupported probe kind: {kind}")
        safe_cflags = validate_probe_cflags(cflags)
        if kind == "script" and lang:
            if target == "container:nanoserver" and lang == "ps1":
                raise ValueError("container:nanoserver does not include powershell; use lang='cmd' or target='container:servercore'")
            if target == "l2-win" and lang == "sh":
                raise ValueError("lang='sh' is not supported on l2-win; use lang='ps1', 'cmd', 'bat', or 'py'")
        eff_lang = lang
        if kind == "script" and not eff_lang:
            eff_lang = "cmd" if target == "container:nanoserver" else ("ps1" if target in ("l2-win", "container:servercore") else "sh")
        blob = " ".join(argv or []) + "\n" + (code or "")
        for f in files or []:
            c = f.get("content")
            if isinstance(c, str):
                blob += "\n" + c
        sig = os.environ.get("HVLAB_SIM_PROBE_SIGNAL", "").strip().lower()
        if "__SIM_MOK_REJECT__" in blob or (kind == "c_kmod" and target == "l2-vtpm" and "__SIM_ALLOW_KMOD__" not in blob):
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "mok_signature_required",
                "exit_code": 1,
                "duration_ms": 22,
                "stdout": "",
                "stderr": "insmod: ERROR: could not insert module probe.ko: Key was rejected by service\n",
                "dmesg_diff": "[  12.100] Lockdown: insmod: unsigned module loading is restricted; see man kernel_lockdown.7\n",
                "timed_out": False,
            }
        if "__SIM_COMPILE_ERR__" in blob or sig == "compile_error":
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "compile_error",
                "exit_code": 2,
                "duration_ms": 12,
                "stdout": "",
                "stderr": "probe.c:1:1: error: simulated syntax error\n",
                "dmesg_diff": "",
                "timed_out": False,
            }
        if "__SIM_WEDGE__" in blob or sig == "host_wedge":
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "timeout",
                "exit_code": None,
                "duration_ms": int(timeout_s * 1000),
                "stdout": "sim: before wedge\n",
                "stderr": "probe timed out\n",
                "dmesg_diff": "[  10.000] sim: vmbus channel stalled\n",
                "timed_out": True,
                "host_signal": "host_wedge",
            }
        if "__SIM_VMWP_CRASH__" in blob or sig == "vmwp_crash":
            self._pending_events.append({
                "id": 1000,
                "log": "Application",
                "provider": "Application Error",
                "message": "Faulting application name: vmwp.exe, simulated crash",
                "time": iso(),
            })
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "nonzero_exit",
                "exit_code": 139,
                "duration_ms": 45,
                "stdout": "sim: triggered vmwp crash\n",
                "stderr": "",
                "dmesg_diff": "[  11.000] sim: host channel reset\n",
                "timed_out": False,
                "host_signal": "vmwp_crash",
            }
        if "__SIM_BUGCHECK__" in blob or sig == "host_bugcheck":
            self._pending_events.append({
                "id": 1001,
                "log": "System",
                "provider": "Microsoft-Windows-WER-SystemErrorReporting",
                "message": "The computer has rebooted from a bugcheck: 0x0000001e",
                "time": iso(),
            })
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "nonzero_exit",
                "exit_code": 1,
                "duration_ms": 80,
                "stdout": "sim: triggered host bugcheck\n",
                "stderr": "",
                "dmesg_diff": "",
                "timed_out": False,
                "host_signal": "host_bugcheck",
            }
        if "__SIM_TIMEOUT__" in blob or sig == "timeout":
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "timeout",
                "exit_code": None,
                "duration_ms": int(timeout_s * 1000),
                "stdout": "sim: partial output before timeout\n",
                "stderr": "probe timed out\n",
                "dmesg_diff": "",
                "timed_out": True,
            }
        if "__SIM_NONZERO__" in blob or sig == "nonzero_exit":
            return {
                "ok": False,
                "backend": "sim",
                "target": target,
                "kind": kind,
                "status": "nonzero_exit",
                "exit_code": 42,
                "duration_ms": 15,
                "stdout": "sim: failed output\n",
                "stderr": "sim: nonzero exit\n",
                "dmesg_diff": "",
                "timed_out": False,
            }
        summary = f"sim probe ok target={target} kind={kind} id={probe_id or 'sim'}"
        if argv:
            summary += f" argv={json.dumps(argv)}"
        if eff_lang:
            summary += f" lang={eff_lang}"
        if safe_cflags:
            summary += f" cflags={json.dumps(safe_cflags)}"
        if settle_ms:
            summary += f" settle_ms={int(settle_ms)}"
        if code:
            summary += f" code_len={len(code)}"
        return {
            "ok": True,
            "backend": "sim",
            "target": target,
            "kind": kind,
            "status": "ok",
            "exit_code": 0,
            "duration_ms": 18,
            "stdout": summary + "\n",
            "stderr": "",
            "dmesg_diff": "[  12.000] sim: probe clean\n" if target in ("l2", "l2-vtpm") else "",
            "timed_out": False,
        }


# ---------------------------------------------------------------------------
# Real SSH backend (L1 Windows PowerShell + L2 Ubuntu)
# ---------------------------------------------------------------------------
_PS_DIR = Path(__file__).with_name("ps")


def _load_ps(name: str) -> str:
    return (_PS_DIR / f"{name}.ps1").read_text(encoding="utf-8")


def _strip_ps_param_block(script: str) -> str:
    """Remove a (possibly multi-line) param(...) block before prelude injection."""
    return re.sub(r"^\s*param\s*\(.*?\)\s*\r?\n", "", script, count=1, flags=re.S)


def cleanup_stale_mux(max_age_s: float = 300.0) -> int:
    """Remove stale SSH ControlMaster socket files for the current user."""
    removed = 0
    now = time.time()
    pattern = f"/tmp/hvlab-ssh-{os.getuid()}-*"
    for path in glob.glob(pattern):
        try:
            st = os.lstat(path)
            if now - st.st_mtime >= max_age_s:
                os.unlink(path)
                removed += 1
        except OSError:
            pass
    return removed


PS_PREFLIGHT = _load_ps("preflight")
PS_COLLECT = _load_ps("collect")
PS_COLLECT_FAST = _load_ps("collect_fast")
PS_ENSURE_SB = _load_ps("ensure_sb")
PS_ENSURE_CHECKPOINT = _load_ps("ensure_checkpoint")
PS_CHECKPOINT_RESTORE = _load_ps("checkpoint_restore")
PS_RECOVER = _load_ps("recover")

L2_PREFLIGHT = r"""
set +e
echo "TS=$(date -u +%s)"
echo "KERNEL=$(uname -r)"
echo "UPTIME=$(cut -d' ' -f1 /proc/uptime)"
echo "SUDO=$(sudo -n true 2>/dev/null && echo ok || echo fail)"
echo "SB=$(mokutil --sb-state 2>&1 | tr '\n' ' ' | cut -c1-200)"
echo "MODULES=$(test -d /lib/modules/$(uname -r) && echo ok || echo missing)"
echo "TPM=$(ls /dev/tpm* 2>/dev/null | tr '\n' ' ')"
echo "DISK_GB=$(df -Pk /var/lib 2>/dev/null | awk 'NR==2 {printf "%.1f", $4/1024/1024}')"
"""

L2_WIN_PREFLIGHT_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$tpm = Get-Tpm -ErrorAction SilentlyContinue
$sb = $null
try { $sb = Confirm-SecureBootUEFI } catch { $sb = $null }
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$d = Get-PSDrive C -ErrorAction SilentlyContinue
[pscustomobject]@{
  ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  hostname = $env:COMPUTERNAME
  build = if ($cv) { "$($cv.CurrentBuildNumber).$($cv.UBR)" } else { '' }
  secureboot = if ($sb -eq $true) { 'On' } elseif ($sb -eq $false) { 'Off' } else { 'unknown' }
  tpm_present = if ($tpm) { [bool]$tpm.TpmPresent } else { $false }
  tpm_ready = if ($tpm) { [bool]$tpm.TpmReady } else { $false }
  disk_gb = if ($d) { [math]::Round($d.Free / 1GB, 1) } else { -1 }
} | ConvertTo-Json -Compress
"""

L2_COLLECT = r"""
set +e
echo "TS=$(date -u +%s)"
echo "UPTIME=$(cut -d' ' -f1 /proc/uptime)"
echo "DMESG_BEGIN"
sudo -n dmesg 2>/dev/null | tail -n 200
echo "DMESG_END"
"""


class L1PsSession:
    """Persistent SSH PowerShell session on HVLab-L1 using sentinel framing."""

    def __init__(self, base_ssh: list[str], host: str = "hvlab-l1") -> None:
        self._base = list(base_ssh)
        self._host = host
        self._lock = threading.RLock()
        self._proc: subprocess.Popen | None = None
        self._buf = b""
        self._err_buf: list[str] = []
        self._err_thread: threading.Thread | None = None

    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _start(self) -> subprocess.Popen:
        self.close()
        self._buf = b""
        self._err_buf = []
        proc = subprocess.Popen(
            [*self._base, self._host, "powershell -NoProfile -NonInteractive -Command -"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)

        def _drain() -> None:
            assert proc.stderr is not None
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                self._err_buf.append(chunk.decode("utf-8", "replace"))
                while sum(len(x) for x in self._err_buf) > 4096:
                    self._err_buf.pop(0)

        t = threading.Thread(target=_drain, daemon=True)
        t.start()
        self._proc = proc
        self._err_thread = t
        # Force UTF-8 output and silence progress bars for the session lifetime.
        init_cmd = (
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "$ProgressPreference='SilentlyContinue'\n"
        )
        assert proc.stdin is not None
        proc.stdin.write(init_cmd.encode("utf-8"))
        proc.stdin.flush()
        return proc

    def run_script(self, script: str, params: dict[str, str] | None = None, timeout: float = 40.0) -> str:
        with self._lock:
            return self._run_script_locked(script, params=params, timeout=timeout)

    def _run_script_locked(self, script: str, params: dict[str, str] | None = None, timeout: float = 40.0) -> str:
        proc = self._proc if (self._proc is not None and self.alive()) else self._start()
        assert proc.stdin is not None and proc.stdout is not None
        body = script
        if params:
            prelude = "\n".join(
                "$" + k + " = '" + str(v).replace("'", "''") + "'" for k, v in params.items()
            )
            body = prelude + "\n" + _strip_ps_param_block(body)
        token = secrets.token_hex(6)
        sentinel = f"__HVLAB_PS_DONE_{token}__"
        encoded = base64.b64encode(body.encode("utf-8")).decode("ascii")
        cmd = (
            f"try {{ & ([scriptblock]::Create([System.Text.Encoding]::UTF8.GetString("
            f"[System.Convert]::FromBase64String('{encoded}')))) }} catch {{ }}; "
            f"[Console]::Out.WriteLine('{sentinel}')\n"
        )
        try:
            proc.stdin.write(cmd.encode("utf-8"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            self.close()
            raise BackendError(f"L1 persistent PS write failed: {e}") from e

        deadline = time.monotonic() + max(1.0, float(timeout))
        fd = proc.stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        collected: list[bytes] = []
        sentinel_b = sentinel.encode("ascii")
        try:
            while True:
                if self._buf:
                    idx = self._buf.find(sentinel_b)
                    if idx >= 0:
                        collected.append(self._buf[:idx])
                        after = self._buf[idx + len(sentinel_b):]
                        nl = after.find(b"\n")
                        self._buf = after[nl + 1:] if nl >= 0 else b""
                        return b"".join(collected).decode("utf-8", "replace")
                wait = deadline - time.monotonic()
                if wait <= 0:
                    self.close()
                    raise BackendError(f"L1 persistent PS timed out after {timeout}s")
                events = sel.select(wait)
                if not events:
                    self.close()
                    raise BackendError(f"L1 persistent PS timed out after {timeout}s")
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                except OSError as e:
                    self.close()
                    raise BackendError(f"L1 persistent PS read failed: {e}") from e
                if not chunk:
                    err = "".join(self._err_buf).strip()
                    self.close()
                    raise BackendError(f"L1 persistent PS exited unexpectedly: {tr(err, 200)}")
                self._buf += chunk
        finally:
            sel.close()

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
            self._buf = b""
            if proc is None:
                return
            try:
                if proc.stdin is not None and not proc.stdin.closed:
                    proc.stdin.write(b"exit\n")
                    proc.stdin.flush()
                    proc.wait(timeout=0.5)
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            if self._err_thread is not None:
                self._err_thread.join(timeout=0.5)
                self._err_thread = None


class L2Session:
    """Persistent SSH hvlab-l2run --serve session that stages artifacts once per job."""

    def __init__(
        self,
        base_ssh: list[str],
        host: str,
        job_id: str,
        campaign: dict[str, Any],
    ) -> None:
        self._base = list(base_ssh)
        self._host = host
        self._job_id = job_id
        self._campaign = campaign
        self._target = str(campaign.get("target"))
        self._proc: subprocess.Popen | None = None
        self._buf = b""
        self._err_buf: list[str] = []
        self._err_lock = threading.Lock()
        self._err_thread: threading.Thread | None = None
        self._staged = False

    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _build_session_tar_bytes(self) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=1) as tf:
            l2run = config.ROOT / "bin" / "hvlab-l2run"
            ti = tf.gettarinfo(str(l2run), arcname="hvlab-l2run")
            ti.mode = 0o755
            with open(l2run, "rb") as f:
                tf.addfile(ti, f)
            manifest = self._campaign.get("_plugin")
            if manifest:
                from .plugin import l2_spec

                ko_path = Path(manifest["_module_path"])
                ti = tf.gettarinfo(str(ko_path), arcname=f"l2/{ko_path.name}")
                ti.mode = 0o644
                with open(ko_path, "rb") as f:
                    tf.addfile(ti, f)
                spec_bytes = json.dumps(l2_spec(manifest), sort_keys=True).encode("utf-8")
                ti = tarfile.TarInfo("plugin.json")
                ti.size = len(spec_bytes)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(spec_bytes))
            else:
                for ko in ("synthvid_fuzz.ko", "hvcall_fuzz.ko"):
                    p = config.ROOT / "assets" / "l2" / ko
                    if p.exists():
                        ti = tf.gettarinfo(str(p), arcname=f"l2/{ko}")
                        ti.mode = 0o644
                        with open(p, "rb") as f:
                            tf.addfile(ti, f)
        return buf.getvalue()

    def _ensure_started(self) -> None:
        if self.alive():
            return
        self.close()
        remote_job_dir = f"/var/lib/hvlab/jobs/{self._job_id}"
        remote_sess_dir = f"{remote_job_dir}/session"
        remote_progress = f"{remote_job_dir}/l2_progress.jsonl"
        remote_results = f"{remote_job_dir}/session_results.jsonl"
        remote_artifacts = f"{remote_job_dir}/artifacts"
        timeout_ms = int(self._campaign.get("per_case_timeout_s", 3)) * 1000
        setup_timeout_s = float(self._campaign.get("setup_timeout_s", 30))
        setup_timeout_ms = int(setup_timeout_s * 1000)

        # Stage once via tar stream over SSH.
        if not self._staged:
            tar_bytes = self._build_session_tar_bytes()
            stage_cmd = "sudo -n bash -c " + shlex.quote(
                f"set -e; rm -rf {remote_sess_dir}; mkdir -p {remote_sess_dir}; tar -xzf - -C {remote_sess_dir}"
            )
            r = subprocess.run(
                [*self._base, self._host, stage_cmd],
                input=tar_bytes,
                capture_output=True,
                timeout=max(30.0, setup_timeout_s),
            )
            if r.returncode != 0:
                err = (r.stderr or r.stdout or b"").decode("utf-8", "replace")
                raise BackendError(f"L2 session staging failed rc={r.returncode}: {tr(err, 300)}")
            self._staged = True

        inner = (
            f"python3 {remote_sess_dir}/hvlab-l2run "
            f"--target {shlex.quote(self._target)} --module-dir {remote_sess_dir}/l2 "
            f"--results {remote_results} --progress {remote_progress} "
            f"--artifact-dir {remote_artifacts} --job {shlex.quote(self._job_id)} "
            f"--per-case-timeout-ms {timeout_ms} --setup-timeout-ms {setup_timeout_ms} "
            f"--serve --fast-io"
            + (f" --manifest {remote_sess_dir}/plugin.json" if self._campaign.get("_plugin") else "")
        )
        remote_cmd = "sudo -n bash -c " + shlex.quote(inner)
        self._buf = b""
        self._err_buf = []
        proc = subprocess.Popen(
            [*self._base, self._host, remote_cmd],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)

        def _drain() -> None:
            assert proc.stderr is not None
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                with self._err_lock:
                    self._err_buf.append(chunk.decode("utf-8", "replace"))
                    while sum(len(x) for x in self._err_buf) > 8192:
                        self._err_buf.pop(0)

        t = threading.Thread(target=_drain, daemon=True)
        t.start()
        self._proc = proc
        self._err_thread = t

        setup_idle, _ = batch_idle_timeouts(self._campaign)
        deadline = time.monotonic() + setup_idle
        fd = proc.stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            while True:
                while b"\n" in self._buf:
                    line, self._buf = self._buf.split(b"\n", 1)
                    s = line.strip().decode("utf-8", "replace")
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict) and obj.get("batch_error"):
                        msg = str(obj["batch_error"])
                        self.close()
                        raise BackendError(f"L2 session setup error: {tr(msg, 400)}")
                    if isinstance(obj, dict) and obj.get("_setup_done"):
                        return
                wait = deadline - time.monotonic()
                if wait <= 0:
                    self.close()
                    raise BackendError(f"L2 session setup timed out after {setup_idle:.1f}s")
                events = sel.select(wait)
                if not events:
                    self.close()
                    raise BackendError(f"L2 session setup timed out after {setup_idle:.1f}s")
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    with self._err_lock:
                        err = "".join(self._err_buf)
                    self.close()
                    raise BackendError(f"L2 session exited during setup: {tr(err, 300)}")
                self._buf += chunk
        finally:
            sel.close()

    def iter_batch(
        self,
        campaign: dict[str, Any],
        cases: list[dict[str, Any]],
        batch_idx: int,
    ) -> tuple[Iterator[dict[str, Any]], bool]:
        """Return (result_iterator, started_fresh_session)."""
        was_alive = self.alive()
        self._ensure_started()
        reused = was_alive

        def _gen() -> Iterator[dict[str, Any]]:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.stdout is None:
                raise BackendError("L2 session not running")
            timeout_ms = int(campaign.get("per_case_timeout_s", 3)) * 1000
            cmd = {
                "_cmd": "run_batch",
                "batch": str(batch_idx),
                "cases": cases,
                "per_case_timeout_ms": timeout_ms,
                "fast_io": True,
            }
            payload = (json.dumps(cmd, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            started = time.monotonic()
            try:
                proc.stdin.write(payload)
                proc.stdin.flush()
            except (BrokenPipeError, OSError) as e:
                self.close()
                pending = cases[0]
                yield {
                    "index": pending.get("index"),
                    "case_id": pending.get("case_id"),
                    "case_sha256": pending.get("case_sha256"),
                    "target": self._target,
                    "rc": 1,
                    "timed_out": False,
                    "connection_lost": True,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "error": f"L2 session write failed: {e}",
                    "status": {},
                    "l2_dmesg": [],
                    "l2_dmesg_count": 0,
                    "l2_dmesg_sha256": "",
                    "ts": iso(),
                }
                return

            _, case_idle = batch_idle_timeouts(campaign)
            hard_timeout = max(
                120.0,
                len(cases) * (campaign.get("per_case_timeout_s", 3) + 5) + 120.0,
            )
            last_data = started
            emitted = 0
            op_progress: dict[str, dict[str, Any]] = {}
            watchdog_timeout = False
            stop_after_result = False
            batch_error: str | None = None
            eof = False
            fd = proc.stdout.fileno()
            sel = selectors.DefaultSelector()
            sel.register(fd, selectors.EVENT_READ)
            try:
                while True:
                    now = time.monotonic()
                    if now - started > hard_timeout or now - last_data > case_idle:
                        watchdog_timeout = True
                        break
                    wait = min(case_idle - (now - last_data), hard_timeout - (now - started))
                    if wait <= 0:
                        continue
                    events = sel.select(wait)
                    if not events:
                        if proc.poll() is not None:
                            eof = True
                            break
                        continue
                    try:
                        chunk = os.read(fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        eof = True
                        break
                    last_data = time.monotonic()
                    self._buf += chunk
                    done_batch = False
                    while b"\n" in self._buf:
                        line, self._buf = self._buf.split(b"\n", 1)
                        line_s = line.strip().decode("utf-8", "replace")
                        if not line_s:
                            continue
                        try:
                            obj = json.loads(line_s)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(obj, dict):
                            continue
                        if obj.get("batch_error"):
                            batch_error = str(obj["batch_error"])
                            done_batch = True
                            break
                        if obj.get("_batch_done"):
                            done_batch = True
                            if obj.get("aborted"):
                                stop_after_result = True
                            break
                        if obj.get("_op_progress"):
                            sha_key = str(obj.get("case_sha256", ""))
                            rec = op_progress.setdefault(
                                sha_key, {"last_op_index": None, "op_rcs": []}
                            )
                            rec["last_op_index"] = obj.get("op_index")
                            if obj.get("phase") == "done":
                                rec["op_rcs"].append(obj.get("rc"))
                            continue
                        if "case_sha256" not in obj:
                            continue
                        emitted += 1
                        yield obj
                        if obj.get("timed_out"):
                            stop_after_result = True
                            done_batch = True
                            break
                    if done_batch:
                        break
            finally:
                sel.close()
                if watchdog_timeout or stop_after_result or eof or batch_error:
                    self.close()

            if batch_error:
                raise BackendError(f"L2 session batch error: {tr(batch_error, 400)}")
            if watchdog_timeout and emitted < len(cases):
                pending = cases[emitted]
                prog = op_progress.get(str(pending.get("case_sha256", "")), {})
                yield {
                    "index": pending.get("index"),
                    "case_id": pending.get("case_id"),
                    "case_sha256": pending.get("case_sha256"),
                    "target": self._target,
                    "rc": 124,
                    "timed_out": True,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "error": "host watchdog: no L2 result before timeout",
                    "status": {},
                    "l2_dmesg": [],
                    "l2_dmesg_count": 0,
                    "l2_dmesg_sha256": "",
                    "last_op_index": prog.get("last_op_index"),
                    "op_rcs": prog.get("op_rcs", []),
                    "cleanup_ok": False,
                    "ts": iso(),
                }
            elif eof and not stop_after_result and emitted < len(cases):
                with self._err_lock:
                    err_text = "".join(self._err_buf)
                pending = cases[emitted]
                yield {
                    "index": pending.get("index"),
                    "case_id": pending.get("case_id"),
                    "case_sha256": pending.get("case_sha256"),
                    "target": self._target,
                    "rc": 1,
                    "timed_out": False,
                    "connection_lost": True,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "error": tr(err_text, 300) or "L2 session closed unexpectedly",
                    "status": {},
                    "l2_dmesg": [],
                    "l2_dmesg_count": 0,
                    "l2_dmesg_sha256": "",
                    "ts": iso(),
                }

        return _gen(), (not reused)

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        self._buf = b""
        if proc is None:
            return
        try:
            if proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.write(b'{"_cmd":"shutdown"}\n')
                proc.stdin.flush()
                proc.wait(timeout=1.5)
        except Exception:
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if self._err_thread is not None:
            self._err_thread.join(timeout=0.5)
            self._err_thread = None


_SSH_CONNECT_ERR_MARKERS = (
    "ssh: connect to host",
    "no route to host",
    "connection refused",
    "connection timed out",
    "connection reset by peer",
    "connection closed by remote host",
    "kex_exchange_identification",
    "could not resolve hostname",
    "network is unreachable",
    "host is down",
    "broken pipe",
)


def _is_ssh_connect_error(msg: str) -> bool:
    low = (msg or "").lower()
    if any(m in low for m in _SSH_CONNECT_ERR_MARKERS):
        return True
    return "rc=255" in low and ("ssh" in low or "powershell failed" in low)


class SSHBackend(BaseBackend):
    def __init__(self, guest: str | None = None) -> None:
        super().__init__(guest=guest)
        self.ssh_bin = os.environ.get("HVLAB_SSH_BIN", "ssh")
        self.scp_bin = os.environ.get("HVLAB_SCP_BIN", "scp")
        self.ssh_cfg = config.ssh_config_args()
        self._base = [self.ssh_bin, *self.ssh_cfg, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
        self._mux_enabled = (
            os.path.basename(self.ssh_bin) == "ssh"
            and os.environ.get("HVLAB_SSH_MULTIPLEX", "1") != "0"
        )
        if self._mux_enabled:
            ctrl_path = f"/tmp/hvlab-ssh-{os.getuid()}-%C"
            self._base.extend([
                "-o", "ControlMaster=auto",
                "-o", f"ControlPath={ctrl_path}",
                "-o", "ControlPersist=60",
                "-o", "ServerAliveInterval=5",
                "-o", "ServerAliveCountMax=2",
            ])

    def _bump_stat(self, key: str, delta: int = 1) -> None:
        st = getattr(self, "_session_stats", None)
        if isinstance(st, dict):
            st[key] = int(st.get(key, 0)) + delta

    def open_session(self, job_id: str, campaign: dict[str, Any]) -> None:
        super().open_session(job_id, campaign)
        self._l1_cursors = None
        self._vmwp_cache = None
        self._last_l1_collect_iso = None
        if (
            os.environ.get("HVLAB_L1_PERSISTENT_PS", "1") != "0"
            and os.path.basename(getattr(self, "ssh_bin", "ssh")) == "ssh"
        ):
            self._l1_ps_session = L1PsSession(self._base, host="hvlab-l1")

    def close_session(self) -> None:
        l2s = getattr(self, "_l2_session", None)
        if l2s is not None:
            try:
                l2s.close()
            except Exception:
                pass
            self._l2_session = None
        l1p = getattr(self, "_l1_ps_session", None)
        if l1p is not None:
            try:
                l1p.close()
            except Exception:
                pass
            self._l1_ps_session = None
        super().close_session()

    def _reset_mux(self, host: str) -> None:
        if not getattr(self, "_mux_enabled", False):
            return
        try:
            subprocess.run(
                [*self._base, "-O", "exit", host],
                capture_output=True,
                timeout=5,
            )
        except Exception:
            pass

    def _ssh(self, host: str, command: str, timeout: float = 30.0, input_bytes: bytes | None = None) -> tuple[int, str, str]:
        argv = [*self._base, host, command]
        try:
            r = subprocess.run(argv, input=input_bytes, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as e:
            raise BackendError(f"ssh {host} timed out after {timeout}s") from e
        except FileNotFoundError as e:
            raise BackendError(f"ssh binary not found: {self.ssh_bin}") from e
        out = (r.stdout or b"").decode("utf-8", "replace")
        err = (r.stderr or b"").decode("utf-8", "replace")
        return r.returncode, out, err

    def _ps_json(self, script: str, params: dict[str, str] | None = None, timeout: float = 40.0) -> dict[str, Any]:
        l1_sess = getattr(self, "_l1_ps_session", None)
        if l1_sess is not None:
            try:
                out = l1_sess.run_script(script, params=params, timeout=timeout)
                parsed = self._parse_json(out, "L1")
                self._bump_stat("l1_ps_reuses")
                return parsed
            except BackendError:
                # Fall back to one-shot PowerShell; keep session closed.
                try:
                    l1_sess.close()
                except Exception:
                    pass
        if params:
            # Embed safe literal assignments before the script body.
            prelude = "\n".join(
                "$" + k + " = '" + str(v).replace("'", "''") + "'" for k, v in params.items()
            )
            script = prelude + "\n" + _strip_ps_param_block(script)
        # Force UTF-8 stdout: with the default console codepage, Japanese
        # event messages arrive as mojibake whose stray 0x5C bytes break
        # JSON parsing (collect Invalid \escape, 2026-12-29). Inserted
        # after any param(...) line, which must stay first.
        utf8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8"
        lines = script.splitlines()
        if lines and lines[0].strip().startswith("param("):
            script = lines[0] + "\n" + utf8 + "\n" + "\n".join(lines[1:])
        else:
            script = utf8 + "\n" + script
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        cmd = f"powershell -NoProfile -NonInteractive -EncodedCommand {enc}"
        rc, out, err = self._ssh("hvlab-l1", cmd, timeout=timeout)
        if rc != 0:
            raise BackendError(f"L1 PowerShell failed rc={rc}: {tr(err or out, 300)}")
        return self._parse_json(out, "L1")

    @staticmethod
    def _parse_json(out: str, where: str) -> dict[str, Any]:
        s = out.lstrip("\ufeff \r\n\t")
        start = s.find("{")
        end = s.rfind("}")
        if start < 0 or end < start:
            raise BackendError(f"{where} returned non-JSON: {tr(s, 300)}")
        try:
            obj = json.loads(s[start : end + 1])
        except json.JSONDecodeError as e:
            # Windows PowerShell ConvertTo-Json can emit invalid escapes
            # for event-log messages; escape stray backslashes and retry
            # once before giving up (seen in collect, 2026-12-29).
            fixed = re.sub(r'\\(?![\"\\/bfnrtu])', r"\\\\", s[start : end + 1])
            try:
                obj = json.loads(fixed)
            except json.JSONDecodeError:
                raise BackendError(f"{where} JSON parse failed: {e}: {tr(s, 300)}") from e
        if not isinstance(obj, dict):
            raise BackendError(f"{where} returned non-object JSON")
        return obj

    def _l2(self, script: str, timeout: float = 30.0) -> tuple[int, str, str]:
        return self._ssh(self.l2_host, "bash -s", timeout=timeout, input_bytes=script.encode("utf-8"))

    def _l2_win_ps(self, script: str, timeout: float = 30.0) -> dict[str, Any]:
        utf8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8"
        enc = base64.b64encode((utf8 + "\n" + script).encode("utf-16-le")).decode("ascii")
        rc, out, err = self._ssh(
            self.l2_host, f"powershell -NoProfile -NonInteractive -EncodedCommand {enc}", timeout=timeout
        )
        if rc != 0:
            raise BackendError(f"L2 Windows PowerShell failed rc={rc}: {tr(err or out, 300)}")
        return self._parse_json(out, self.l2_host)

    @staticmethod
    def _parse_l2_kv(out: str) -> dict[str, str]:
        kv: dict[str, str] = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k.replace("_", "").isalnum():
                    kv[k] = v.strip()
        return kv

    def preflight(self) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        details: dict[str, Any] = {}
        errors: list[str] = []
        l1: dict[str, Any] = {}
        l1_err: BackendError | None = None
        l2_kv: dict[str, Any] = {}
        l2_err: BackendError | None = None
        is_win_guest = self.guest.get("os") == "windows"

        def _fetch_l1() -> dict[str, Any]:
            return self._ps_json(PS_PREFLIGHT, {"VmName": self.vm_name}, timeout=40.0)

        def _fetch_l2() -> dict[str, Any]:
            if is_win_guest:
                return self._l2_win_ps(L2_WIN_PREFLIGHT_PS, timeout=25.0)
            rc, out, err = self._l2(L2_PREFLIGHT, timeout=25.0)
            if rc != 0:
                raise BackendError(f"L2 preflight rc={rc}: {tr(err or out, 200)}")
            return self._parse_l2_kv(out)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_fetch_l1)
            f2 = pool.submit(_fetch_l2)
            try:
                l1 = f1.result()
            except BackendError as e:
                l1_err = e
            try:
                l2_kv = f2.result()
            except BackendError as e:
                l2_err = e

        if l1_err is None:
            details["l1"] = {
                "vm_name": l1.get("vm_name") or self.vm_name,
                "vm_state": l1.get("vm_state"),
                "vm_tpm_enabled": l1.get("vm_tpm_enabled"),
                "vm_dynamic_memory": l1.get("vm_dynamic_memory"),
                "secureboot": l1.get("secureboot"),
                "build": l1.get("build"),
                "build_lab_ex": l1.get("build_lab_ex"),
                "vmms": l1.get("vmms"),
                "vmwp_count": len(as_list(l1.get("vmwp"))),
                "disk_free_gb": l1.get("disk_free_gb"),
                "data_disk_free_gb": l1.get("data_disk_free_gb"),
                "pagefile_mb": l1.get("pagefile_mb"),
                "kernel_debug": l1.get("kernel_debug"),
                "containers": l1.get("containers"),
                "tools": l1.get("tools"),
                "checkpoints": as_list(l1.get("checkpoints")),
            }
            checks.append({"name": "ssh_l1", "ok": True})
        else:
            errors.append(str(l1_err))
            checks.append({"name": "ssh_l1", "ok": False, "detail": tr(str(l1_err), 160)})

        vmms_ok = bool(as_list(l1.get("vmms")))
        vm_running = str(l1.get("vm_state", "")) == "Running"
        checks.append({"name": "vmms_running", "ok": vmms_ok})
        checks.append({"name": "vm_running", "ok": vm_running})
        expected_build = os.environ.get("HVLAB_EXPECTED_L1_BUILD", "26100.34034")
        build_ok = str(l1.get("build", "")) == expected_build
        checks.append({"name": "l1_build", "ok": build_ok, "detail": str(l1.get("build", ""))})
        try:
            disk_ok = float(l1.get("disk_free_gb", -1)) >= 5.0
        except (TypeError, ValueError):
            disk_ok = False
        checks.append({"name": "l1_disk", "ok": disk_ok, "detail": str(l1.get("disk_free_gb", ""))})

        if l2_err is None:
            kv = l2_kv
            if is_win_guest:
                details["l2"] = {
                    "os": "windows",
                    "hostname": kv.get("hostname"),
                    "build": kv.get("build"),
                    "sb": kv.get("secureboot"),
                    "tpm_present": kv.get("tpm_present"),
                    "tpm_ready": kv.get("tpm_ready"),
                    "disk_gb": kv.get("disk_gb"),
                }
            else:
                details["l2"] = {
                    "os": "linux",
                    "kernel": kv.get("KERNEL"),
                    "uptime": kv.get("UPTIME"),
                    "sudo": kv.get("SUDO"),
                    "sb": kv.get("SB"),
                    "modules": kv.get("MODULES"),
                    "tpm": kv.get("TPM"),
                    "disk_gb": kv.get("DISK_GB"),
                }
            checks.append({"name": "ssh_l2", "ok": True})
        else:
            errors.append(str(l2_err))
            checks.append({"name": "ssh_l2", "ok": False, "detail": tr(str(l2_err), 160)})
            kv = {}

        if is_win_guest:
            expect_sb = self.guest.get("expect_secureboot", "on")
            sb_val = str(kv.get("secureboot", ""))
            if expect_sb == "on":
                checks.append({"name": "secureboot_on", "ok": sb_val == "On", "detail": sb_val})
            else:
                checks.append({"name": "secureboot_off", "ok": sb_val == "Off", "detail": sb_val})
            if self.guest.get("expect_vtpm"):
                tpm_ok = bool(kv.get("tpm_present")) and bool(kv.get("tpm_ready"))
                checks.append({"name": "vtpm_present", "ok": tpm_ok,
                               "detail": f"present={kv.get('tpm_present')} ready={kv.get('tpm_ready')}"})
            l2_ts = kv.get("ts")
        else:
            checks.append({"name": "l2_sudo", "ok": kv.get("SUDO") == "ok"})
            expected_kernel = os.environ.get("HVLAB_EXPECTED_L2_KERNEL", "6.8.0-139-generic")
            checks.append(
                {"name": "l2_kernel", "ok": kv.get("KERNEL") == expected_kernel, "detail": kv.get("KERNEL", "")}
            )
            sb = str(kv.get("SB", ""))
            if self.guest.get("expect_secureboot") == "on":
                checks.append({"name": "secureboot_on", "ok": "SecureBoot enabled" in sb, "detail": tr(sb, 120)})
            else:
                checks.append({"name": "secureboot_off", "ok": "SecureBoot disabled" in sb, "detail": tr(sb, 120)})
            if self.guest.get("expect_vtpm"):
                tpm_str = str(kv.get("TPM", ""))
                checks.append({"name": "vtpm_present", "ok": "/dev/tpm0" in tpm_str, "detail": tpm_str.strip()})
            l2_ts = kv.get("TS")

        try:
            l1_epoch = l1.get("epoch")
            if l1_epoch is None or l2_ts is None:
                skew = math.nan
            else:
                skew = abs(float(l1_epoch) - float(l2_ts))
        except (TypeError, ValueError, OverflowError):
            skew = math.nan
        checks.append({
            "name": "time_sync",
            "ok": skew <= 2.5,
            "detail": f"{skew:.2f}s" if math.isfinite(skew) else "unavailable",
        })

        sens_raw = l1.get("sensitivity_raw")
        if isinstance(sens_raw, dict):
            state = parse_sensitivity_query(sens_raw)
            state["backend"] = "ssh"
            details["sensitivity"] = state
        else:
            try:
                details["sensitivity"] = self.sensitivity_state()
            except BackendError as e:
                details["sensitivity"] = {"profile": "unknown", "error": tr(str(e), 200)}
        ok = all(bool(c.get("ok")) for c in checks)
        return {
            "ok": ok,
            "backend": "ssh",
            "guest": self.guest["id"],
            "checks": checks,
            "details": details,
            "error": "; ".join(errors) if errors else (None if ok else "preflight checks failed"),
            "ts": iso(),
        }

    def sensitivity_state(self) -> dict[str, Any]:
        raw = self._ps_json(PS_SENSITIVITY_QUERY, timeout=40.0)
        state = parse_sensitivity_query(raw)
        state["backend"] = "ssh"
        return state

    def _verifier_ready(self) -> tuple[bool, str]:
        """SSH reachability + verifier /querysettings check on L1."""
        try:
            rc, out, err = self._ssh(
                "hvlab-l1",
                ps_encoded_command("& verifier /querysettings 2>&1 | Out-String"),
                timeout=15.0,
            )
        except BackendError as exc:
            return False, str(exc)
        text = (out or "") + (err or "")
        if rc != 0:
            return False, tr(text, 200) or f"rc={rc}"
        if not text.strip():
            return False, "verifier /querysettings returned no output"
        return True, ""

    def _l1_boot_time(self) -> str | None:
        try:
            rc, out, _ = self._ssh(
                "hvlab-l1",
                ps_encoded_command(
                    "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')"
                ),
                timeout=12.0,
            )
        except BackendError:
            return None
        text = (out or "").strip().splitlines()
        if rc != 0 or not text:
            return None
        return text[-1].strip() or None

    def _wait_verifier_ready(
        self, timeout_s: float, pre_boot: str | None = None
    ) -> tuple[bool, str]:
        started = time.monotonic()
        deadline = started + max(1.0, timeout_s)
        last_error = "not ready"
        saw_disconnect = False
        while time.monotonic() < deadline:
            boot = self._l1_boot_time()
            if boot is None:
                saw_disconnect = True
            else:
                if pre_boot is not None and boot == pre_boot:
                    last_error = "L1 has not rebooted yet (boot time unchanged)"
                    time.sleep(min(3.0, max(0.1, deadline - time.monotonic())))
                    continue
                if pre_boot is None and not saw_disconnect:
                    # Without a pre-reboot boot-time baseline, require an
                    # observed disconnect before trusting verifier readiness.
                    last_error = "waiting for L1 reboot disconnect"
                    time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
                    continue
                ok, err = self._verifier_ready()
                if ok:
                    return True, ""
                last_error = err or last_error
            time.sleep(min(5.0, max(0.1, deadline - time.monotonic())))
        return False, last_error

    def ensure_sensitivity(
        self,
        profile: str,
        allow_reboot: bool = False,
        actual_state: dict[str, Any] | None = None,
        *,
        plugin: str | dict[str, Any] | None = None,
        verifier_drivers: list[str] | tuple[str, ...] | None = None,
        pageheap_exes: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        from . import win_debug

        actual = (
            actual_state
            if isinstance(actual_state, dict)
            and actual_state.get("profile") not in (None, "", "unknown")
            else self.sensitivity_state()
        )
        verdict = assess(
            profile, actual, plugin=plugin,
            verifier_drivers=verifier_drivers, pageheap_exes=pageheap_exes,
        )
        base = {"resource": f"sensitivity-{profile}", "actual_state": actual, **verdict}
        if verdict["match"]:
            return {"ok": True, "changed": False, **base, "ts": iso()}
        if not allow_reboot:
            # Never reboot the lab on a campaign's say-so alone; the
            # caller gets the mismatch and the exact next step.
            return {"ok": False, "changed": False, **base, "ts": iso()}

        pre_cp: dict[str, Any] | None = None
        l1_vm = l1_vm_name()
        cp_name = "hvlab-pre-verifier"
        if verdict["needs_reboot"]:
            # Phase B-3: always snapshot the L1 VM on L0 before enabling or
            # disabling driver verifier, otherwise a boot-loop BSOD leaves the
            # nested lab unrecoverable over SSH.
            pre_cp = win_debug.l0_create_pre_verifier_checkpoint(l1_vm, cp_name)
            if not pre_cp.get("ok"):
                return {
                    "ok": False,
                    "changed": False,
                    "error": "pre_verifier_checkpoint_failed",
                    "checkpoint": pre_cp,
                    **base,
                    "ts": iso(),
                }
            base["pre_verifier_checkpoint"] = pre_cp

        pre_boot = self._l1_boot_time() if verdict["needs_reboot"] else None
        applied = self._ps_json(
            ps_sensitivity_apply(
                profile, plugin=plugin,
                verifier_drivers=verifier_drivers, pageheap_exes=pageheap_exes,
            ),
            timeout=60.0,
        )
        if verdict["needs_reboot"]:
            try:
                self._ssh("hvlab-l1", ps_encoded_command("Restart-Computer -Force"), timeout=30.0)
            except BackendError:
                pass  # connection drop during reboot is expected
            wait_s = float(os.environ.get("HVLAB_VERIFIER_WAIT_S", "300") or "300")
            ready, last_error = self._wait_verifier_ready(wait_s, pre_boot=pre_boot)
            if not ready:
                rb = win_debug.l0_restore_checkpoint(l1_vm, cp_name)
                return {
                    "ok": False,
                    "changed": True,
                    "applied": applied,
                    "rolled_back": bool(rb.get("ok")),
                    "rollback": rb,
                    "error": (
                        f"L1 did not return with verifier settings within {wait_s:.0f}s "
                        f"({last_error}); rolled back from L0 checkpoint={bool(rb.get('ok'))}"
                    ),
                    **base,
                    "ts": iso(),
                }
        elif verdict["needs_vm_restart"]:
            res = self.recover(reason="wedge")
            if not res.get("ok"):
                return {"ok": False, "changed": True, "applied": applied,
                        "error": "VM restart after PageHeap toggle failed",
                        "recover": res, **base, "ts": iso()}
        actual_after = self.sensitivity_state()
        verdict_after = assess(
            profile, actual_after, plugin=plugin,
            verifier_drivers=verifier_drivers, pageheap_exes=pageheap_exes,
        )
        if not verdict_after["match"] and pre_cp is not None:
            rb = win_debug.l0_restore_checkpoint(l1_vm, cp_name)
            return {"ok": False, "changed": True, "applied": applied,
                    "rolled_back": bool(rb.get("ok")), "rollback": rb,
                    "actual_state": actual_after, "error": "post-reboot sensitivity mismatch; rolled back",
                    **verdict_after, **({"pre_verifier_checkpoint": pre_cp} if pre_cp else {}),
                    "ts": iso()}
        return {"ok": bool(verdict_after["match"]), "changed": True,
                "applied": applied, "actual_state": actual_after,
                **verdict_after, **({"pre_verifier_checkpoint": pre_cp} if pre_cp else {}),
                "ts": iso()}

    def ensure(self, action: str, name: str | None = None) -> dict[str, Any]:
        if action not in _ENSURE_ACTIONS:
            raise BackendError(f"unknown ensure action: {action}")
        if action in ("secureboot-off", "secureboot-on"):
            mode = "off" if action.endswith("off") else "on"
            return self._ps_json(PS_ENSURE_SB, {"Mode": mode, "VmName": self.vm_name})
        if action == "mok":
            l1 = self._ps_json(PS_PREFLIGHT, {"VmName": self.vm_name})
            sb = str(l1.get("secureboot", ""))
            rc, out, _ = self._l2(
                "echo SB=$(mokutil --sb-state 2>&1 | tr '\\n' ' '); "
                "echo ENROLLED=$(mokutil --list-enrolled 2>/dev/null | grep -c '^SHA1' || true)"
            )
            kv = self._parse_l2_kv(out)
            try:
                count = int(kv.get("ENROLLED", ""))
            except ValueError:
                count = -1
            enrollment_count = count if rc == 0 and count >= 0 else None
            ok = (
                sb == "On" and "SecureBoot enabled" in kv.get("SB", "")
                and enrollment_count is not None and enrollment_count > 0
            )
            if enrollment_count is None:
                detail = "MOK enrollment count unavailable"
            elif ok:
                detail = None
            else:
                detail = "MOK enrollment needs an interactive L2 MokManager confirmation; not automated"
            return {
                "ok": ok,
                "resource": "mok",
                "vm_name": self.vm_name,
                "secureboot": sb,
                "l2_sb": kv.get("SB"),
                "enrolled_count": enrollment_count,
                "changed": False,
                "detail": detail,
                "ts": iso(),
            }
        cp_name = name or action
        return self._ps_json(PS_ENSURE_CHECKPOINT, {"Name": cp_name, "VmName": self.vm_name})

    def checkpoint(self, action: str, name: str) -> dict[str, Any]:
        if action == "save":
            return self.ensure("checkpoint", name)
        if action == "restore":
            res = self._ps_json(PS_CHECKPOINT_RESTORE, {"Name": name, "VmName": self.vm_name}, timeout=180.0)
            if res.get("ok"):
                try:
                    res["post_restore_gate"] = self.post_restore_gate()
                except Exception as exc:
                    res["post_restore_gate"] = {"ok": False, "error": str(exc)}
            return res
        raise BackendError(f"unknown checkpoint action: {action}")

    def collect(
        self,
        since: str | None = None,
        case_dir: Path | None = None,
        copy_dumps: bool = False,
        include_l2: bool = True,
        include_threads: bool = True,
    ) -> dict[str, Any]:
        since = since or iso(now_utc())
        data: dict[str, Any] = {"ts": iso(), "since": since, "backend": "ssh", "guest": self.guest["id"]}
        try:
            cursors = getattr(self, "_l1_cursors", None) or {}
            pcache = getattr(self, "_vmwp_cache", None) or {}
            l1 = self._ps_json(
                PS_COLLECT,
                {
                    "SinceIso": since,
                    "IncludeThreads": "1" if include_threads else "0",
                    "VmName": self.vm_name,
                    "CursorsJson": json.dumps(cursors, separators=(",", ":")),
                    "ProcCacheJson": json.dumps(pcache, separators=(",", ":")),
                },
                timeout=60.0,
            )
        except BackendError as e:
            l1 = {"error": str(e), "events": [], "vm_state": "unknown", "vmms": [], "vmwp": []}
        events = as_list(l1.get("events"))
        next_cur = l1.get("next_cursors")
        if isinstance(next_cur, dict):
            self._l1_cursors = {str(k): int(v) for k, v in next_cur.items() if v is not None}
        self._last_l1_collect_iso = iso(now_utc())
        cache_new = l1.get("vmwp_cache")
        if isinstance(cache_new, dict):
            self._vmwp_cache = {str(k): str(v) for k, v in cache_new.items() if v is not None}
        vmms_procs = [x for x in as_list(l1.get("vmms")) if isinstance(x, dict)]
        vmwp_procs = [x for x in as_list(l1.get("vmwp")) if isinstance(x, dict)]
        vmcompute_procs = [x for x in as_list(l1.get("vmcompute")) if isinstance(x, dict)]
        data["l1"] = {
            "raw": l1,
            "vm_name": l1.get("vm_name") or self.vm_name,
            "vm_state": l1.get("vm_state", "unknown"),
            "vmms_pids": [x.get("id") for x in vmms_procs],
            "vmwp_pids": [x.get("id") for x in vmwp_procs],
            "vmcompute_pids": [x.get("id") for x in vmcompute_procs],
            "vmms_procs": vmms_procs,
            "vmwp_procs": vmwp_procs,
            "vmcompute_procs": vmcompute_procs,
            "vmwp_threads": as_list(l1.get("vmwp_threads")),
            "vmms_threads": as_list(l1.get("vmms_threads")),
            "vmcompute_threads": as_list(l1.get("vmcompute_threads")),
            "events": events,
            "truncated": bool(l1.get("truncated", False)),
            "truncated_logs": as_list(l1.get("truncated_logs")),
            "dump_files": as_list(l1.get("dump_files")),
            "reset_logs": as_list(l1.get("reset_logs")),
            "cim_privilege_limited": bool(l1.get("cim_privilege_limited")),
            "error": l1.get("error"),
        }
        l2: dict[str, Any] = {"ok": False, "dmesg": []}
        if include_l2:
            try:
                rc, out, err = self._l2(L2_COLLECT, timeout=25.0)
                if rc == 0:
                    dm: list[str] = []
                    in_dm = False
                    for line in out.splitlines():
                        if line == "DMESG_BEGIN":
                            in_dm = True
                            continue
                        if line == "DMESG_END":
                            in_dm = False
                            continue
                        if in_dm:
                            dm.append(line)
                        elif "=" in line:
                            k, v = line.split("=", 1)
                            l2[k.lower()] = v.strip()
                    l2["dmesg"] = dm
                    l2["ok"] = True
                else:
                    l2["error"] = tr(err or out, 200)
            except BackendError as e:
                l2["error"] = str(e)
        data["l2"] = l2

        if case_dir is not None:
            ensure_dir(case_dir)
            (case_dir / "l1_events.json").write_text(
                json.dumps(data["l1"], ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if copy_dumps:
                self._copy_dumps(data["l1"].get("dump_files", []), case_dir)
        return data

    def _copy_dumps(self, dump_files: list[dict[str, Any]], case_dir: Path) -> None:
        # D-3: separate caps for user dumps (512 MiB) vs kernel minidump/live
        # dumps/reports (2 GiB).
        user_max = int(os.environ.get("HVLAB_USER_DUMP_MAX_BYTES", str(512 * 1024 * 1024)))
        kernel_max = int(os.environ.get("HVLAB_KERNEL_DUMP_MAX_BYTES", str(2 * 1024 * 1024 * 1024)))
        dumps_dir = ensure_dir(case_dir / "dumps")
        copied = []
        for item in dump_files:
            if not isinstance(item, dict):
                continue
            try:
                size = int(item.get("length", 0))
            except (TypeError, ValueError):
                size = 0
            path = str(item.get("path", ""))
            source = str(item.get("source", "")).lower()
            kernel_kind = (
                source in ("live_kernel_report", "memory_dmp")
                or "minidump" in path.lower()
                or "livekernelreports" in path.lower()
                or path.lower().endswith("memory.dmp")
            )
            max_bytes = kernel_max if kernel_kind else user_max
            if size <= 0 or size > max_bytes:
                copied.append({"path": path, "skipped": "size_limit",
                               "limit_bytes": max_bytes, "kind": "kernel" if kernel_kind else "user"})
                continue
            if not path:
                continue
            win_path = path.replace("\\", "/")
            if not (win_path.startswith("C:/") or win_path.startswith("D:/")):
                copied.append({"path": path, "skipped": "outside_CD"})
                continue
            local = dumps_dir / Path(win_path).name
            argv = [
                self.scp_bin,
                *self.ssh_cfg,
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=8",
                f"hvlab-l1:{win_path}",
                str(local),
            ]
            try:
                r = subprocess.run(argv, capture_output=True, timeout=180)
                if r.returncode == 0 and local.exists():
                    copied.append({"path": path, "local": local.name, "sha256": file_sha256(local)})
                else:
                    copied.append({"path": path, "error": tr(r.stderr.decode("utf-8", "replace"), 200)})
            except Exception as e:
                copied.append({"path": path, "error": str(e)})
        (case_dir / "dumps" / "manifest.json").write_text(
            json.dumps(copied, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _build_batch_tar(
        self,
        job_id: str,
        campaign: dict[str, Any],
        cases: list[dict[str, Any]],
        batch_idx: int,
    ) -> Path:
        stage = ensure_dir(config.job_dir(job_id) / "staging" / f"batch_{batch_idx}")
        cases_file = stage / "cases.jsonl"
        plugin_manifest = campaign.get("_plugin") or {}
        plugin_l2 = plugin_manifest.get("l2") or {}
        schema_defaults = (campaign.get("_schema") or {}).get("defaults") or {}
        cleanup_each_case = bool(plugin_l2.get("cleanup_each_case"))
        with open(cases_file, "w", encoding="utf-8") as f:
            for c in cases:
                c_out = c
                if cleanup_each_case and schema_defaults:
                    params = dict(c.get("params") or {})
                    params.setdefault("_reset_defaults", schema_defaults)
                    c_out = dict(c)
                    c_out["params"] = params
                f.write(json.dumps(c_out, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
        tar_path = stage.parent / f"batch_{batch_idx}.tar.gz"
        with tempfile.NamedTemporaryFile(dir=str(stage.parent), delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            with tarfile.open(tmp_path, "w:gz", compresslevel=1) as tf:
                l2run = config.ROOT / "bin" / "hvlab-l2run"
                ti = tf.gettarinfo(str(l2run), arcname="hvlab-l2run")
                ti.mode = 0o755
                with open(l2run, "rb") as f:
                    tf.addfile(ti, f)
                manifest = campaign.get("_plugin")
                if manifest:
                    from .plugin import l2_spec

                    ko_path = Path(manifest["_module_path"])
                    ti = tf.gettarinfo(str(ko_path), arcname=f"l2/{ko_path.name}")
                    ti.mode = 0o644
                    with open(ko_path, "rb") as f:
                        tf.addfile(ti, f)
                    spec_bytes = json.dumps(
                        l2_spec(manifest), sort_keys=True).encode("utf-8")
                    import io

                    ti = tarfile.TarInfo("plugin.json")
                    ti.size = len(spec_bytes)
                    ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(spec_bytes))
                else:
                    for ko in ("synthvid_fuzz.ko", "hvcall_fuzz.ko"):
                        p = config.ROOT / "assets" / "l2" / ko
                        if p.exists():
                            ti = tf.gettarinfo(str(p), arcname=f"l2/{ko}")
                            ti.mode = 0o644
                            with open(p, "rb") as f:
                                tf.addfile(ti, f)
                tf.add(str(cases_file), arcname="cases.jsonl")
            os.replace(tmp_path, tar_path)
        finally:
            try:
                tmp_path.unlink()
            except FileNotFoundError:
                pass
        return tar_path

    def collect_etw(self, since: str | None = None) -> dict[str, int]:
        """Opt-in Hyper-V ETW/WPP event-ID histogram via L1 Get-WinEvent."""
        if os.environ.get("HVLAB_ETW_ENABLED", "0") != "1":
            return {}
        since_iso = since or iso(now_utc())
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            f"$since=[datetime]::Parse('{since_iso}').ToUniversalTime();"
            "$ids=@{};"
            "foreach($lg in @('Microsoft-Windows-Hyper-V-Worker-Admin','Microsoft-Windows-Hyper-V-VmmSwitch-Admin','Microsoft-Windows-Hyper-V-VmSwitch-Admin','Microsoft-Windows-Hyper-V-VMBus-Admin')){"
            "$evs=Get-WinEvent -FilterHashtable @{LogName=$lg;StartTime=$since} -Oldest -MaxEvents 2000 -ErrorAction SilentlyContinue;"
            "foreach($e in @($evs)){ $k=[string][int]$e.Id; if($ids.ContainsKey($k)){$ids[$k]=[int]$ids[$k]+1}else{$ids[$k]=1} } };"
            "[pscustomobject]@{etw_event_ids=$ids} | ConvertTo-Json -Compress -Depth 4"
        )
        try:
            raw = self._ps_json(ps, timeout=20.0)
        except BackendError:
            return {}
        hist = raw.get("etw_event_ids")
        if not isinstance(hist, dict):
            return {}
        out: dict[str, int] = {}
        for k, v in hist.items():
            try:
                out[str(k)] = int(v)
            except (TypeError, ValueError):
                continue
        return out

    def collect_fast(
        self,
        since: str | None = None,
        last_collect: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        since_s = since or iso(now_utc())
        prev_cursors = dict(getattr(self, "_l1_cursors", None) or {})
        cursors = getattr(self, "_l1_cursors", None)
        first_call = cursors is None
        cur_json = json.dumps(cursors or {}, separators=(",", ":"))
        pcache_json = json.dumps(getattr(self, "_vmwp_cache", None) or {}, separators=(",", ":"))
        try:
            raw = self._ps_json(
                PS_COLLECT_FAST,
                {
                    "VmName": self.vm_name,
                    "CursorsJson": cur_json,
                    "SinceIso": since_s,
                    "ProcCacheJson": pcache_json,
                },
                timeout=30.0,
            )
        except BackendError:
            self._bump_stat("l1_full_collect_calls")
            return self.collect(since=since_s, include_l2=False, include_threads=False)
        latest = raw.get("latest_record_ids")
        new_cur: dict[str, int] | None = None
        if isinstance(latest, dict):
            new_cur = {str(k): int(v) for k, v in latest.items() if v is not None}
        reset_logs = [str(x) for x in as_list(raw.get("reset_logs"))]
        reset_set = set(reset_logs)
        cache_new = raw.get("vmwp_cache")
        if isinstance(cache_new, dict):
            self._vmwp_cache = {str(k): str(v) for k, v in cache_new.items() if v is not None}
        vm_state = str(raw.get("vm_state", "unknown"))
        vmms_procs = [x for x in as_list(raw.get("vmms")) if isinstance(x, dict)]
        vmwp_procs = [x for x in as_list(raw.get("vmwp")) if isinstance(x, dict)]
        vmcompute_procs = [x for x in as_list(raw.get("vmcompute")) if isinstance(x, dict)]
        vmms_pids = [x.get("id") for x in vmms_procs]
        vmwp_pids = [x.get("id") for x in vmwp_procs]
        vmcompute_pids = [x.get("id") for x in vmcompute_procs]
        dirty_logs = as_list(raw.get("dirty_logs"))
        new_dump_count = int(raw.get("new_dump_count") or 0)
        prev_l1 = (last_collect or {}).get("l1", {}) if last_collect else {}
        prev_vmms = as_list(prev_l1.get("vmms_pids"))
        prev_vmwp = as_list(prev_l1.get("vmwp_pids"))
        needs_full = (
            vm_state != "Running"
            or new_dump_count > 0
            or bool(reset_logs)
            or (bool(prev_vmms) and set(vmms_pids) != set(prev_vmms))
            or (bool(prev_vmwp) and set(vmwp_pids) != set(prev_vmwp))
            or (not first_call and bool(dirty_logs))
        )
        if needs_full:
            # CRITICAL: do NOT commit the post-poll cursors before escalation.
            # The full collect must start from the previous cursor so events
            # that triggered dirty_logs are fetched; only reset logs drop their
            # cursor and resync by time from the last successful collect.
            kept = {k: v for k, v in prev_cursors.items() if k not in reset_set}
            self._l1_cursors = kept
            resync_since = (
                getattr(self, "_last_l1_collect_iso", None) or since_s
                if reset_logs else since_s
            )
            self._bump_stat("l1_full_collect_calls")
            return self.collect(since=resync_since, include_l2=False, include_threads=False)
        if new_cur is not None:
            for lg in reset_set:
                new_cur.pop(lg, None)
            self._l1_cursors = new_cur
        self._last_l1_collect_iso = iso(now_utc())
        self._bump_stat("l1_fast_collect_hits")
        return {
            "ts": iso(),
            "since": since_s,
            "backend": "ssh",
            "guest": self.guest["id"],
            "fast_collect": True,
            "l1": {
                "raw": raw,
                "vm_name": raw.get("vm_name") or self.vm_name,
                "vm_state": vm_state,
                "vmms_pids": vmms_pids,
                "vmwp_pids": vmwp_pids,
                "vmcompute_pids": vmcompute_pids,
                "vmms_procs": vmms_procs,
                "vmwp_procs": vmwp_procs,
                "vmcompute_procs": vmcompute_procs,
                "vmwp_threads": [],
                "vmms_threads": [],
                "vmcompute_threads": [],
                "events": [],
                "truncated": False,
                "truncated_logs": [],
                "dump_files": [],
                "reset_logs": reset_logs,
                "cim_privilege_limited": bool(raw.get("cim_privilege_limited")),
                "error": None,
            },
            "l2": {"ok": False, "dmesg": []},
        }

    def iter_execute_batch(
        self,
        job_id: str,
        campaign: dict[str, Any],
        cases: list[dict[str, Any]],
        batch_idx: int,
    ) -> Iterator[dict[str, Any]]:
        if not cases:
            return
        target = str(campaign.get("target"))
        if not campaign.get("_plugin") and target not in ("synthvid", "hvcall"):
            raise BackendError(
                f"no L2 harness for target {target!r} yet "
                f"(add plugins/{target}.yaml)")
        if (
            getattr(self, "_session_active", False)
            and os.environ.get("HVLAB_L2_PERSISTENT", "1") != "0"
            and getattr(self, "_session_job_id", None) == job_id
        ):
            plugin_manifest = campaign.get("_plugin") or {}
            plugin_l2 = plugin_manifest.get("l2") or {}
            schema_defaults = (campaign.get("_schema") or {}).get("defaults") or {}
            cleanup_each_case = bool(plugin_l2.get("cleanup_each_case"))
            prepared_cases = cases
            if cleanup_each_case and schema_defaults:
                prepared_cases = []
                for c in cases:
                    params = dict(c.get("params") or {})
                    params.setdefault("_reset_defaults", schema_defaults)
                    c_out = dict(c)
                    c_out["params"] = params
                    prepared_cases.append(c_out)
            sess = getattr(self, "_l2_session", None)
            if sess is None:
                sess = L2Session(self._base, self.l2_host, job_id, campaign)
                self._l2_session = sess
            it, fresh = sess.iter_batch(campaign, prepared_cases, batch_idx)
            if fresh:
                self._bump_stat("l2_session_starts")
            else:
                self._bump_stat("l2_session_reuses")
            try:
                yield from it
            finally:
                if not sess.alive():
                    self._reset_mux(self.l2_host)
                    self._l2_session = None
            return
        tar_path = self._build_batch_tar(job_id, campaign, cases, batch_idx)
        remote_job_dir = f"/var/lib/hvlab/jobs/{job_id}"
        remote_batch_dir = f"{remote_job_dir}/batch_{batch_idx}"
        remote_progress = f"{remote_job_dir}/l2_progress.jsonl"
        remote_artifacts = f"{remote_job_dir}/artifacts"
        timeout_ms = int(campaign.get("per_case_timeout_s", 3)) * 1000
        setup_timeout_s = float(campaign.get("setup_timeout_s", 30))
        setup_timeout_ms = int(setup_timeout_s * 1000)
        inner = (
            f"set -e; rm -rf {remote_batch_dir}; mkdir -p {remote_batch_dir}; "
            f"tar -xzf - -C {remote_batch_dir}; "
            f"python3 {remote_batch_dir}/hvlab-l2run "
            f"--target {shlex.quote(target)} --module-dir {remote_batch_dir}/l2 "
            f"--cases {remote_batch_dir}/cases.jsonl --results {remote_batch_dir}/results.jsonl "
            f"--progress {remote_progress} --artifact-dir {remote_artifacts} "
            f"--job {shlex.quote(job_id)} --batch {batch_idx} "
            f"--per-case-timeout-ms {timeout_ms} --setup-timeout-ms {setup_timeout_ms}"
            + (f" --manifest {remote_batch_dir}/plugin.json"
               if campaign.get("_plugin") else "")
        )
        remote_cmd = "sudo -n bash -c " + shlex.quote(inner)
        argv = [*self._base, self.l2_host, remote_cmd]
        self._ssh_since = iso(now_utc())

        stderr_buf: list[str] = []
        err_lock = threading.Lock()
        try:
            with open(tar_path, "rb") as tar_f:
                proc = subprocess.Popen(
                    argv,
                    stdin=tar_f,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                )
        except FileNotFoundError as e:
            raise BackendError(f"ssh binary not found: {self.ssh_bin}") from e

        def _drain_err() -> None:
            assert proc.stderr is not None
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                with err_lock:
                    stderr_buf.append(chunk.decode("utf-8", "replace"))
                    # Keep bounded.
                    while sum(len(x) for x in stderr_buf) > 8192:
                        stderr_buf.pop(0)

        t = threading.Thread(target=_drain_err, daemon=True)
        t.start()

        emitted = 0
        buf = b""
        started = time.monotonic()
        # Two-stage idle watchdog: setup-sized limit until the first
        # stdout (hvlab-l2run prints _setup_done right after setup),
        # then the much shorter case-phase limit so a wedge is
        # detected in ~10s instead of ~58s. See batch_idle_timeouts.
        setup_idle, case_idle = batch_idle_timeouts(campaign)
        idle_timeout = setup_idle
        flowing = False
        hard_timeout = max(
            120.0,
            setup_timeout_s + len(cases) * (campaign.get("per_case_timeout_s", 3) + 5) + 120.0,
        )
        last_data = started
        batch_error: str | None = None
        watchdog_timeout = False
        stop_after_result = False
        # Slice 2: last op progress streamed from L2, for wedge
        # attribution when the case result itself never arrives.
        op_progress: dict[str, dict[str, Any]] = {}
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            while True:
                now = time.monotonic()
                if now - started > hard_timeout:
                    watchdog_timeout = True
                    break
                if now - last_data > idle_timeout:
                    watchdog_timeout = True
                    break
                wait = min(idle_timeout - (now - last_data), hard_timeout - (now - started))
                if wait <= 0:
                    continue
                events = sel.select(wait)
                if not events:
                    if proc.poll() is not None:
                        break
                    continue
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                last_data = time.monotonic()
                if not flowing:
                    # First stdout means setup finished; from here a
                    # silent gap is a wedged case, not setup.
                    flowing = True
                    idle_timeout = case_idle
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line_s = line.strip().decode("utf-8", "replace")
                    if not line_s:
                        continue
                    try:
                        obj = json.loads(line_s)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    if obj.get("batch_error"):
                        batch_error = str(obj["batch_error"])
                        continue
                    if obj.get("_batch_done"):
                        continue
                    if obj.get("_op_progress"):
                        sha_key = str(obj.get("case_sha256", ""))
                        rec = op_progress.setdefault(
                            sha_key, {"last_op_index": None, "op_rcs": []}
                        )
                        rec["last_op_index"] = obj.get("op_index")
                        if obj.get("phase") == "done":
                            rec["op_rcs"].append(obj.get("rc"))
                        continue
                    if "case_sha256" not in obj:
                        continue
                    emitted += 1
                    yield obj
                    if obj.get("timed_out"):
                        # L2 runner stops after a timed-out trigger; the case
                        # result itself was already yielded.
                        stop_after_result = True
                        break
                if stop_after_result:
                    break
        finally:
            sel.close()
            if watchdog_timeout or stop_after_result:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
            t.join(timeout=1)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            # Clean up staging tar/directory for this batch.
            try:
                tar_path.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                stage_dir = tar_path.parent / f"batch_{batch_idx}"
                if stage_dir.is_dir():
                    shutil.rmtree(stage_dir, ignore_errors=True)
            except OSError:
                pass

        with err_lock:
            err_text = "".join(stderr_buf)
        if batch_error:
            raise BackendError(f"L2 harness setup error: {tr(batch_error, 400)}")
        if watchdog_timeout and emitted < len(cases):
            self._reset_mux(self.l2_host)
            pending = cases[emitted]
            prog = op_progress.get(str(pending.get("case_sha256", "")), {})
            yield {
                "index": pending.get("index"),
                "case_id": pending.get("case_id"),
                "case_sha256": pending.get("case_sha256"),
                "target": target,
                "rc": 124,
                "timed_out": True,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "error": "host watchdog: no L2 result before timeout",
                "status": {},
                "l2_dmesg": [],
                "l2_dmesg_count": 0,
                "l2_dmesg_sha256": "",
                "last_op_index": prog.get("last_op_index"),
                "op_rcs": prog.get("op_rcs", []),
                "cleanup_ok": False,
                "ts": iso(),
            }
        elif not stop_after_result and proc.returncode not in (0, None) and emitted < len(cases):
            self._reset_mux(self.l2_host)
            pending = cases[emitted]
            yield {
                "index": pending.get("index"),
                "case_id": pending.get("case_id"),
                "case_sha256": pending.get("case_sha256"),
                "target": target,
                "rc": proc.returncode,
                "timed_out": False,
                "connection_lost": True,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "error": tr(err_text, 300) or f"ssh rc={proc.returncode}",
                "status": {},
                "l2_dmesg": [],
                "l2_dmesg_count": 0,
                "l2_dmesg_sha256": "",
                "ts": iso(),
            }

    def lab_status(self) -> dict[str, Any]:
        port, key = config.kdnet_settings()
        ps = r"""
$ErrorActionPreference='SilentlyContinue'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$cs = Get-CimInstance Win32_ComputerSystem
$c = Get-PSDrive C
$d = Get-PSDrive D
$pf = Get-CimInstance Win32_PageFileUsage | Select-Object -First 1
$bcd = (bcdedit /enum '{current}' 2>&1) -join "`n"
$dbgSet = (bcdedit /dbgsettings 2>&1) -join "`n"
$kdEnabled = ($bcd -match '(?m)^debug\s+Yes\s*$')
$kdType = if ($dbgSet -match '(?m)^debugtype\s+(\S+)') { $Matches[1] } else { '' }
$feat = Get-WindowsFeature -Name Containers
$dsvc = Get-Service -Name docker
$imgs = @()
if (Test-Path 'C:/Tools/docker/docker.exe') {
  $imgs = @(& 'C:/Tools/docker/docker.exe' images --format '{{.Repository}}:{{.Tag}}' 2>$null | Where-Object { $_ })
}
$vms = @(Get-VM | ForEach-Object {
  $fw = Get-VMFirmware -VMName $_.Name
  $sec = Get-VMSecurity -VMName $_.Name
  [pscustomobject]@{
    name = $_.Name
    state = [string]$_.State
    generation = $_.Generation
    cpus = $_.ProcessorCount
    dyn_mem = [bool]$_.DynamicMemoryEnabled
    assigned_mb = [math]::Round($_.MemoryAssigned / 1MB, 0)
    secureboot = [string]$fw.SecureBoot
    tpm_enabled = [bool]$sec.TpmEnabled
    checkpoints = @(Get-VMCheckpoint -VMName $_.Name | ForEach-Object { $_.Name })
  }
})
$ifeo = @{}
foreach ($exe in @('vmwp.exe','vmms.exe','vmcompute.exe')) {
  $p = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe"
  $item = Get-ItemProperty $p
  if ($item) {
    $ifeo[$exe] = [pscustomobject]@{GlobalFlag=[string]$item.GlobalFlag; PageHeapFlags=[string]$item.PageHeapFlags}
  } else {
    $ifeo[$exe] = $null
  }
}
$mm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
[pscustomobject]@{
  build = "$($cv.CurrentBuildNumber).$($cv.UBR)"
  build_lab_ex = [string]$cv.BuildLabEx
  ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
  cpus = $cs.NumberOfLogicalProcessors
  disk_c_free_gb = if ($c) { [math]::Round($c.Free / 1GB, 2) } else { -1 }
  disk_d_free_gb = if ($d) { [math]::Round($d.Free / 1GB, 2) } else { -1 }
  pagefile_mb = if ($pf) { [int]$pf.AllocatedBaseSize } else { 0 }
  kd_enabled = [bool]$kdEnabled
  kd_type = $kdType
  containers_installed = ($feat -and [string]$feat.InstallState -eq 'Installed')
  docker_running = ($dsvc -and [string]$dsvc.Status -eq 'Running')
  docker_images = $imgs
  sensitivity_raw = [pscustomobject]@{
    ifeo = $ifeo
    verify_drivers = [string]$mm.VerifyDrivers
    verify_driver_level = [string]$mm.VerifyDriverLevel
  }
  vms = $vms
} | ConvertTo-Json -Compress -Depth 6
"""
        raw = self._ps_json(ps, timeout=45.0)
        sens = parse_sensitivity_query(raw.get("sensitivity_raw") or {})
        sens["backend"] = "ssh"
        return {
            "ok": True,
            "backend": "ssh",
            "host": {
                "build": raw.get("build"),
                "build_lab_ex": raw.get("build_lab_ex"),
                "ram_gb": raw.get("ram_gb"),
                "cpus": raw.get("cpus"),
                "disk_c_free_gb": raw.get("disk_c_free_gb"),
                "disk_d_free_gb": raw.get("disk_d_free_gb"),
                "pagefile_mb": raw.get("pagefile_mb"),
                "kernel_debug": {
                    "enabled": raw.get("kd_enabled"),
                    "type": raw.get("kd_type"),
                    "port": port,
                    "key": key,
                },
                "containers": {
                    "installed": raw.get("containers_installed"),
                    "docker_running": raw.get("docker_running"),
                    "images": as_list(raw.get("docker_images")),
                },
                "sensitivity": sens,
            },
            "vms": as_list(raw.get("vms")),
            "ts": iso(),
        }

    def kd_status(self) -> dict[str, Any]:
        port, key = config.kdnet_settings()
        ps = r"""
$bcd = (bcdedit /enum '{current}' 2>&1) -join "`n"
$dbgSet = (bcdedit /dbgsettings 2>&1) -join "`n"
$dbgOn = ($bcd -match '(?m)^debug\s+Yes\s*$')
$dbgType = if ($dbgSet -match '(?m)^debugtype\s+(\S+)') { $Matches[1] } else { '' }
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class HvKdQuery {
    [DllImport("ntdll.dll")]
    public static extern int NtQuerySystemInformation(int cls, byte[] buf, int len, out int retLen);
    public static int[] Query() {
        byte[] buf = new byte[2]; int r;
        int st = NtQuerySystemInformation(0x23, buf, 2, out r);
        return new int[] { st, buf[0], buf[1] };
    }
}
"@
$k = [HvKdQuery]::Query()
[pscustomobject]@{
  debug_enabled = [bool]$dbgOn
  debug_type = $dbgType
  nt_status = $k[0]
  kernel_enabled = ($k[1] -ne 0)
  debugger_present = ($k[2] -eq 0)
} | ConvertTo-Json -Compress
"""
        raw = self._ps_json(ps, timeout=30.0)
        nt_status = raw.get("nt_status")
        return {
            "ok": True,
            "backend": "ssh",
            "debug_enabled": raw.get("debug_enabled"),
            "debug_type": raw.get("debug_type"),
            "nt_status": nt_status,
            "kernel_enabled": raw.get("kernel_enabled") if nt_status == 0 else None,
            "debugger_present": raw.get("debugger_present") if nt_status == 0 else None,
            "port": port,
            "connect_cmd": f'WinDbgX -k net:port={port},key={key} -y "{config.symbol_path()}"',
            "ts": iso(),
        }

    def containers_status(self) -> dict[str, Any]:
        ps = r"""
$ErrorActionPreference='SilentlyContinue'
$feat = Get-WindowsFeature -Name Containers
$dsvc = Get-Service -Name docker
$hns = Get-Service -Name hns
$imgs = @()
if (Test-Path 'C:/Tools/docker/docker.exe') {
  $imgs = @(& 'C:/Tools/docker/docker.exe' images --format '{{.Repository}}:{{.Tag}}' 2>$null | Where-Object { $_ })
}
[pscustomobject]@{
  installed = ($feat -and [string]$feat.InstallState -eq 'Installed')
  docker_running = ($dsvc -and [string]$dsvc.Status -eq 'Running')
  hns_running = ($hns -and [string]$hns.Status -eq 'Running')
  images = $imgs
} | ConvertTo-Json -Compress
"""
        raw = self._ps_json(ps, timeout=30.0)
        return {
            "ok": bool(raw.get("installed") and raw.get("docker_running")),
            "backend": "ssh",
            **raw,
            "ts": iso(),
        }

    def containers_smoke(self, image: str = "nanoserver") -> dict[str, Any]:
        img_tag = _container_smoke_tag(image)
        if image == "servercore":
            run_cmd = "powershell -NoProfile -Command \"[Environment]::OSVersion.VersionString\""
        else:
            run_cmd = 'cmd /c "ver"'
        probe = secrets.token_hex(4)
        ps = (
            "$ErrorActionPreference='Continue'\n"
            f"$out = (& 'C:\\Tools\\docker\\docker.exe' run --isolation=hyperv --rm --label hvlab-probe=1 --name hvprobe-{probe} {img_tag} {run_cmd} 2>&1) -join \"`n\"\n"
            f"[pscustomobject]@{{ok=($LASTEXITCODE -eq 0); rc=$LASTEXITCODE; image='{img_tag}'; isolation='hyperv'; output=$out.Trim()}} | ConvertTo-Json -Compress\n"
        )
        raw = self._ps_json(ps, timeout=120.0)
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def live_dump(self, process: str = "vmwp", out_dir: Path | None = None) -> dict[str, Any]:
        if process not in ("vmwp", "vmms", "vmcompute"):
            raise BackendError(f"unsupported process for live-dump: {process}")
        ps = (
            "$ErrorActionPreference='Stop'\n"
            f"$p = Get-Process -Name '{process}' -ErrorAction Stop | Select-Object -First 1\n"
            "$ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')\n"
            f"$dest = \"C:\\CrashDumps\\{process}-live-$ts.dmp\"\n"
            "& 'C:\\Tools\\Sysinternals\\ProcDump\\procdump64.exe' -accepteula -ma $p.Id $dest 2>&1 | Out-Null\n"
            "$f = Get-Item -LiteralPath $dest -ErrorAction Stop\n"
            f"[pscustomobject]@{{ok=$true; process='{process}'; pid=$p.Id; remote_path=$f.FullName; size=[int64]$f.Length}} | ConvertTo-Json -Compress\n"
        )
        raw = self._ps_json(ps, timeout=120.0)
        res: dict[str, Any] = {"backend": "ssh", "ts": iso(), **raw}
        if out_dir is not None and raw.get("remote_path"):
            ensure_dir(out_dir)
            wp = str(raw["remote_path"]).replace("\\", "/")
            local = Path(out_dir) / Path(wp).name
            r = subprocess.run(
                [self.scp_bin, *self.ssh_cfg, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                 f"hvlab-l1:{wp}", str(local)],
                capture_output=True, timeout=180,
            )
            if r.returncode == 0 and local.exists():
                res["local_path"] = str(local)
                res["sha256"] = file_sha256(local)
                if os.environ.get("HVLAB_KEEP_L1_LIVE_DUMPS", "0") != "1":
                    q_dest = str(raw["remote_path"]).replace("'", "''")
                    try:
                        self._ps_json(
                            f"Remove-Item -LiteralPath '{q_dest}' -Force -ErrorAction SilentlyContinue; "
                            "[pscustomobject]@{ok=$true} | ConvertTo-Json -Compress",
                            timeout=15.0,
                        )
                        res["remote_cleaned"] = True
                    except BackendError:
                        res["remote_cleaned"] = False
            else:
                res["copy_error"] = tr(r.stderr.decode("utf-8", "replace"), 200)
        return res

    def ttd_status(self) -> dict[str, Any]:
        ps = r"""
$ErrorActionPreference='SilentlyContinue'
$p = 'C:\Tools\TTD\TTD.exe'
$traces = @(Get-ChildItem -Path 'C:/CrashDumps' -Filter '*.run' -Recurse | Measure-Object).Count
[pscustomobject]@{
  installed = (Test-Path -LiteralPath $p)
  path = $p
  trace_count = [int]$traces
} | ConvertTo-Json -Compress
"""
        raw = self._ps_json(ps, timeout=20.0)
        return {"ok": bool(raw.get("installed")), "backend": "ssh", **raw, "ts": iso()}

    def ttd_capture(
        self, process: str = "vmwp", duration_s: int = 10, out_dir: Path | None = None
    ) -> dict[str, Any]:
        if process not in ("vmwp", "vmms", "vmcompute"):
            raise BackendError(f"unsupported process for ttd capture: {process}")
        dur = max(1, min(int(duration_s), 120))
        ps = (
            "$ErrorActionPreference='Stop'\n"
            f"$p = Get-Process -Name '{process}' -ErrorAction Stop | Select-Object -First 1\n"
            "$ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')\n"
            f"$dir = \"C:\\CrashDumps\\ttd-{process}-$ts\"\n"
            "New-Item -ItemType Directory -Path $dir -Force | Out-Null\n"
            "$rec = Start-Process -FilePath 'C:\\Tools\\TTD\\TTD.exe' -ArgumentList '-accepteula','-out',$dir,'-attach',$p.Id -PassThru -NoNewWindow\n"
            f"Start-Sleep -Seconds {dur}\n"
            "& 'C:\\Tools\\TTD\\TTD.exe' -stop $p.Id 2>&1 | Out-Null\n"
            "$rec.WaitForExit(30000) | Out-Null\n"
            "$run = Get-ChildItem -Path $dir -Filter '*.run' | Select-Object -First 1\n"
            "if (-not $run) { throw 'TTD did not produce a .run trace file.' }\n"
            f"[pscustomobject]@{{ok=$true; process='{process}'; pid=$p.Id; duration_s={dur}; remote_path=$run.FullName; size=[int64]$run.Length}} | ConvertTo-Json -Compress\n"
        )
        raw = self._ps_json(ps, timeout=dur + 90.0)
        res: dict[str, Any] = {"backend": "ssh", "ts": iso(), **raw}
        if out_dir is not None and raw.get("remote_path"):
            ensure_dir(out_dir)
            wp = str(raw["remote_path"]).replace("\\", "/")
            local = Path(out_dir) / Path(wp).name
            r = subprocess.run(
                [self.scp_bin, *self.ssh_cfg, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                 f"hvlab-l1:{wp}", str(local)],
                capture_output=True, timeout=300,
            )
            if r.returncode == 0 and local.exists():
                res["local_path"] = str(local)
                res["sha256"] = file_sha256(local)
            else:
                res["copy_error"] = tr(r.stderr.decode("utf-8", "replace"), 200)
        return res

    def recover(
        self, reason: str = "wedge", checkpoint: str | None = None,
        *, allow_host_wide_recovery: bool | None = None,
    ) -> dict[str, Any]:
        l2s = getattr(self, "_l2_session", None)
        if l2s is not None:
            try:
                l2s.close()
            except Exception:
                pass
            self._l2_session = None
        res: dict[str, Any] = {"backend": "ssh", "guest": self.guest["id"], "reason": reason, "ts": iso()}
        self._reset_mux(self.l2_host)
        if checkpoint and (reason in ("bugcheck", "vmwp_crash") or os.environ.get("HVLAB_RESTORE_ON_SIGNAL", "0") == "1"):
            res["checkpoint"] = self._ps_json(
                PS_CHECKPOINT_RESTORE, {"Name": checkpoint, "VmName": self.vm_name}, timeout=180.0
            )
        else:
            allow_hw = (
                bool(allow_host_wide_recovery)
                if allow_host_wide_recovery is not None
                else os.environ.get("HVLAB_ALLOW_HOST_WIDE_RECOVERY", "0") == "1"
            )
            res["recover"] = self._ps_json(
                PS_RECOVER,
                {
                    "Reason": reason,
                    "VmName": self.vm_name,
                    "SoftFirst": "1",
                    "AllowHostWideRecovery": "1" if allow_hw else "0",
                },
                timeout=180.0,
            )
            rec_obj = res.get("recover") or {}
            if rec_obj.get("l1_reboot_required"):
                from . import win_debug

                l1_rb = win_debug.l0_restart_l1_vm(l1_vm_name())
                res["l1_reboot"] = l1_rb
                rec_obj["l1_reboot"] = l1_rb
        ok_l2 = False
        deadline = time.monotonic() + 120.0
        while time.monotonic() < deadline:
            try:
                if self.guest.get("os") == "windows":
                    info = self._l2_win_ps("[pscustomobject]@{ok=$true} | ConvertTo-Json -Compress", timeout=15.0)
                    if info.get("ok"):
                        ok_l2 = True
                        break
                else:
                    rc, out, err = self._l2("echo L2_OK; date -u +%s", timeout=5.0)
                    if rc == 0 and "L2_OK" in out:
                        ok_l2 = True
                        break
            except BackendError:
                pass
            time.sleep(0.5)
        res["l2_heartbeat"] = bool(ok_l2)
        if ok_l2:
            # D-2.3: enforce the post-restore health gate inside backend.recover
            # so probe/CLI/MCP callers cannot continue after a bad restore.
            if (
                (res.get("recover") or {}).get("ok")
                or (res.get("checkpoint") or {}).get("ok")
                or (res.get("l1_reboot") or {}).get("ok")
            ):
                try:
                    gate = self.post_restore_gate()
                except Exception as exc:
                    gate = {"ok": False, "error": str(exc)}
                res["post_restore_gate"] = gate
            else:
                gate = {"ok": False}
        else:
            gate = {"ok": False}
        res["recovered"] = bool(
            ok_l2
            and gate.get("ok")
            and (
                (res.get("recover") or {}).get("ok")
                or (res.get("checkpoint") or {}).get("ok")
                or (res.get("l1_reboot") or {}).get("ok")
            )
        )
        res["ok"] = res["recovered"]
        return res

    def run_cdb_on_l1(
        self, dump_path: Path | str, *, symbol_path: str | None = None,
        commands: str = "!analyze -v; lm; ~*k; q",
        timeout: float = 180.0,
    ) -> dict[str, Any]:
        """D-3 opt-in: run cdb.exe locally on L1 and transfer only the summary."""
        local = Path(dump_path)
        remote_win = ""
        if local.exists() and local.is_file():
            remote_win = f"C:/CrashDumps/hvlab-{secrets.token_hex(4)}-{local.name}"
            r = subprocess.run(
                [self.scp_bin, *self.ssh_cfg, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                 str(local), f"hvlab-l1:{remote_win}"],
                capture_output=True, timeout=180,
            )
            if r.returncode != 0:
                return {"ok": False, "location": "l1",
                        "error": tr(r.stderr.decode("utf-8", "replace"), 200)}
        else:
            remote_win = str(dump_path).replace("\\", "/")
        sym = symbol_path or config.symbol_path()
        q_dump = str(remote_win).replace("'", "''")
        q_sym = str(sym).replace("'", "''")
        q_cmd = str(commands).replace("'", "''")
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$cdb = if (Test-Path 'C:/Tools/cdb/cdb.exe') { 'C:/Tools/cdb/cdb.exe' } "
            "elseif (Test-Path 'C:/Program Files/Windows Kits/10/Debuggers/x64/cdb.exe') "
            "{ 'C:/Program Files/Windows Kits/10/Debuggers/x64/cdb.exe' } else { 'cdb.exe' };"
            f"$out = & $cdb -z '{q_dump}' -y '{q_sym}' -c '{q_cmd}' 2>&1 | Out-String;"
            "[pscustomobject]@{ok=$true; text=$out} | ConvertTo-Json -Compress"
        )
        uploaded_temp = local.exists() and local.is_file()
        try:
            with self._l1_cdb_lock:
                raw = self._ps_json(ps, timeout=timeout)
        except BackendError as exc:
            return {"ok": False, "location": "l1", "error": str(exc)}
        finally:
            if uploaded_temp and remote_win:
                try:
                    self._ps_json(
                        f"Remove-Item -LiteralPath '{q_dump}' -Force -ErrorAction SilentlyContinue; "
                        "[pscustomobject]@{ok=$true} | ConvertTo-Json -Compress",
                        timeout=15.0,
                    )
                except BackendError:
                    pass
        text = str(raw.get("text") or "")
        return {
            "ok": bool(raw.get("ok")),
            "location": "l1",
            "text": text[-16384:],
            "excerpt": text[-8192:],
            "remote_dump_path": remote_win,
        }

    def post_restore_gate(self) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        l2_ok = False
        time_ok = False
        time_detail = "unavailable"
        runner_ok = False
        try:
            if self.guest.get("os") == "windows":
                win_info = self._l2_win_ps(
                    "$d=Test-Path 'C:\\ProgramData\\hvlab'; "
                    "$r=Test-Path 'C:\\ProgramData\\hvlab\\hvlab-l2run.py'; "
                    "[pscustomobject]@{ok=$true; workdir=$d; runner=$r} | ConvertTo-Json -Compress",
                    timeout=15.0,
                )
                l2_ok = bool(win_info.get("ok"))
                # Windows guest (l2-win) runs probes under C:\Windows\Temp and does not
                # require hvlab-l2run.py to be pre-staged.
                runner_ok = l2_ok
                time_ok = l2_ok
                time_detail = "windows" if l2_ok else "unavailable"
                l2_epoch = None
                out = ""
            else:
                rc, out, err = self._l2(
                    "echo L2_OK; date -u +%s; "
                    "test -d /var/lib/hvlab && echo WORKDIR_OK; "
                    "(command -v python3 >/dev/null && (find /var/lib/hvlab -name hvlab-l2run -type f -print -quit 2>/dev/null | grep -q . || test -f /tmp/hvlab-l2run)) && echo RUNNER_OK",
                    timeout=10.0,
                )
                l2_ok = rc == 0 and "L2_OK" in out
                runner_ok = rc == 0 and "RUNNER_OK" in out and "WORKDIR_OK" in out
            l2_epoch = None
            for line in out.splitlines():
                line = line.strip()
                if line.isdigit():
                    l2_epoch = float(line)
            try:
                l1_epoch = None
                rc2, out2, _ = self._ssh(
                    "hvlab-l1",
                    ps_encoded_command("[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()"),
                    timeout=8.0,
                )
                if rc2 == 0:
                    for tok in out2.split():
                        if tok.strip().isdigit():
                            l1_epoch = float(tok.strip())
                            break
                if l2_epoch is not None and l1_epoch is not None:
                    skew = abs(l1_epoch - l2_epoch)
                    time_ok = skew <= 2.5
                    time_detail = f"{skew:.2f}s"
            except Exception:
                pass
        except BackendError as exc:
            checks.append({"name": "ssh_l2", "ok": False, "detail": str(exc)[:200]})
        checks = [
            {"name": "ssh_l2", "ok": bool(l2_ok)},
            {"name": "time_sync", "ok": bool(time_ok), "detail": time_detail},
            {"name": "workdir_runner", "ok": bool(runner_ok)},
        ]
        ok = all(c["ok"] for c in checks)
        return {"ok": ok, "backend": "ssh", "checks": checks,
                "error": None if ok else "post-restore gate failed", "ts": iso()}

    def checkpoint_prune(
        self, max_snapshots: int = 3, max_avhdx_gb: float = 20.0
    ) -> dict[str, Any]:
        vm = self.vm_name.replace("'", "''")
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            f"$vm='{vm}';"
            "$avhdx=@(Get-ChildItem -Path 'C:/ProgramData/Microsoft/Windows/Hyper-V' -Filter '*.avhdx' -Recurse -ErrorAction SilentlyContinue "
            " | Where-Object { $_.Length -gt 0 } | Measure-Object -Property Length -Sum);"
            "$gb=[math]::Round(([int64]$avhdx.Sum)/1GB,3);"
            "$cps=@(Get-VMCheckpoint -VMName $vm | Sort-Object CreationTime);"
            f"$keep=[int]{int(max_snapshots)};"
            f"if ($gb -gt {float(max_avhdx_gb)}) {{ $keep=[Math]::Min($keep,1) }};"
            "$removed=@();"
            "while($cps.Count -gt $keep){ "
            "  $old=$cps[0]; $removed+=[string]$old.Name; "
            "  Remove-VMCheckpoint -VMName $vm -Name $old.Name -Confirm:$false; "
            "  $cps=@(Get-VMCheckpoint -VMName $vm | Sort-Object CreationTime) };"
            f"[pscustomobject]@{{ok=$true;removed=$removed;avhdx_gb=$gb;threshold_gb={float(max_avhdx_gb)};keep=$keep}} | ConvertTo-Json -Compress"
        )
        try:
            raw = self._ps_json(ps, timeout=90.0)
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "ts": iso()}
        raw["changed"] = bool(raw.get("removed"))
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def checkpoint_delete(self, names: list[str]) -> dict[str, Any]:
        names = [str(n) for n in names if str(n).strip()]
        if not names:
            return {"ok": True, "removed": [], "ts": iso()}
        vm = self.vm_name.replace("'", "''")
        qnames = ",".join("'" + n.replace("'", "''") + "'" for n in names)
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            f"$vm='{vm}'; $removed=@();"
            f"foreach($n in @({qnames})){{ "
            "  $cp=Get-VMCheckpoint -VMName $vm -Name $n -ErrorAction SilentlyContinue;"
            "  if($cp){ Remove-VMCheckpoint -VMName $vm -Name $n -Confirm:$false; $removed+=$n } };"
            "[pscustomobject]@{ok=$true;removed=$removed} | ConvertTo-Json -Compress"
        )
        try:
            raw = self._ps_json(ps, timeout=90.0)
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "ts": iso()}
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def reap_orphan_containers(
        self, label_prefix: str = "hvlab-", ttl_s: int = 3600, dry_run: bool = False
    ) -> dict[str, Any]:
        """D-4: reap hvlab-/hvprobe- labelled orphan containers after TTL."""
        pref = str(label_prefix).replace("'", "''")
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$removed=@(); $found=@();"
            f"$ttl={int(ttl_s)}; $dry={1 if dry_run else 0};"
            "$docker='C:/Tools/docker/docker.exe';"
            "if (Test-Path $docker) {"
            f"  foreach($flt in @('label=hvlab-probe=1','label={pref}','name=hvprobe-')) {{"
            "    $rows = & $docker ps -a --filter $flt --format '{{.ID}}|{{.CreatedAt}}|{{.Names}}' 2>$null;"
            "    foreach ($r in @($rows)) {"
            "      if (-not $r) { continue }"
            "      $parts = ([string]$r).Split('|'); if ($parts.Count -lt 3) { continue }"
            "      $cid=$parts[0]; $created=$parts[1]; $name=$parts[2];"
            "      if ($found -notcontains $cid) { $found += $cid }"
            "      $age=-1;"
            "      try { $iso=$created; if($iso.Length -ge 19){ $iso=$iso.Substring(0,19) };"
            "        $dt=[datetime]::ParseExact($iso,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture);"
            "        $age=((Get-Date).ToUniversalTime() - $dt.ToUniversalTime()).TotalSeconds }"
            "      catch { try { $age=((Get-Date) - [datetime]::Parse($created)).TotalSeconds } catch { $age=-1 } }"
            "      if ($age -ge 0 -and $age -gt $ttl) {"
            "        if (-not $dry) { & $docker rm -f $cid 2>$null | Out-Null }"
            "        $removed += [pscustomobject]@{id=$cid;name=$name;age_s=[int]$age;source='docker'} } } } };"
            "$hcs=@();"
            "if (Get-Command hcsdiag -ErrorAction SilentlyContinue) {"
            "  foreach($line in @(& hcsdiag list 2>$null)) {"
            "    $ls=[string]$line;"
            f"    if ($ls.Contains('{pref}') -or $ls.Contains('hvprobe-')) {{"
            "      $hcs += $ls;"
            "      $id=($ls.Trim() -split '\\s+')[0];"
            "      if (-not $dry -and $id) { & hcsdiag kill $id 2>$null | Out-Null; $removed += [pscustomobject]@{id=$id;name=$ls;age_s=-1;source='hcsdiag'} }"
            "    } } }"
            "[pscustomobject]@{ok=$true; found=$found; removed=$removed; removed_count=$removed.Count; hcsdiag_matches=$hcs; dry_run=[bool]$dry} | ConvertTo-Json -Compress -Depth 5"
        )
        try:
            raw = self._ps_json(ps, timeout=60.0)
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "ts": iso()}
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def l1_storage_status(self) -> dict[str, Any]:
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$c=Get-PSDrive C; $free=if($c){[math]::Round($c.Free/1GB,3)}else{-1};"
            "function DirBytes($p){ $s=0; if(Test-Path $p){ $s=[int64](Get-ChildItem -Path $p -File -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum }; return $s };"
            "$md=DirBytes 'C:/Windows/Minidump';"
            "$wer=DirBytes 'C:/ProgramData/Microsoft/Windows/WER';"
            "$av=0; if(Test-Path 'C:/ProgramData/Microsoft/Windows/Hyper-V'){ $av=[int64](Get-ChildItem -Path 'C:/ProgramData/Microsoft/Windows/Hyper-V' -Filter '*.avhdx' -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum };"
            "[pscustomobject]@{ok=$true;free_gb=$free;minidump_bytes=$md;wer_bytes=$wer;avhdx_bytes=$av} | ConvertTo-Json -Compress"
        )
        try:
            raw = self._ps_json(ps, timeout=60.0)
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "ts": iso()}
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def prune_l1_storage(self, keep_days: float = 7.0, dry_run: bool = False) -> dict[str, Any]:
        days = max(0.0, float(keep_days))
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            f"$cut=(Get-Date).AddDays(-{days});"
            "$roots=@('C:/Windows/Minidump','C:/ProgramData/Microsoft/Windows/WER','C:/CrashDumps');"
            "$removed=@(); $freed=[int64]0;"
            "foreach($root in $roots){ if(-not (Test-Path $root)){ continue };"
            "  foreach($f in @(Get-ChildItem -Path $root -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut })){"
            f"    if (-not {1 if dry_run else 0}) {{ Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }}"
            "    $freed += [int64]$f.Length; $removed += $f.FullName } };"
            "[pscustomobject]@{ok=$true;removed=$removed;removed_count=$removed.Count;freed_bytes=$freed;dry_run=[" + ("true" if dry_run else "false") + "]} | ConvertTo-Json -Compress -Depth 4"
        )
        try:
            raw = self._ps_json(ps, timeout=90.0)
        except BackendError as exc:
            return {"ok": False, "error": str(exc), "ts": iso()}
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def checkpoint_list(self) -> dict[str, Any]:
        ps = (
            "$ErrorActionPreference='Stop'\n"
            f"$vm = '{self.vm_name.replace(chr(39), chr(39)*2)}'\n"
            "try {\n"
            "  $cps = @(Get-VMCheckpoint -VMName $vm | Sort-Object CreationTime | ForEach-Object {\n"
            "    [pscustomobject]@{\n"
            "      name = [string]$_.Name\n"
            "      type = [string]$_.SnapshotType\n"
            "      created_at = $_.CreationTime.ToUniversalTime().ToString('o')\n"
            "    }\n"
            "  })\n"
            "  [pscustomobject]@{ok=$true; vm_name=$vm; checkpoints=$cps} | ConvertTo-Json -Compress -Depth 4\n"
            "} catch {\n"
            "  [pscustomobject]@{ok=$false; vm_name=$vm; error=$_.Exception.Message} | ConvertTo-Json -Compress\n"
            "}\n"
        )
        raw = self._ps_json(ps, timeout=30.0)
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        return raw

    def set_lab_mode(
        self, mode: str = "status", kd_transport: str = "net", allow_reboot: bool = False
    ) -> dict[str, Any]:
        if mode not in ("status", "fuzz", "clean"):
            raise BackendError(f"unsupported lab mode: {mode}")
        if kd_transport not in ("net", "serial"):
            raise BackendError(f"unsupported kd_transport: {kd_transport}")
        ps = (
            "$ErrorActionPreference='Stop'\n"
            "try {\n"
            "  $global:LASTEXITCODE = 0\n"
            f"  $raw = (& 'C:\\Tools\\Set-LabMode.ps1' -Mode '{mode}' -KdTransport '{kd_transport}' 2>&1) -join \"`n\"\n"
            "  $exitCode = $LASTEXITCODE\n"
            "  $parsed = $null\n"
            "  try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }\n"
            f"  [pscustomobject]@{{ok=$true; exit_code=$exitCode; mode='{mode}'; kd_transport='{kd_transport}'; "
            f"reboot_required={'$true' if mode != 'status' else '$false'}; parsed=$parsed; raw=$raw.Substring(0, [Math]::Min(1000, $raw.Length))}} | ConvertTo-Json -Compress -Depth 6\n"
            "} catch {\n"
            f"  [pscustomobject]@{{ok=$false; mode='{mode}'; error=$_.Exception.Message}} | ConvertTo-Json -Compress\n"
            "}\n"
        )
        raw = self._ps_json(ps, timeout=60.0)
        raw["backend"] = "ssh"
        raw["ts"] = iso()
        if raw.get("ok") and raw.get("exit_code") != 0:
            raw.update(
                ok=False, reboot_required=False,
                error=f"Set-LabMode.ps1 returned exit code {raw.get('exit_code')}",
            )
        if mode in ("fuzz", "clean") and raw.get("ok") and allow_reboot:
            try:
                self._ps_json(
                    "Start-Sleep -Milliseconds 300; Restart-Computer -Force; "
                    "[pscustomobject]@{ok=$true; reboot_triggered=$true} | ConvertTo-Json -Compress",
                    timeout=15.0,
                )
            except BackendError:
                pass
            raw["reboot_triggered"] = True
            raw["reboot_required"] = False
        return raw

    def capture_screen(
        self, vm_name: str = "HVLab-L1", out_dir: Path | None = None
    ) -> dict[str, Any]:
        # L2 VM thumbnails can be captured directly via elevated L1 SSH (no L0 UAC needed).
        if any(guest["vm_name"] == vm_name for guest in config.GUESTS.values()):
            vm_esc = vm_name.replace("'", "''")
            ps = (
                "$ErrorActionPreference='Stop'\n"
                "try {\n"
                "  $ns = 'root/virtualization/v2'\n"
                f"  $cs = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter \"ElementName='{vm_esc}'\" | Select-Object -First 1\n"
                "  if (-not $cs) { throw 'VM not found on L1' }\n"
                "  $vs = Get-CimAssociatedInstance -InputObject $cs -Association Msvm_SettingsDefineState -ResultClassName Msvm_VirtualSystemSettingData | Select-Object -First 1\n"
                "  $svc = Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService\n"
                "  $w = [uint16]640; $h = [uint16]480\n"
                "  $th = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{TargetSystem=$vs; WidthPixels=$w; HeightPixels=$h}\n"
                "  if ($th.ReturnValue -ne 0) { throw ('GetVirtualSystemThumbnailImage rc=' + $th.ReturnValue) }\n"
                "  Add-Type -AssemblyName System.Drawing\n"
                "  $bmp = [Drawing.Bitmap]::new([int]$w, [int]$h, [Drawing.Imaging.PixelFormat]::Format16bppRgb565)\n"
                "  try {\n"
                "    $rect = New-Object Drawing.Rectangle(0, 0, [int]$w, [int]$h)\n"
                "    $data = $bmp.LockBits($rect, [Drawing.Imaging.ImageLockMode]::WriteOnly, $bmp.PixelFormat)\n"
                "    try {\n"
                "      $px = [byte[]]$th.ImageData\n"
                "      [Runtime.InteropServices.Marshal]::Copy($px, 0, $data.Scan0, [Math]::Min($px.Length, [Math]::Abs($data.Stride) * [int]$h))\n"
                "    } finally { $bmp.UnlockBits($data) }\n"
                "    $ms = New-Object IO.MemoryStream\n"
                "    try {\n"
                "      $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)\n"
                "      $b64 = [Convert]::ToBase64String($ms.ToArray())\n"
                "    } finally { $ms.Dispose() }\n"
                "  } finally { $bmp.Dispose() }\n"
                f"  [pscustomobject]@{{ok=$true; vm_name='{vm_esc}'; width=[int]$w; height=[int]$h; png_b64=$b64}} | ConvertTo-Json -Compress\n"
                "} catch {\n"
                f"  [pscustomobject]@{{ok=$false; vm_name='{vm_esc}'; error=$_.Exception.Message}} | ConvertTo-Json -Compress\n"
                "}\n"
            )
            raw = self._ps_json(ps, timeout=30.0)
            if not raw.get("ok"):
                return {"ok": False, "backend": "ssh", "vm_name": vm_name, "error": raw.get("error"), "ts": iso()}
            try:
                png_bytes = base64.b64decode(str(raw.get("png_b64") or ""), validate=True)
            except ValueError:
                png_bytes = b""
            if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
                return {
                    "ok": False, "backend": "ssh", "vm_name": vm_name,
                    "error": "invalid screenshot PNG", "ts": iso(),
                }
            dest_dir = Path(out_dir) if out_dir is not None else (config.state_dir() / "screens")
            ensure_dir(dest_dir)
            dest = dest_dir / f"{vm_name}-screen.png"
            dest.write_bytes(png_bytes)
            return {
                "ok": True,
                "backend": "ssh",
                "vm_name": vm_name,
                "width": raw.get("width"),
                "height": raw.get("height"),
                "local_path": str(dest),
                "size": len(png_bytes),
                "sha256": file_sha256(dest),
                "ts": iso(),
            }
        from . import win_debug

        res = win_debug.capture_lab_screen(vm_name=vm_name, out_dir=out_dir)
        res["backend"] = "ssh"
        res["ts"] = iso()
        return res

    @staticmethod
    def _normalize_probe_files(files: list[dict[str, Any]] | None) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for f in files or []:
            if not isinstance(f, dict):
                continue
            name = validate_probe_file_name(f.get("name"))
            if "content_b64" in f and f["content_b64"] is not None:
                b64 = str(f["content_b64"])
                try:
                    base64.b64decode(b64, validate=True)
                except ValueError as exc:
                    raise ValueError(f"invalid base64 for staged file {name!r}") from exc
            else:
                raw_txt = str(f.get("content") or "")
                b64 = base64.b64encode(raw_txt.encode("utf-8")).decode("ascii")
            out.append({"name": name, "b64": b64})
        return out

    def run_probe(
        self,
        *,
        target: str,
        kind: str,
        argv: list[str] | None = None,
        lang: str | None = None,
        code: str | None = None,
        files: list[dict[str, Any]] | None = None,
        cflags: list[str] | None = None,
        settle_ms: int = 0,
        timeout_s: float = 30.0,
        probe_id: str | None = None,
    ) -> dict[str, Any]:
        if target not in PROBE_TARGETS:
            raise BackendError(f"unsupported probe target: {target}")
        if kind not in PROBE_KINDS:
            raise BackendError(f"unsupported probe kind: {kind}")
        safe_cflags = validate_probe_cflags(cflags)
        eff_settle_ms = max(0, min(int(settle_ms or 0), 10000))
        eff_lang = str(lang or "").strip().lower()
        if kind == "script":
            if target == "container:nanoserver":
                if not eff_lang:
                    eff_lang = "cmd"
                if eff_lang == "ps1":
                    raise ValueError(
                        "container:nanoserver does not include powershell; "
                        "use lang='cmd' or target='container:servercore'"
                    )
            elif target == "l2-win":
                if not eff_lang:
                    eff_lang = "ps1"
                if eff_lang == "sh":
                    raise ValueError(
                        "lang='sh' is not supported on l2-win; use lang='ps1', 'cmd', 'bat', or 'py'"
                    )
            elif target == "container:servercore":
                if not eff_lang:
                    eff_lang = "ps1"
                if eff_lang == "sh":
                    raise ValueError(
                        "lang='sh' is not supported on container:servercore; use lang='ps1', 'cmd', 'bat', or 'py'"
                    )
            elif not eff_lang:
                eff_lang = "sh"
        pid = re.sub(r"[^A-Za-z0-9_.-]", "_", probe_id or f"p-{int(time.time()*1000)}")
        norm_files = self._normalize_probe_files(files)
        t_out = max(1.0, min(float(timeout_s), 300.0))
        payload = {
            "probe_id": pid,
            "target": target,
            "kind": kind,
            "argv": [str(a) for a in (argv or [])],
            "lang": eff_lang,
            "code": code or "",
            "files": norm_files,
            "cflags": safe_cflags,
            "settle_ms": eff_settle_ms,
            "timeout_s": t_out,
        }
        if target in ("l2", "l2-vtpm"):
            return self._run_probe_linux(payload, t_out)
        if target == "l2-win":
            return self._run_probe_windows_guest(payload, t_out)
        image = target.split(":", 1)[1]
        return self._run_probe_container(image, payload, t_out)

    def _compile_c_exec_on_host(self, payload: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        """Cross-compile a Linux c_exec probe statically on L0/WSL when guest lacks gcc."""
        host_gcc = shutil.which("gcc")
        if not host_gcc:
            return {
                "ok": False,
                "status": "toolchain_missing",
                "exit_code": None,
                "duration_ms": 0,
                "stdout": "",
                "stderr": "gcc not found on guest or host\n",
                "dmesg_diff": "",
                "timed_out": False,
            }
        with tempfile.TemporaryDirectory(prefix="hvlab-cc-") as td:
            root = Path(td)
            sources: list[str] = []
            for f in payload.get("files") or []:
                dst = root / str(f["name"])
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(base64.b64decode(f["b64"]))
                if str(f["name"]).endswith(".c"):
                    sources.append(str(dst))
            if payload.get("code"):
                src = root / "probe.c"
                src.write_text(str(payload["code"]), encoding="utf-8")
                sources.insert(0, str(src))
            if not sources:
                return {
                    "ok": False,
                    "status": "setup_error",
                    "exit_code": None,
                    "duration_ms": 0,
                    "stdout": "",
                    "stderr": "no .c source provided for c_exec\n",
                    "dmesg_diff": "",
                    "timed_out": False,
                }
            exe = root / "probe"
            cflags = list(payload.get("cflags") or [])
            cmd = [host_gcc, "-O2", "-Wall", *sources, *cflags, "-static", "-o", str(exe)]
            c = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=60.0)
            if c.returncode != 0:
                return {
                    "ok": False,
                    "status": "compile_error",
                    "exit_code": c.returncode,
                    "duration_ms": 0,
                    "stdout": c.stdout[-16384:],
                    "stderr": c.stderr[-16384:],
                    "dmesg_diff": "",
                    "timed_out": False,
                    "compiled_on": "host",
                }
            bin_b64 = base64.b64encode(exe.read_bytes()).decode("ascii")
        exec_payload = {
            **payload,
            "kind": "cmd",
            "argv": ["./__hvlab_host_bin__", *list(payload.get("argv") or [])],
            "files": [
                *(payload.get("files") or []),
                {"name": "__hvlab_host_bin__", "b64": bin_b64, "chmod": "0755"},
            ],
        }
        res = self._run_probe_linux_exec(exec_payload, timeout_s)
        res["kind"] = "c_exec"
        res["compiled_on"] = "host"
        return res

    def _run_probe_linux(self, payload: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        res = self._run_probe_linux_exec(payload, timeout_s)
        if (
            payload["kind"] == "c_exec"
            and res.get("status") == "toolchain_missing"
            and os.environ.get("HVLAB_PROBE_HOST_CC", "1") != "0"
        ):
            return self._compile_c_exec_on_host(payload, timeout_s)
        return res

    def _run_probe_linux_exec(self, payload: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        spec_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        py_driver = (
            "import base64, json, os, shutil, subprocess, time\n"
            f"spec = json.loads(base64.b64decode('{spec_b64}').decode('utf-8'))\n"
            "root = '/tmp/hvlab-probe-' + spec['probe_id']\n"
            "os.makedirs(root, exist_ok=True)\n"
            "def dmesg_lines():\n"
            "    try:\n"
            "        r = subprocess.run(['sudo', '-n', 'dmesg'], capture_output=True, text=True, timeout=5)\n"
            "        return r.stdout.splitlines() if r.returncode == 0 else []\n"
            "    except Exception:\n"
            "        return []\n"
            "def emit(obj):\n"
            "    print(json.dumps(obj, ensure_ascii=False))\n"
            "t0 = time.monotonic()\n"
            "dm_before = dmesg_lines()\n"
            "status = 'ok'; rc = 0; stdout = ''; stderr = ''; timed_out = False; loaded_mod = None\n"
            "try:\n"
            "    extra_c = []\n"
            "    for f in spec.get('files', []):\n"
            "        dst = os.path.join(root, f['name'])\n"
            "        os.makedirs(os.path.dirname(dst), exist_ok=True)\n"
            "        with open(dst, 'wb') as fp:\n"
            "            fp.write(base64.b64decode(f['b64']))\n"
            "        if f.get('chmod'):\n"
            "            os.chmod(dst, int(str(f['chmod']), 8))\n"
            "        if f['name'].endswith('.c'):\n"
            "            extra_c.append(dst)\n"
            "    kind = spec['kind']\n"
            "    tout = float(spec['timeout_s'])\n"
            "    argv = list(spec.get('argv') or [])\n"
            "    cflags = list(spec.get('cflags') or [])\n"
            "    settle_ms = int(spec.get('settle_ms') or 0)\n"
            "    if kind == 'cmd':\n"
            "        if not argv: raise ValueError('argv required for kind=cmd')\n"
            "        r = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=tout)\n"
            "        rc, stdout, stderr = r.returncode, r.stdout, r.stderr\n"
            "    elif kind == 'script':\n"
            "        lang = spec.get('lang') or 'sh'\n"
            "        ext = {'py': '.py', 'sh': '.sh'}.get(lang)\n"
            "        if not ext: raise ValueError(f'unsupported linux script lang: {lang}')\n"
            "        sp = os.path.join(root, 'probe' + ext)\n"
            "        with open(sp, 'w', encoding='utf-8') as fp: fp.write(spec.get('code') or '')\n"
            "        cmd = ['python3', sp] if lang == 'py' else ['bash', sp]\n"
            "        cmd.extend(argv)\n"
            "        r = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=tout)\n"
            "        rc, stdout, stderr = r.returncode, r.stdout, r.stderr\n"
            "    elif kind == 'c_exec':\n"
            "        if not shutil.which('gcc'):\n"
            "            status, rc, stderr = 'toolchain_missing', None, 'gcc not installed on guest\\n'\n"
            "        else:\n"
            "            sources = []\n"
            "            if spec.get('code'):\n"
            "                src = os.path.join(root, 'probe.c')\n"
            "                with open(src, 'w', encoding='utf-8') as fp: fp.write(spec['code'])\n"
            "                sources.append(src)\n"
            "            for p in extra_c:\n"
            "                if p not in sources: sources.append(p)\n"
            "            if not sources: raise ValueError('no .c source provided for c_exec')\n"
            "            exe = os.path.join(root, 'probe')\n"
            "            gcc_cmd = ['gcc', '-O2', '-Wall', *sources, *cflags, '-o', exe]\n"
            "            c = subprocess.run(gcc_cmd, cwd=root, capture_output=True, text=True, timeout=min(60.0, max(15.0, tout)))\n"
            "            if c.returncode != 0:\n"
            "                status, rc, stdout, stderr = 'compile_error', c.returncode, c.stdout, c.stderr\n"
            "            else:\n"
            "                r = subprocess.run([exe, *argv], cwd=root, capture_output=True, text=True, timeout=tout)\n"
            "                rc, stdout, stderr = r.returncode, r.stdout, r.stderr\n"
            "    elif kind == 'c_kmod':\n"
            "        kdir = f'/lib/modules/{os.uname().release}/build'\n"
            "        has_make = bool(shutil.which('make'))\n"
            "        has_gcc = bool(shutil.which('gcc'))\n"
            "        if not has_make or not has_gcc:\n"
            "            miss = [n for n, ok in (('make', has_make), ('gcc', has_gcc)) if not ok]\n"
            "            hdr = 'present' if os.path.isdir(kdir) else 'missing'\n"
            "            status, rc = 'toolchain_missing', None\n"
            "            stderr = f\"missing guest build tools: {', '.join(miss)} (kernel headers: {hdr})\\n\"\n"
            "        else:\n"
            "            mod = 'hvprobe_' + spec['probe_id'].replace('-', '_').replace('.', '_')[:24]\n"
            "            src = os.path.join(root, mod + '.c')\n"
            "            mk = os.path.join(root, 'Makefile')\n"
            "            with open(src, 'w', encoding='utf-8') as fp: fp.write(spec.get('code') or '')\n"
            "            with open(mk, 'w', encoding='utf-8') as fp: fp.write(f'obj-m += {mod}.o\\n')\n"
            "            c = subprocess.run(['make', '-C', kdir, f'M={root}', 'modules'], cwd=root, capture_output=True, text=True, timeout=90.0)\n"
            "            if c.returncode != 0:\n"
            "                status, rc, stdout, stderr = 'compile_error', c.returncode, c.stdout, c.stderr\n"
            "            else:\n"
            "                ko = os.path.join(root, mod + '.ko')\n"
            "                r = subprocess.run(['sudo', '-n', 'insmod', ko, *argv], cwd=root, capture_output=True, text=True, timeout=tout)\n"
            "                rc, stdout, stderr = r.returncode, r.stdout, r.stderr\n"
            "                if rc == 0:\n"
            "                    loaded_mod = mod\n"
            "                    if settle_ms > 0:\n"
            "                        time.sleep(settle_ms / 1000.0)\n"
            "                else:\n"
            "                    low_err = (stderr or '').lower()\n"
            "                    if ('key was rejected' in low_err or 'required key not available' in low_err or 'operation not permitted' in low_err):\n"
            "                        status = 'mok_signature_required'\n"
            "    if status == 'ok' and rc != 0:\n"
            "        status = 'nonzero_exit'\n"
            "except subprocess.TimeoutExpired as e:\n"
            "    status = 'timeout'; rc = None; timed_out = True\n"
            "    stdout = (e.stdout.decode('utf-8', 'replace') if isinstance(e.stdout, bytes) else (e.stdout or ''))\n"
            "    stderr = (e.stderr.decode('utf-8', 'replace') if isinstance(e.stderr, bytes) else (e.stderr or '')) + '\\nprobe timed out\\n'\n"
            "except Exception as e:\n"
            "    status = 'setup_error'; rc = None; stderr = f'{type(e).__name__}: {e}\\n'\n"
            "finally:\n"
            "    if loaded_mod:\n"
            "        try: subprocess.run(['sudo', '-n', 'rmmod', loaded_mod], capture_output=True, timeout=10)\n"
            "        except Exception: pass\n"
            "    dm_after = dmesg_lines()\n"
            "    if dm_before and dm_after[:len(dm_before)] == dm_before:\n"
            "        dm_diff = dm_after[len(dm_before):]\n"
            "    elif dm_before:\n"
            "        last = dm_before[-1]\n"
            "        idx = next((i for i in range(len(dm_after) - 1, -1, -1) if dm_after[i] == last), -1)\n"
            "        dm_diff = dm_after[idx + 1:] if idx >= 0 else dm_after[-50:]\n"
            "    else:\n"
            "        dm_diff = dm_after[-50:]\n"
            "    shutil.rmtree(root, ignore_errors=True)\n"
            "emit({\n"
            "    'ok': status == 'ok',\n"
            "    'status': status,\n"
            "    'exit_code': rc,\n"
            "    'duration_ms': int((time.monotonic() - t0) * 1000),\n"
            "    'stdout': stdout[-65536:],\n"
            "    'stderr': stderr[-65536:],\n"
            "    'dmesg_diff': '\\n'.join(dm_diff)[-32768:],\n"
            "    'timed_out': timed_out,\n"
            "})\n"
        )
        ssh_timeout = timeout_s + (95.0 if payload["kind"] in ("c_exec", "c_kmod") else 20.0) + (payload["settle_ms"] / 1000.0)
        try:
            rc, out, err = self._ssh(
                self.l2_host, "python3 -", timeout=ssh_timeout, input_bytes=py_driver.encode("utf-8")
            )
        except BackendError as e:
            err_s = str(e)
            is_conn_err = _is_ssh_connect_error(err_s)
            is_timeout = ("timed out" in err_s.lower()) and not is_conn_err
            if is_conn_err:
                self._reset_mux(self.l2_host)
            return {
                "ok": False,
                "backend": "ssh",
                "target": payload["target"],
                "kind": payload["kind"],
                "status": "timeout" if is_timeout else "guest_unreachable",
                "exit_code": None,
                "duration_ms": int(timeout_s * 1000) if is_timeout else 0,
                "stdout": "",
                "stderr": err_s,
                "dmesg_diff": "",
                "timed_out": is_timeout,
            }
        if rc != 0 and "{" not in out:
            raw_err = tr(err or out, 1000)
            if rc == 255:
                self._reset_mux(self.l2_host)
                if not raw_err:
                    raw_err = (
                        f"ssh {self.l2_host} exited rc=255 with empty stderr "
                        "(guest unreachable or dropped SSH ControlMaster socket)"
                    )
                return {
                    "ok": False,
                    "backend": "ssh",
                    "target": payload["target"],
                    "kind": payload["kind"],
                    "status": "guest_unreachable",
                    "exit_code": rc,
                    "duration_ms": 0,
                    "stdout": out[-4096:],
                    "stderr": raw_err,
                    "dmesg_diff": "",
                    "timed_out": False,
                }
            return {
                "ok": False,
                "backend": "ssh",
                "target": payload["target"],
                "kind": payload["kind"],
                "status": "setup_error",
                "exit_code": rc,
                "duration_ms": 0,
                "stdout": out[-4096:],
                "stderr": raw_err,
                "dmesg_diff": "",
                "timed_out": False,
            }
        parsed = self._parse_json(out, self.l2_host)
        parsed["backend"] = "ssh"
        parsed["target"] = payload["target"]
        parsed["kind"] = payload["kind"]
        return parsed

    @staticmethod
    def _ps_quote_arg_helper() -> str:
        return (
            "function Quote-WinArg([string]$a) {\n"
            "  if ($null -eq $a -or $a -eq '') { return '\"\"' }\n"
            "  if ($a -notmatch '[\\s\"]') { return $a }\n"
            "  $e = $a -replace '(\\\\*)\"', '$1$1\\\"'\n"
            "  $e = $e -replace '(\\\\+)$', '$1$1'\n"
            "  return '\"' + $e + '\"'\n"
            "}\n"
            "function Invoke-ProcDirect([string]$exe, [AllowEmptyCollection()][string[]]$argsArr, [string]$cwd, [int]$timeoutMs) {\n"
            "  $psi = New-Object System.Diagnostics.ProcessStartInfo\n"
            "  $psi.FileName = $exe\n"
            "  $cleanArgs = @()\n"
            "  if ($null -ne $argsArr) {\n"
            "    foreach ($item in $argsArr) {\n"
            "      if ($null -ne $item) { $cleanArgs += [string]$item }\n"
            "    }\n"
            "  }\n"
            "  $psi.Arguments = if ($cleanArgs.Count -gt 0) { (($cleanArgs | ForEach-Object { Quote-WinArg $_ }) -join ' ') } else { '' }\n"
            "  if ($cwd) { $psi.WorkingDirectory = $cwd }\n"
            "  $psi.UseShellExecute = $false\n"
            "  $psi.RedirectStandardOutput = $true\n"
            "  $psi.RedirectStandardError = $true\n"
            "  $psi.CreateNoWindow = $true\n"
            "  $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8\n"
            "  $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8\n"
            "  $p = New-Object System.Diagnostics.Process\n"
            "  $p.StartInfo = $psi\n"
            "  [void]$p.Start()\n"
            "  $outTask = $p.StandardOutput.ReadToEndAsync()\n"
            "  $errTask = $p.StandardError.ReadToEndAsync()\n"
            "  if (-not $p.WaitForExit($timeoutMs)) {\n"
            "    try { $p.Kill() } catch { }\n"
            "    try { [void]$p.WaitForExit(2000) } catch { }\n"
            "    return [pscustomobject]@{ timed_out=$true; rc=$null; stdout=''; stderr='probe timed out' }\n"
            "  }\n"
            "  $p.WaitForExit()\n"
            "  $so = ''\n"
            "  $se = ''\n"
            "  try { $so = $outTask.Result } catch { $so = '' }\n"
            "  try { $se = $errTask.Result } catch { $se = '' }\n"
            "  return [pscustomobject]@{ timed_out=$false; rc=[int]$p.ExitCode; stdout=$so; stderr=$se }\n"
            "}\n"
        )

    def _run_probe_windows_guest(self, payload: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        if payload["kind"] in ("c_exec", "c_kmod"):
            raise BackendError(f"kind={payload['kind']} is not supported on Windows guest l2-win")
        spec_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        timeout_ms = int(max(1000, timeout_s * 1000))
        ps = (
            "$ErrorActionPreference='Stop'\n"
            + self._ps_quote_arg_helper()
            + f"$spec = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{spec_b64}')) | ConvertFrom-Json\n"
            "$root = Join-Path 'C:\\Windows\\Temp' ('hvlab-probe-' + $spec.probe_id)\n"
            "New-Item -ItemType Directory -Path $root -Force | Out-Null\n"
            "$sw = [Diagnostics.Stopwatch]::StartNew()\n"
            "$status = 'ok'; $rc = 0; $stdout = ''; $stderr = ''; $timedOut = $false\n"
            "try {\n"
            "  foreach ($f in $spec.files) {\n"
            "    $dst = Join-Path $root ($f.name -replace '/', '\\')\n"
            "    $dir = Split-Path -Parent $dst\n"
            "    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }\n"
            "    [System.IO.File]::WriteAllBytes($dst, [System.Convert]::FromBase64String($f.b64))\n"
            "  }\n"
            "  $argv = @($spec.argv)\n"
            "  if ($spec.kind -eq 'cmd') {\n"
            "    if ($argv.Count -lt 1) { throw 'argv required for kind=cmd' }\n"
            "    $exe = [string]$argv[0]\n"
            "    $rest = if ($argv.Count -gt 1) { @($argv[1..($argv.Count-1)]) } else { @() }\n"
            "  } else {\n"
            "    $lang = if ($spec.lang) { [string]$spec.lang } else { 'ps1' }\n"
            "    if ($lang -eq 'py') {\n"
            "      $sp = Join-Path $root 'probe.py'\n"
            "      [System.IO.File]::WriteAllText($sp, [string]$spec.code, [System.Text.Encoding]::UTF8)\n"
            "      $exe = 'python.exe'\n"
            "      $rest = @($sp) + $argv\n"
            "    } elseif ($lang -eq 'cmd' -or $lang -eq 'bat') {\n"
            "      $sp = Join-Path $root 'probe.cmd'\n"
            "      [System.IO.File]::WriteAllText($sp, [string]$spec.code, (New-Object System.Text.UTF8Encoding($false)))\n"
            "      $exe = 'cmd.exe'\n"
            "      $rest = @('/c', $sp) + $argv\n"
            "    } elseif ($lang -eq 'ps1') {\n"
            "      $sp = Join-Path $root 'probe.ps1'\n"
            "      [System.IO.File]::WriteAllText($sp, [string]$spec.code, [System.Text.Encoding]::UTF8)\n"
            "      $exe = 'powershell.exe'\n"
            "      $rest = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$sp) + $argv\n"
            "    } else {\n"
            "      throw ('unsupported windows script lang: ' + $lang)\n"
            "    }\n"
            "  }\n"
            f"  $pr = Invoke-ProcDirect $exe $rest $root {timeout_ms}\n"
            "  $stdout = [string]$pr.stdout\n"
            "  $stderr = [string]$pr.stderr\n"
            "  $timedOut = [bool]$pr.timed_out\n"
            "  if ($timedOut) {\n"
            "    $status = 'timeout'; $rc = $null\n"
            "  } else {\n"
            "    $rc = [int]$pr.rc\n"
            "    if ($rc -ne 0) { $status = 'nonzero_exit' }\n"
            "  }\n"
            "} catch {\n"
            "  $status = 'setup_error'; $rc = $null; $stderr = $_.Exception.Message\n"
            "} finally {\n"
            "  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue | Out-Null\n"
            "}\n"
            "$sw.Stop()\n"
            "if ($stdout.Length -gt 65536) { $stdout = $stdout.Substring($stdout.Length - 65536) }\n"
            "if ($stderr.Length -gt 65536) { $stderr = $stderr.Substring($stderr.Length - 65536) }\n"
            "[pscustomobject]@{ok=($status -eq 'ok'); status=$status; exit_code=$rc; duration_ms=[int]$sw.ElapsedMilliseconds; stdout=$stdout; stderr=$stderr; dmesg_diff=''; timed_out=$timedOut} | ConvertTo-Json -Compress\n"
        )
        try:
            parsed = self._l2_win_ps(ps, timeout=timeout_s + 25.0)
        except BackendError as e:
            err_s = str(e)
            is_conn_err = _is_ssh_connect_error(err_s)
            is_timeout = ("timed out" in err_s.lower()) and not is_conn_err
            if is_conn_err:
                self._reset_mux(self.l2_host)
            return {
                "ok": False,
                "backend": "ssh",
                "target": payload["target"],
                "kind": payload["kind"],
                "status": "timeout" if is_timeout else "guest_unreachable",
                "exit_code": None,
                "duration_ms": int(timeout_s * 1000) if is_timeout else 0,
                "stdout": "",
                "stderr": err_s,
                "dmesg_diff": "",
                "timed_out": is_timeout,
            }
        parsed["backend"] = "ssh"
        parsed["target"] = payload["target"]
        parsed["kind"] = payload["kind"]
        return parsed

    def _run_probe_container(
        self, image: str, payload: dict[str, Any], timeout_s: float
    ) -> dict[str, Any]:
        if payload["kind"] in ("c_exec", "c_kmod"):
            raise BackendError(f"kind={payload['kind']} is not supported on container:{image}")
        img_tag = f"mcr.microsoft.com/windows/{image}:ltsc2025"
        spec_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        timeout_ms = int(max(1000, timeout_s * 1000))
        ps = (
            "$ErrorActionPreference='Stop'\n"
            + self._ps_quote_arg_helper()
            + f"$spec = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{spec_b64}')) | ConvertFrom-Json\n"
            "$root = Join-Path 'C:\\Windows\\Temp' ('hvlab-cprobe-' + $spec.probe_id)\n"
            "New-Item -ItemType Directory -Path $root -Force | Out-Null\n"
            "$sw = [Diagnostics.Stopwatch]::StartNew()\n"
            "$status = 'ok'; $rc = 0; $stdout = ''; $stderr = ''; $timedOut = $false\n"
            "$cname = 'hvprobe-' + $spec.probe_id\n"
            "try {\n"
            "  foreach ($f in $spec.files) {\n"
            "    $dst = Join-Path $root ($f.name -replace '/', '\\')\n"
            "    $dir = Split-Path -Parent $dst\n"
            "    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }\n"
            "    [System.IO.File]::WriteAllBytes($dst, [System.Convert]::FromBase64String($f.b64))\n"
            "  }\n"
            f"  $img = '{img_tag}'\n"
            "  $dockerArgs = @('run','--isolation=hyperv','--rm','--label','hvlab-probe=1','--name',$cname,'-v',\"$($root):C:\\probe:ro\",$img)\n"
            "  if ($spec.kind -eq 'cmd') {\n"
            "    $argv = @($spec.argv)\n"
            "    if ($argv.Count -lt 1) { throw 'argv required for kind=cmd' }\n"
            "    $dockerArgs += $argv\n"
            "  } else {\n"
            "    $lang = [string]$spec.lang\n"
            "    if ($lang -eq 'ps1') {\n"
            "      $sp = Join-Path $root 'probe.ps1'\n"
            "      [System.IO.File]::WriteAllText($sp, [string]$spec.code, [System.Text.Encoding]::UTF8)\n"
            "      $dockerArgs += @('powershell','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\\probe\\probe.ps1')\n"
            "    } elseif ($lang -eq 'py') {\n"
            "      $sp = Join-Path $root 'probe.py'\n"
            "      [System.IO.File]::WriteAllText($sp, [string]$spec.code, [System.Text.Encoding]::UTF8)\n"
            "      $dockerArgs += @('python','C:\\probe\\probe.py')\n"
            "    } elseif ($lang -eq 'cmd' -or $lang -eq 'bat') {\n"
            "      $sp = Join-Path $root 'probe.cmd'\n"
            "      [System.IO.File]::WriteAllText($sp, [string]$spec.code, (New-Object System.Text.UTF8Encoding($false)))\n"
            "      $dockerArgs += @('cmd','/c','C:\\probe\\probe.cmd')\n"
            "    } else {\n"
            "      throw ('unsupported container script lang: ' + $lang)\n"
            "    }\n"
            "    $dockerArgs += @($spec.argv)\n"
            "  }\n"
            f"  $pr = Invoke-ProcDirect 'C:\\Tools\\docker\\docker.exe' $dockerArgs $root {timeout_ms}\n"
            "  $stdout = [string]$pr.stdout\n"
            "  $stderr = [string]$pr.stderr\n"
            "  $timedOut = [bool]$pr.timed_out\n"
            "  if ($timedOut) {\n"
            "    & 'C:\\Tools\\docker\\docker.exe' rm -f $cname 2>&1 | Out-Null\n"
            "    $status = 'timeout'; $rc = $null; $stderr = 'container probe timed out'\n"
            "  } else {\n"
            "    $rc = [int]$pr.rc\n"
            "    if ($rc -ne 0) { $status = 'nonzero_exit' }\n"
            "  }\n"
            "} catch {\n"
            "  $status = 'setup_error'; $rc = $null; $stderr = $_.Exception.Message\n"
            "} finally {\n"
            "  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue | Out-Null\n"
            "}\n"
            "$sw.Stop()\n"
            "if ($stdout.Length -gt 65536) { $stdout = $stdout.Substring($stdout.Length - 65536) }\n"
            "if ($stderr.Length -gt 65536) { $stderr = $stderr.Substring($stderr.Length - 65536) }\n"
            "[pscustomobject]@{ok=($status -eq 'ok'); status=$status; exit_code=$rc; duration_ms=[int]$sw.ElapsedMilliseconds; stdout=$stdout; stderr=$stderr; dmesg_diff=''; timed_out=$timedOut} | ConvertTo-Json -Compress\n"
        )
        parsed = self._ps_json(ps, timeout=timeout_s + 45.0)
        parsed["backend"] = "ssh"
        parsed["target"] = payload["target"]
        parsed["kind"] = payload["kind"]
        return parsed


def get_backend(campaign: dict[str, Any] | None = None, guest: str | None = None) -> BaseBackend:
    mode = os.environ.get("HVLAB_BACKEND", "").strip().lower()
    if not mode and campaign:
        mode = str(campaign.get("backend") or "").strip().lower()
    resolved_guest = guest or (campaign.get("guest") if campaign else None)
    if mode == "sim":
        return SimBackend(guest=resolved_guest)
    return SSHBackend(guest=resolved_guest)
