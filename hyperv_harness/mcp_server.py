"""Zero-dependency MCP server (`hvlab-mcp`) for Hyper-V Lab & hyperv-harness v2.

Supports both:
- stdio JSON-RPC 2.0 (stdout strictly reserved for frames; stray prints go to stderr)
- Streamable HTTP (compatible with ARTEX `mcphttp`, including `Mcp-Session-Id`,
  `202 Accepted` on notifications, `404` on unknown/expired session for auto-renewal,
  `DELETE` session teardown, optional Bearer token auth, and `GET /health`)
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import yaml

from . import __version__, config, db, maintenance, probe, runner, win_debug
from . import session as session_mod
from .backend import (
    CONTAINER_SMOKE_IMAGES,
    PROBE_KINDS,
    PROBE_LANGS,
    PROBE_TARGETS,
    BackendError,
    BaseBackend,
    L1PsSession,
    SSHBackend,
    get_backend,
)
from .campaign import CampaignError, load_campaign
from .minimize import MinimizeAbort
from .minimize import minimize as _minimize
from .oracle import classify_case, parse_cdb_analyze
from .repro_bundle import export_repro
from .util import compact_json, ensure_dir, file_sha256, iso, now_utc

SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-11-25"
MAX_HTTP_BODY_BYTES = 8 * 1024 * 1024  # 8 MiB (accommodates 4 MiB base64-staged probe payloads)
_TERMINAL_STATES = ("done", "failed", "cancelled", "budget_stop", "controls_failed")


def _safe_record_call(tool_name: str, out_bytes: int, ok: bool) -> None:
    try:
        db.record_cli_call(f"mcp:{tool_name}", out_bytes, 0 if ok else 1)
    except Exception:
        pass


def _clamp_bytes(value: Any, default: int = 2048, lo: int = 256, hi: int = 16384) -> int:
    try:
        n = int(value) if value is not None else default
    except (TypeError, ValueError):
        n = default
    return max(lo, min(n, hi))


def _bound(
    obj: dict[str, Any], max_bytes: int = 2048,
    keep_keys: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    raw = compact_json(obj, max(64, max_bytes - 1), keep_keys=keep_keys)
    return json.loads(raw)


def _err(
    error_kind: str,
    message: str,
    *,
    retryable: bool = False,
    next_action: str | None = None,
    details: dict[str, Any] | None = None,
    max_bytes: int = 2048,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "error_kind": error_kind,
        "retryable": bool(retryable),
        "error": str(message),
    }
    if next_action:
        out["next_action"] = next_action
    if details:
        out["details"] = details
    return _bound(out, max_bytes)


def _resolve_campaign_arg(arg: str) -> str:
    p = Path(arg).expanduser()
    for cand in (
        p,
        config.ROOT / p,
        config.ROOT / "examples" / p,
        config.ROOT / "examples" / f"{arg}.yaml",
        config.ROOT / f"{arg}.yaml",
    ):
        if cand.exists():
            return str(cand)
    return arg


def _poll_sleep(step: int) -> None:
    time.sleep(min(1.0, 0.1 * (1.5 ** min(step, 8))))


def default_token_file() -> Path:
    env = os.environ.get("HVLAB_MCP_TOKEN_FILE")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".config" / "hvlab" / "mcp_token"


def read_token_file(path: Path | None = None) -> str | None:
    """Load a 0600 token file. Raises ValueError when permissions are unsafe."""
    p = path or default_token_file()
    try:
        st = p.stat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"token file is not a regular file: {p}")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o600:
        raise ValueError(f"token file must be mode 0600 (got {oct(mode)}): {p}")
    tok = p.read_text(encoding="utf-8").strip()
    return tok or None


def resolve_http_token(host: str, *, allow_insecure_local: bool = False) -> tuple[str | None, str | None]:
    """Return (token, error). Enforces fail-closed auth for the HTTP transport."""
    env_tok = (os.environ.get("HVLAB_MCP_TOKEN") or "").strip()
    if env_tok:
        return env_tok, None
    try:
        file_tok = read_token_file()
    except ValueError as exc:
        return None, str(exc)
    if file_tok:
        return file_tok, None
    loopback = str(host).strip().lower() in ("127.0.0.1", "localhost", "::1")
    if allow_insecure_local and loopback:
        return None, None
    if loopback:
        return None, (
            "no MCP token configured: set HVLAB_MCP_TOKEN, create a 0600 "
            f"{default_token_file()}, or pass --allow-insecure-local for loopback-only no-auth"
        )
    return None, (
        "refusing to bind non-loopback HTTP without a token (fail-closed): "
        "set HVLAB_MCP_TOKEN or create a 0600 token file"
    )


_OVERRIDE_MAP: dict[str, tuple[str, ...]] = {
    "guest": ("guest",),
    "batch": ("batch",),
    "storage": ("storage",),
    "sensitivity": ("sensitivity",),
    "collect_dumps": ("oracle", "collect_dumps"),
    "adaptive": ("mutation", "adaptive"),
    "per_case_timeout_s": ("per_case_timeout_s",),
    "setup_timeout_s": ("setup_timeout_s",),
    "wall_s": ("budget", "wall_s"),
    "cases": ("budget", "cases"),
    "checkpoint": ("checkpoint",),
    "engine": ("engine",),
    "max_recoveries": ("recovery", "max_recoveries"),
}


def apply_campaign_overrides(raw: dict[str, Any], overrides: dict[str, Any] | None) -> dict[str, Any]:
    """Map flat MCP overrides into the real nested campaign schema.

    Unknown keys are rejected (invalid_override) instead of silently ignored.
    """
    if not isinstance(overrides, dict):
        return raw
    unknown = sorted(k for k in overrides if k not in _OVERRIDE_MAP)
    if unknown:
        raise CampaignError(f"invalid_override: unknown override key(s): {', '.join(unknown)}")
    for key, value in overrides.items():
        if value is None and key != "checkpoint":
            continue
        path = _OVERRIDE_MAP[key]
        if len(path) == 1:
            raw[path[0]] = value
        elif len(path) == 2:
            parent = raw.get(path[0])
            if not isinstance(parent, dict):
                parent = {}
            else:
                parent = dict(parent)
            parent[path[1]] = value
            raw[path[0]] = parent
    return raw


# ---------------------------------------------------------------------------
# Persistent SessionPool (keeps L1PsSession warm across MCP tool calls)
# ---------------------------------------------------------------------------
class SessionPool:
    """Thread-safe cache of backend instances keyed by (mode, harness_home, guest)."""

    def __init__(self, idle_ttl_s: float = 300.0) -> None:
        self._idle_ttl_s = max(10.0, float(idle_ttl_s))
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._shared_l1: dict[tuple[str, str], L1PsSession] = {}
        self._hits = 0
        self._misses = 0

    def _key(self, guest: str | None) -> tuple[str, str, str]:
        mode = os.environ.get("HVLAB_BACKEND", "ssh").strip().lower() or "ssh"
        gid = config.get_guest(guest)["id"]
        return (mode, str(config.harness_home()), gid)

    def _evict_stale_locked(self, now: float) -> None:
        stale = [
            k for k, v in self._entries.items() if (now - v["last_used"]) > self._idle_ttl_s
        ]
        for k in stale:
            entry = self._entries.pop(k)
            self._close_backend(entry["backend"], close_l1=False)
        active_l1_keys = {(k[0], k[1]) for k in self._entries}
        for lk in list(self._shared_l1.keys()):
            if lk not in active_l1_keys:
                sess = self._shared_l1.pop(lk)
                try:
                    sess.close()
                except Exception:
                    pass

    @staticmethod
    def _close_backend(backend: BaseBackend, *, close_l1: bool = False) -> None:
        if close_l1:
            l1 = getattr(backend, "_l1_ps_session", None)
            if l1 is not None:
                try:
                    l1.close()
                except Exception:
                    pass
                backend._l1_ps_session = None
        l2 = getattr(backend, "_l2_session", None)
        if l2 is not None:
            try:
                l2.close()
            except Exception:
                pass
            backend._l2_session = None

    def get(self, guest: str | None = None) -> BaseBackend:
        now = time.monotonic()
        key = self._key(guest)
        l1_key = (key[0], key[1])
        with self._lock:
            self._evict_stale_locked(now)
            entry = self._entries.get(key)
            if entry is not None:
                entry["last_used"] = now
                self._hits += 1
                be = entry["backend"]
                if (
                    isinstance(be, SSHBackend)
                    and os.environ.get("HVLAB_L1_PERSISTENT_PS", "1") != "0"
                    and getattr(be, "_l1_ps_session", None) is None
                ):
                    sess = self._shared_l1.get(l1_key)
                    if sess is None:
                        sess = L1PsSession(be._base, host="hvlab-l1")
                        self._shared_l1[l1_key] = sess
                    be._l1_ps_session = sess
                return be
            backend = get_backend(guest=key[2])
            if (
                isinstance(backend, SSHBackend)
                and os.environ.get("HVLAB_L1_PERSISTENT_PS", "1") != "0"
            ):
                sess = self._shared_l1.get(l1_key)
                if sess is None:
                    sess = L1PsSession(backend._base, host="hvlab-l1")
                    self._shared_l1[l1_key] = sess
                backend._l1_ps_session = sess
            self._entries[key] = {"backend": backend, "last_used": now, "created_at": now}
            self._misses += 1
            return backend

    def invalidate(self, guest: str | None = None) -> None:
        with self._lock:
            try:
                key = self._key(guest)
            except ValueError:
                return
            entry = self._entries.pop(key, None)
            if entry is not None:
                self._close_backend(entry["backend"], close_l1=False)
            l1_key = (key[0], key[1])
            sess = self._shared_l1.pop(l1_key, None)
            if sess is not None:
                try:
                    sess.close()
                except Exception:
                    pass
                for k, ent in self._entries.items():
                    if (k[0], k[1]) == l1_key:
                        ent["backend"]._l1_ps_session = None

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cached_backends": len(self._entries),
                "shared_l1_sessions": len(self._shared_l1),
                "hits": self._hits,
                "misses": self._misses,
                "idle_ttl_s": self._idle_ttl_s,
            }

    def close_all(self) -> None:
        with self._lock:
            for entry in self._entries.values():
                self._close_backend(entry["backend"], close_l1=False)
            self._entries.clear()
            for sess in self._shared_l1.values():
                try:
                    sess.close()
                except Exception:
                    pass
            self._shared_l1.clear()


# ---------------------------------------------------------------------------
# Tool Definitions (10 coarse-grained tools)
# ---------------------------------------------------------------------------
TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "hv_get_lab_state",
        "description": (
            "Return L1 host state (build, RAM, disk, KDNET, containers, sensitivity), "
            "all L2 VMs (l2, l2-vtpm, l2-win), optional preflight check, lab_anomaly, "
            "active jobs summary, and persistent session pool stats in one bounded call."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_preflight_guest": {
                    "type": "string",
                    "enum": ["l2", "l2-vtpm", "l2-win"],
                    "description": "Optionally run preflight against this guest.",
                },
                "include_jobs": {"type": "boolean", "default": True},
                "full": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "hv_get_jobs",
        "description": "List active or recent hyperv-harness jobs, optionally resuming interrupted jobs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "active": {"type": "boolean", "default": False},
                "all": {"type": "boolean", "default": False},
                "results": {"type": "boolean", "default": False},
                "campaign": {"type": "string"},
                "state": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                "resume": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_get_artifact",
        "description": (
            "Read a bounded summary or sliced log stream (with optional grep and byte offset) "
            "from a probe artifact, job/case bundle, or the latest new host signal."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact_id": {"type": "string", "description": "Probe artifact ID (probe-...)."},
                "job_id": {"type": "string"},
                "case_id": {"type": "string"},
                "latest_signal": {"type": "boolean", "default": False},
                "stream": {
                    "type": "string",
                    "enum": [
                        "summary",
                        "stdout",
                        "stderr",
                        "dmesg",
                        "l1_events",
                        "l2",
                        "cdb",
                        "verdict",
                        "summary_md",
                    ],
                    "default": "summary",
                },
                "grep": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "max_bytes": {"type": "integer", "minimum": 256, "maximum": 16384, "default": 4096},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "hv_run_probe",
        "description": (
            "Execute one ad-hoc probe (cmd/script/c_exec/c_kmod) on l2, l2-vtpm, l2-win, "
            "or a Hyper-V Isolation Container in a single call with optional checkpoint restore, "
            "pre/post L1 delta detection, durable artifact storage, and automatic recovery."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["target", "kind"],
            "properties": {
                "target": {"type": "string", "enum": list(PROBE_TARGETS)},
                "kind": {"type": "string", "enum": list(PROBE_KINDS)},
                "argv": {"type": "array", "items": {"type": "string"}},
                "lang": {"type": "string", "enum": list(PROBE_LANGS)},
                "code": {"type": "string"},
                "cflags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlisted gcc flags for kind='c_exec' (e.g. -pthread, -lm, -O2, -DFOO=1).",
                },
                "settle_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 10000,
                    "default": 0,
                    "description": "Optional wait between insmod and rmmod for kind='c_kmod'.",
                },
                "files": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string"},
                            "content": {"type": "string"},
                            "content_b64": {"type": "string"},
                        },
                        "additionalProperties": False,
                    },
                },
                "upload_paths": {"type": "array", "items": {"type": "string"}},
                "timeout_s": {"type": "number", "minimum": 1, "maximum": 300, "default": 30},
                "checkpoint": {"type": "string"},
                "collect_l1": {"type": "boolean", "default": True},
                "auto_recover": {"type": "boolean", "default": True},
                "self_contained": {"type": "boolean", "default": False},
                "custom_probe": {
                    "type": "string",
                    "description": "Path under jobs/custom_probes/ to a custom .c/.py/.sh/.ko probe (explicit custom mode).",
                },
                "custom_kind": {"type": "string", "enum": list(PROBE_KINDS)},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_run_campaign",
        "description": (
            "Submit a hyperv-harness exploration campaign (YAML path/template or inline object) "
            "and optionally wait up to sync_wait_s for completion."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "yaml": {"type": "string"},
                "inline_campaign": {"type": "object"},
                "overrides": {
                    "type": "object",
                    "properties": {
                        "guest": {"type": "string", "enum": ["l2", "l2-vtpm", "l2-win"]},
                        "cases": {"type": "integer", "minimum": 1},
                        "batch": {"type": "integer", "minimum": 1},
                        "storage": {"type": "string", "enum": ["full", "compact"]},
                        "sensitivity": {
                            "type": "string",
                            "enum": ["none", "pageheap", "verifier", "both"],
                        },
                        "collect_dumps": {"type": "boolean"},
                        "adaptive": {"type": "boolean"},
                        "per_case_timeout_s": {"type": "integer", "minimum": 1, "maximum": 300},
                        "setup_timeout_s": {"type": "integer", "minimum": 5, "maximum": 600},
                        "wall_s": {"type": "number", "minimum": 0},
                        "checkpoint": {"type": ["string", "null"]},
                        "engine": {"type": "string", "enum": ["hypothesis", "unattended", "adaptive"]},
                        "max_recoveries": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
                "sync_wait_s": {"type": "number", "minimum": 0, "maximum": 300, "default": 30},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_wait_job",
        "description": "Long-poll a running job until completion or state change (prevents busy polling).",
        "inputSchema": {
            "type": "object",
            "required": ["job_id"],
            "properties": {
                "job_id": {"type": "string"},
                "timeout_s": {"type": "number", "minimum": 0, "maximum": 300, "default": 60},
                "wait_for_change": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "hv_triage",
        "description": (
            "Triage a probe artifact or campaign case (including optional L0 cdb.exe analysis "
            "with HVLAB_SYMBOL_PATH), or run budgeted minimization on a new host signal."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["triage", "minimize"], "default": "triage"},
                "job_id": {"type": "string"},
                "case_id": {"type": "string"},
                "artifact_id": {"type": "string"},
                "case_dir": {"type": "string"},
                "run_cdb": {"type": "boolean", "default": True},
                "cdb_location": {"type": "string", "enum": ["l0", "l1"], "default": "l0"},
                "guest": {"type": "string", "default": "l2"},
                "max_bytes": {"type": "integer", "minimum": 256, "maximum": 16384, "default": 4096},
                "max_trials": {"type": "integer", "minimum": 1, "maximum": 100, "default": 15},
                "wall_min": {"type": "number", "minimum": 0.5, "maximum": 60, "default": 5},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_capture_diag",
        "description": (
            "Capture L0/L1 diagnostics: kd_status, kd_probe, live_dump, ttd_status, "
            "ttd_capture, screen (Get-LabScreen.ps1), collect, or containers_smoke."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": [
                        "kd_status",
                        "kd_probe",
                        "live_dump",
                        "ttd_status",
                        "ttd_capture",
                        "screen",
                        "collect",
                        "containers_smoke",
                    ],
                },
                "guest": {"type": "string", "default": "l2"},
                "process": {"type": "string", "enum": ["vmwp", "vmms", "vmcompute"], "default": "vmwp"},
                "duration_s": {"type": "integer", "minimum": 1, "maximum": 120, "default": 10},
                "timeout_s": {"type": "number", "minimum": 1, "maximum": 120, "default": 15},
                "image": {"type": "string", "enum": list(CONTAINER_SMOKE_IMAGES), "default": "nanoserver"},
                "vm_name": {
                    "type": "string",
                    "enum": ["HVLab-L1", "HVLab-L2", "HVLab-L2-vTPM", "HVLab-L2-Win"],
                    "default": "HVLab-L2",
                },
                "since": {"type": "string"},
                "copy_dumps": {"type": "boolean", "default": False},
                "out_dir": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_set_env",
        "description": (
            "Safely manage lab environment state under lab_lock: checkpoints, ensure "
            "(secureboot/mok/sensitivity/checkpoint), L1 Set-LabMode (fuzz/clean/status), "
            "recover, or cancel_job."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "checkpoint_list",
                        "checkpoint_save",
                        "checkpoint_restore",
                        "ensure",
                        "mode_status",
                        "mode_fuzz",
                        "mode_clean",
                        "recover",
                        "cancel_job",
                        "prune",
                    ],
                },
                "guest": {"type": "string", "default": "l2"},
                "name": {"type": "string"},
                "reason": {"type": "string", "enum": ["wedge", "bugcheck", "vmwp_crash"], "default": "wedge"},
                "checkpoint": {"type": "string"},
                "allow_host_wide_recovery": {"type": "boolean", "default": False},
                "kd_transport": {"type": "string", "enum": ["net", "serial"], "default": "net"},
                "allow_reboot": {"type": "boolean", "default": False},
                "plugin": {"type": "string"},
                "job_id": {"type": "string"},
                "keep_jobs": {"type": "integer", "minimum": 0, "default": 20},
                "keep_probes": {"type": "integer", "minimum": 0, "default": 50},
                "max_age_days": {"type": "number", "minimum": 0},
                "dry_run": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False},
    },
    {
        "name": "hv_export_repro",
        "description": "Export a self-contained MSRC Complete Report repro bundle for a job case.",
        "inputSchema": {
            "type": "object",
            "required": ["job_id", "case_id"],
            "properties": {
                "job_id": {"type": "string"},
                "case_id": {"type": "string"},
                "out_dir": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "hv_session_open",
        "description": (
            "Open a short-lived stateful L2 exploration session (idle TTL default 120s) for "
            "interactive multi-step protocol work: open_channel -> handshake -> alloc_gpadl -> "
            "write_shared_mem -> send_packet -> inspect_reply -> mutate_and_resend -> teardown."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "l2"},
                "surface": {
                    "type": "string",
                    "enum": ["synthvid", "vmbus_core", "vmbus_unbound", "balloon", "hvcall"],
                    "default": "synthvid",
                },
                "idle_ttl_s": {"type": "number", "minimum": 5, "maximum": 3600, "default": 120},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_session_step",
        "description": (
            "Execute one action in a stateful hv_session (actions: "
            + ", ".join(session_mod.ACTIONS)
            + "). Args may be flat or inside 'params'."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["session_id", "action"],
            "properties": {
                "session_id": {"type": "string"},
                "action": {"type": "string", "enum": list(session_mod.ACTIONS)},
                "params": {"type": "object"},
                "msg_type": {"type": "integer"},
                "version": {"type": "integer"},
                "size": {"type": "integer", "minimum": 1, "maximum": 65536},
                "gpadl_id": {"type": "integer"},
                "offset": {"type": "integer", "minimum": 0},
                "width": {"type": "integer", "enum": [1, 2, 4, 8]},
                "value": {"type": "integer"},
                "payload_len": {"type": "integer", "minimum": 0, "maximum": 16384},
                "payload_hex": {"type": "string"},
                "payload_b64": {"type": "string"},
                "data_hex": {"type": "string"},
                "data_b64": {"type": "string"},
                "close_channel": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
    {
        "name": "hv_session_close",
        "description": "Close a stateful hv_session and perform guaranteed worker cleanup.",
        "inputSchema": {
            "type": "object",
            "required": ["session_id"],
            "properties": {"session_id": {"type": "string"}},
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
    },
]


# ---------------------------------------------------------------------------
# Tool Handlers
# ---------------------------------------------------------------------------
class ToolService:
    def __init__(self, pool: SessionPool) -> None:
        self.pool = pool
        self.sessions = session_mod.SessionManager(backend_getter=self.pool.get)
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "hv_get_lab_state": self.hv_get_lab_state,
            "hv_get_jobs": self.hv_get_jobs,
            "hv_get_artifact": self.hv_get_artifact,
            "hv_run_probe": self.hv_run_probe,
            "hv_run_campaign": self.hv_run_campaign,
            "hv_wait_job": self.hv_wait_job,
            "hv_triage": self.hv_triage,
            "hv_capture_diag": self.hv_capture_diag,
            "hv_set_env": self.hv_set_env,
            "hv_export_repro": self.hv_export_repro,
            "hv_session_open": self.hv_session_open,
            "hv_session_step": self.hv_session_step,
            "hv_session_close": self.hv_session_close,
        }

    def call(self, name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        handler = self._handlers.get(name)
        if handler is None:
            return _err(
                "unknown_tool",
                f"unknown tool: {name}",
                next_action="call tools/list to inspect available hv_* tools",
            )
        args = arguments if isinstance(arguments, dict) else {}
        try:
            result = handler(args)
        except ValueError as exc:
            result = _err("invalid_input", str(exc), next_action="fix tool arguments")
        except BackendError as exc:
            msg = str(exc)
            err_kind = "timeout" if "timed out" in msg.lower() else "backend_error"
            result = _err(
                err_kind,
                msg,
                retryable=err_kind == "timeout",
                next_action="hv_get_lab_state()",
            )
        except Exception as exc:
            result = _err(
                "internal_error",
                f"{type(exc).__name__}: {exc}",
                next_action="inspect server stderr logs",
            )
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        _safe_record_call(name, len(encoded), bool(result.get("ok")))
        return result

    def hv_get_lab_state(self, args: dict[str, Any]) -> dict[str, Any]:
        max_bytes = 8192 if args.get("full") else 2048
        pf_guest = args.get("include_preflight_guest")
        backend = self.pool.get(pf_guest or "l2")
        try:
            status = backend.lab_status()
        except BackendError:
            self.pool.invalidate(pf_guest or "l2")
            raise
        out: dict[str, Any] = {
            "ok": bool(status.get("ok")),
            "backend": status.get("backend"),
            "host": status.get("host"),
            "vms": status.get("vms"),
            "lab_anomaly": runner.lab_anomaly(),
            "session_pool": self.pool.stats(),
        }
        if pf_guest:
            pf_be = self.pool.get(pf_guest)
            pf = pf_be.preflight()
            out["preflight"] = {
                "ok": bool(pf.get("ok")),
                "guest": pf.get("guest"),
                "error": pf.get("error"),
                "failed_checks": [
                    c for c in (pf.get("checks") or []) if isinstance(c, dict) and not c.get("ok")
                ],
            }
            if not pf.get("ok"):
                out["ok"] = False
                out["error_kind"] = "preflight_failed"
                out["retryable"] = False
                out["next_action"] = "hv_set_env(action='recover') or fix failing preflight check"
        if args.get("include_jobs", True):
            js = runner.jobs_summary(active=True, limit=10)
            out["active_jobs"] = js.get("jobs", [])
        return _bound(
            out, max_bytes,
            keep_keys={
                "ok", "backend", "host", "vms", "lab_anomaly", "session_pool",
                "preflight", "active_jobs", "error_kind", "error", "retryable",
                "next_action", "full_artifact_path", "truncated",
            },
        )

    def hv_get_jobs(self, args: dict[str, Any]) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if args.get("resume"):
            extra["resume"] = runner.resume_jobs()
        out = runner.jobs_summary(
            all_jobs=bool(args.get("all", False)),
            active=bool(args.get("active", False)),
            results=bool(args.get("results", False)),
            limit=max(1, min(int(args.get("limit", 20)), 100)),
            campaign=args.get("campaign"),
            state=args.get("state"),
        )
        out.update(extra)
        return _bound(out, 2048)

    def hv_get_artifact(self, args: dict[str, Any]) -> dict[str, Any]:
        max_bytes = _clamp_bytes(args.get("max_bytes"), default=4096, lo=256, hi=16384)
        res = probe.read_artifact(
            artifact_id=args.get("artifact_id"),
            job_id=args.get("job_id"),
            case_id=args.get("case_id"),
            latest_signal=bool(args.get("latest_signal", False)),
            stream=str(args.get("stream") or "summary"),
            grep=args.get("grep"),
            offset=int(args.get("offset") or 0),
            max_bytes=max_bytes,
        )
        return _bound(res, max_bytes)

    def hv_run_probe(self, args: dict[str, Any]) -> dict[str, Any]:
        target = str(args.get("target") or "")
        kind = str(args.get("kind") or "")
        code = args.get("code")
        files = args.get("files")
        upload_paths = args.get("upload_paths")
        argv = args.get("argv")
        lang = args.get("lang")
        custom = args.get("custom_probe")
        if custom:
            info = probe.load_custom_probe(str(custom))
            ckind = str(args.get("custom_kind") or info["kind"])
            kind = ckind
            if ckind == "c_exec":
                code = info["text"]
                files = None
                upload_paths = None
            elif ckind == "script":
                lang = lang or ("py" if info["suffix"] == ".py" else "sh")
                code = info["text"]
                if target in ("l2-win", "container:nanoserver", "container:servercore"):
                    files = [{"name": info["name"], "content": info["text"]}]
                    code = None
                else:
                    files = None
                upload_paths = None
            elif ckind == "c_kmod":
                code = info["text"]
                files = None
                upload_paths = None
            elif ckind == "cmd":
                if info.get("raw_b64"):
                    modname = re.sub(r"[^A-Za-z0-9_]", "_", Path(info["name"]).stem)[:40]
                    settle = int(args.get("settle_ms") or 0)
                    script = (
                        "set -e\n"
                        f'KO="$PWD"/{shlex.quote(str(info["name"]))}\n'
                        f"MOD={modname}\n"
                        'cleanup(){ sudo -n rmmod "$MOD" 2>/dev/null || true; }\n'
                        "trap cleanup EXIT\n"
                        'sudo -n insmod "$KO" "$@"\n'
                        f"sleep {max(0, min(settle, 10000)) / 1000.0:.3f}\n"
                    )
                    kind = "script"
                    lang = "sh"
                    code = script
                    files = [{"name": info["name"], "content_b64": info["raw_b64"]}]
                    argv = []
                upload_paths = None
        guest = "l2" if target.startswith("container:") else target
        if guest not in config.GUESTS:
            return _err(
                "invalid_input",
                f"unsupported probe target: {target!r}",
                next_action=f"use one of: {', '.join(PROBE_TARGETS)}",
            )
        backend = self.pool.get(guest)
        res = probe.run_probe_workflow(
            backend,
            target=target,
            kind=kind,
            argv=argv,
            lang=lang,
            code=code,
            files=files,
            upload_paths=upload_paths,
            cflags=args.get("cflags"),
            settle_ms=int(args.get("settle_ms") or 0),
            timeout_s=float(args.get("timeout_s", 30.0)),
            checkpoint=args.get("checkpoint"),
            collect_l1=bool(args.get("collect_l1", True)),
            auto_recover=bool(args.get("auto_recover", True)),
            max_output_bytes=2048,
            self_contained=bool(args.get("self_contained", False)),
        )
        if res.get("error_kind") in ("guest_unreachable", "backend_error"):
            self.pool.invalidate(guest)
        return res

    def _materialize_campaign_yaml(
        self,
        yaml_arg: str | None,
        inline_campaign: dict[str, Any] | None,
        overrides: dict[str, Any] | None,
    ) -> Path:
        raw: dict[str, Any]
        base_dir: Path | None = None
        if inline_campaign is not None:
            if not isinstance(inline_campaign, dict):
                raise CampaignError("inline_campaign must be an object")
            raw = dict(inline_campaign)
        elif yaml_arg:
            src_candidate = Path(_resolve_campaign_arg(str(yaml_arg))).expanduser()
            try:
                src = src_candidate.resolve()
            except (OSError, RuntimeError) as exc:
                raise CampaignError(f"campaign yaml path unreadable: {yaml_arg}") from exc
            if not config.is_under_allowed_root(src):
                raise CampaignError(
                    f"invalid_input: campaign yaml outside allowed roots (jobs/, campaigns/, assets/, corpus/): {yaml_arg}"
                )
            if not src.is_file():
                raise CampaignError(f"campaign yaml not found: {yaml_arg}")
            base_dir = src.parent
            loaded = yaml.safe_load(src.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise CampaignError("campaign yaml must be a mapping")
            raw = dict(loaded)
        else:
            raise CampaignError("provide either 'yaml' or 'inline_campaign'")

        if isinstance(overrides, dict):
            raw = apply_campaign_overrides(raw, overrides)

        # Preserve relative asset paths when writing temp YAML outside campaign dir.
        if base_dir is not None:
            for key in ("grammar", "seeds", "cases_from"):
                val = raw.get(key)
                if isinstance(val, str) and val and not Path(val).is_absolute():
                    cand = (base_dir / val).resolve()
                    if cand.exists():
                        raw[key] = str(cand)

        if not overrides and base_dir is not None and inline_campaign is None:
            return Path(_resolve_campaign_arg(str(yaml_arg)))

        out_dir = ensure_dir(config.state_dir() / "mcp_campaigns")
        dest = out_dir / f"camp-{now_utc().strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}.yaml"
        dest.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8")
        return dest

    def hv_run_campaign(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            ypath = self._materialize_campaign_yaml(
                args.get("yaml"),
                args.get("inline_campaign"),
                args.get("overrides"),
            )
            job = runner.create_job(ypath, detach=True)
        except (CampaignError, OSError, yaml.YAMLError) as exc:
            msg = str(exc)
            kind = "invalid_override" if "invalid_override" in msg else "invalid_input"
            return _err(
                kind,
                msg.removeprefix("invalid_override: "),
                next_action="fix campaign yaml/overrides and retry",
            )
        job_id = str(job["job_id"])
        sync_wait = max(0.0, min(float(args.get("sync_wait_s", 30.0)), 300.0))
        if sync_wait > 0:
            deadline = time.monotonic() + sync_wait
            step = 0
            while time.monotonic() < deadline:
                cur = db.get_job(job_id) or {}
                if cur.get("state") in _TERMINAL_STATES:
                    break
                _poll_sleep(step)
                step += 1
        res = runner.go_result(job_id)
        if res.get("state") not in _TERMINAL_STATES:
            res.setdefault("next_action", f"hv_wait_job(job_id='{job_id}', timeout_s=60)")
        return _bound(
            res, 2048,
            keep_keys={
                "ok", "job_id", "campaign", "state", "engine", "verdicts",
                "cases_done", "cases_total", "new_signals", "novelty", "metrics",
                "controls", "budget_stop", "sensitivity", "repro_jobs", "repro_results",
                "artifacts", "fact_draft", "error", "next_action", "truncated",
                "full_artifact_path", "bisect", "flaky_cases",
            },
        )

    def hv_wait_job(self, args: dict[str, Any]) -> dict[str, Any]:
        job_id = str(args.get("job_id") or "").strip()
        if not job_id:
            return _err("invalid_input", "job_id is required")
        timeout_s = max(0.0, min(float(args.get("timeout_s", 60.0)), 300.0))
        wait_change = bool(args.get("wait_for_change", False))
        initial = db.get_job(job_id)
        if not initial:
            return _err("not_found", f"job not found: {job_id}", next_action="hv_get_jobs()")
        init_sig = (initial.get("state"), initial.get("cases_done"))
        deadline = time.monotonic() + timeout_s
        step = 0
        while True:
            cur = db.get_job(job_id)
            if not cur:
                return _err("not_found", f"job disappeared: {job_id}")
            if cur.get("state") in _TERMINAL_STATES:
                return _bound(runner.go_result(job_id), 2048)
            if wait_change and (cur.get("state"), cur.get("cases_done")) != init_sig:
                return _bound(runner.status_obj(job_id), 2048)
            if time.monotonic() >= deadline:
                out = runner.status_obj(job_id)
                out["timed_out"] = True
                return _bound(out, 2048)
            _poll_sleep(step)
            step += 1

    def _run_minimize(self, args: dict[str, Any]) -> dict[str, Any]:
        job_id = str(args.get("job_id") or "").strip()
        case_id = str(args.get("case_id") or "").strip()
        if not job_id or not case_id:
            return _err("invalid_input", "minimize requires job_id and case_id")
        anomaly = runner.lab_anomaly()
        if anomaly:
            return _err(
                "lab_anomaly",
                f"lab anomaly recorded: {anomaly.get('reason')}",
                next_action="hv_set_env(action='recover')",
            )
        with runner.lab_lock():
            insp = runner.inspect_case(job_id, case_id, max_bytes=262144)
            if not insp.get("ok"):
                return _err("not_found", f"case not found: {job_id}/{case_id}")
            bundle = insp.get("triage_bundle") or {}
            if not bundle.get("new_signal"):
                return _err(
                    "invalid_input",
                    "minimization is for new host signals only",
                    next_action="hv_get_artifact(latest_signal=true)",
                )
            cfg = load_campaign(config.job_dir(job_id) / "campaign.yaml")
            backend = self.pool.get(cfg.get("guest"))
            sens = backend.ensure_sensitivity(
                str(cfg.get("sensitivity", "none")),
                allow_reboot=bool(cfg.get("sensitivity_allow_reboot", False)),
                plugin=cfg.get("_plugin") or cfg.get("target"),
            )
            if not sens.get("ok"):
                return _err(
                    "preflight_failed",
                    "sensitivity mismatch; minimization not started",
                    details={"sensitivity": sens},
                    next_action="hv_set_env(action='ensure', name='sensitivity-status')",
                )
            case0 = bundle.get("case") or {}
            target_verdict = str(bundle.get("verdict") or "")
            target_sig = bundle.get("signature")
            target_sig_v1 = bundle.get("signature_v1")
            l1_driven = target_verdict in ("host_bugcheck", "vmwp_crash")
            last_collect = backend.collect(since=iso(now_utc()), include_l2=False, include_threads=False)
            trials_run = {"n": 0}

            def is_signal(params: dict[str, Any]) -> tuple[str, str] | bool:
                nonlocal last_collect
                trials_run["n"] += 1
                case = {
                    "index": trials_run["n"],
                    "case_id": f"minimize-{trials_run['n']}",
                    "case_sha256": f"minimize-{job_id}-{trials_run['n']}",
                    "target": cfg["target"],
                    "params": params,
                }
                trial_start = iso(now_utc())
                result = None
                for r in backend.iter_execute_batch(job_id, cfg, [case], 9000 + trials_run["n"]):
                    result = r
                    break
                if result is None:
                    return False
                delta = None
                ev = None
                if l1_driven or result.get("timed_out") or result.get("host_signal"):
                    ev = backend.collect(since=trial_start, include_l2=False, include_threads=False)
                    delta = runner.l1_delta(last_collect, ev)
                verdict = classify_case(case, result, delta, cfg)
                if verdict.get("is_signal"):
                    v = verdict.get("verdict")
                    reason = (
                        "bugcheck" if v == "host_bugcheck"
                        else ("vmwp_crash" if v == "vmwp_crash" else "wedge")
                    )
                    cp = cfg.get("checkpoint") if reason == "bugcheck" else None
                    try:
                        rec = backend.recover(
                            reason=reason, checkpoint=cp,
                            allow_host_wide_recovery=(
                                (cfg.get("recovery") or {}).get("allow_host_wide_recovery")
                                if isinstance(cfg.get("recovery"), dict) else None
                            ),
                        )
                        if not rec.get("ok"):
                            runner.set_lab_anomaly("minimize recovery failed", {"result": rec})
                            raise MinimizeAbort("recovery_failed")
                    except BackendError as exc:
                        runner.set_lab_anomaly("minimize recovery failed", {"error": str(exc)})
                        raise MinimizeAbort("recovery_failed") from exc
                    last_collect = backend.collect(since=iso(now_utc()), include_l2=False, include_threads=False)
                    return (str(verdict.get("verdict") or ""), str(verdict.get("signature_v1") or ""))
                if ev is not None:
                    last_collect = ev
                return False

            out = _minimize(
                dict(case0.get("params") or {}),
                is_signal,
                max_trials=int(args.get("max_trials", 15)),
                wall_s=float(args.get("wall_min", 5.0)) * 60.0,
                schema=cfg.get("_schema"),
                expected=(target_verdict, str(target_sig_v1 or "")),
            )
            doc = {
                "ok": True,
                "action": "minimize",
                "job_id": job_id,
                "case_id": case_id,
                "signature": target_sig,
                "signature_v1": target_sig_v1,
                **out,
            }
            cdir_raw = str((bundle.get("evidence") or {}).get("case_dir") or "")
            if cdir_raw:
                cdir = Path(cdir_raw) if Path(cdir_raw).is_absolute() else (config.harness_home() / cdir_raw)
                if cdir.is_dir():
                    (cdir / "minimize.json").write_text(
                        json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    doc["artifact"] = str(cdir / "minimize.json")
            return _bound(doc, 2048)

    def hv_triage(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "triage")
        if action == "minimize":
            return self._run_minimize(args)
        max_bytes = _clamp_bytes(args.get("max_bytes"), default=4096, lo=256, hi=16384)
        cdir: Path | None = None
        if args.get("artifact_id"):
            cdir = probe.probe_dir_for(str(args["artifact_id"]))
        elif args.get("job_id") and args.get("case_id"):
            cdir = probe._find_case_dir(str(args["job_id"]), str(args["case_id"]))
        elif args.get("case_dir"):
            cdir = probe.validate_allowed_path(str(args["case_dir"]), must_exist=True)
        else:
            return _err(
                "invalid_input",
                "provide artifact_id, job_id+case_id, or case_dir",
            )
        if cdir is None or not cdir.is_dir():
            return _err("not_found", f"triage target directory not found: {cdir}")

        verdict: dict[str, Any] = {}
        for meta_name in ("verdict.json", "probe.json"):
            mp = cdir / meta_name
            if mp.is_file():
                try:
                    verdict = json.loads(mp.read_text(encoding="utf-8"))
                    break
                except json.JSONDecodeError:
                    verdict = {}
        dumps_dir = cdir / "dumps"
        dumps: dict[str, Any] = {}
        if dumps_dir.is_dir():
            for p in sorted(dumps_dir.iterdir()):
                if p.suffix.lower() in (".dmp", ".hdmp", ".mdmp", ".run") and p.is_file():
                    dumps[p.name] = {"size": p.stat().st_size, "sha256": file_sha256(p)}

        cdb_out: str | None = None
        cdb_loc = str(
            args.get("cdb_location") or os.environ.get("HVLAB_CDB_LOCATION", "l0")
        ).strip().lower() or "l0"
        cdb = shutil.which("cdb") or shutil.which("cdb.exe")
        if cdb_loc == "l1":
            cdb_mode = "l1_local"
        elif cdb:
            cdb_mode = "native"
        elif win_debug.find_win_ps() and win_debug.find_windbg_tool("cdb.exe"):
            cdb_mode = "wsl_win_ps"
        else:
            cdb_mode = "unavailable"
        cdb_available = cdb_mode != "unavailable"
        first_dmp = next((n for n in dumps if not n.lower().endswith(".run")), None)
        if args.get("run_cdb", True) and first_dmp and cdb_available:
            if cdb_mode == "l1_local":
                try:
                    backend = self.pool.get(str(args.get("guest") or "l2"))
                    l1_res = backend.run_cdb_on_l1(
                        dumps_dir / first_dmp, symbol_path=config.symbol_path()
                    )
                    cdb_out = str(l1_res.get("text") or l1_res.get("error") or "")[-65536:]
                    (cdir / "cdb.txt").write_text(cdb_out, encoding="utf-8")
                except Exception as exc:
                    cdb_out = f"l1 cdb failed: {exc}"
            elif cdb_mode == "native" and cdb:
                try:
                    r = subprocess.run(
                        [cdb, "-z", str(dumps_dir / first_dmp), "-y", config.symbol_path(), "-c", "!analyze -v; q"],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    cdb_out = (r.stdout + "\n" + r.stderr)[-65536:]
                    (cdir / "cdb.txt").write_text(cdb_out, encoding="utf-8")
                except Exception as exc:
                    cdb_out = f"cdb failed: {exc}"
            elif cdb_mode == "wsl_win_ps":
                _, cdb_out = win_debug.run_cdb_analyze(
                    dumps_dir / first_dmp, symbol_path=config.symbol_path()
                )
                (cdir / "cdb.txt").write_text(cdb_out, encoding="utf-8")
        elif (cdir / "cdb.txt").is_file():
            cdb_out = (cdir / "cdb.txt").read_bytes()[-65536:].decode("utf-8", errors="replace")

        v_label = verdict.get("verdict") or verdict.get("status")
        analysis = parse_cdb_analyze(cdb_out, verdict=v_label) if cdb_out else None
        out: dict[str, Any] = {
            "ok": True,
            "action": "triage",
            "case_dir": str(cdir),
            "verdict": v_label,
            "signature": verdict.get("signature"),
            "signature_v1": (analysis.get("signature_v1") if analysis else None) or verdict.get("signature_v1"),
            "known": verdict.get("known"),
            "new_signal": verdict.get("new_signal"),
            "dumps": dumps,
            "cdb_available": cdb_available,
            "cdb_mode": cdb_mode,
            "cdb_excerpt": (cdb_out[-min(2048, max_bytes // 2):] if cdb_out else None),
            "triage_written": str(cdir / "triage.json"),
        }
        if analysis is not None:
            out["analysis"] = analysis
        (cdir / "triage.json").write_text(
            json.dumps(out, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        return _bound(out, max_bytes)

    def hv_capture_diag(self, args: dict[str, Any]) -> dict[str, Any]:
        kind = str(args.get("kind") or "")
        guest = str(args.get("guest") or "l2")
        out_dir = (
            probe.validate_allowed_path(str(args["out_dir"]))
            if args.get("out_dir")
            else None
        )
        if kind == "kd_probe":
            res = win_debug.probe_kdnet(timeout=float(args.get("timeout_s", 15.0)))
            return _bound(res, 2048)
        backend = self.pool.get(guest)
        if kind == "kd_status":
            return _bound(backend.kd_status(), 2048)
        if kind == "live_dump":
            return _bound(
                backend.live_dump(process=str(args.get("process") or "vmwp"), out_dir=out_dir),
                2048,
            )
        if kind == "ttd_status":
            return _bound(backend.ttd_status(), 2048)
        if kind == "ttd_capture":
            return _bound(
                backend.ttd_capture(
                    process=str(args.get("process") or "vmwp"),
                    duration_s=int(args.get("duration_s", 10)),
                    out_dir=out_dir,
                ),
                2048,
            )
        if kind == "screen":
            vm_name = str(args.get("vm_name") or "HVLab-L1")
            dest = out_dir or (config.state_dir() / "screens")
            return _bound(backend.capture_screen(vm_name=vm_name, out_dir=dest), 2048)
        if kind == "containers_smoke":
            return _bound(backend.containers_smoke(image=args.get("image", "nanoserver")), 2048)
        if kind == "collect":
            dest = out_dir or (config.state_dir() / "collect" / now_utc().strftime("%Y%m%dT%H%M%SZ"))
            ensure_dir(dest)
            since = str(args.get("since") or iso(now_utc()))
            data = backend.collect(since=since, case_dir=dest, copy_dumps=bool(args.get("copy_dumps", False)))
            (dest / "collect.json").write_text(
                json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            l1 = data.get("l1") or {}
            events = l1.get("events") or []
            return _bound(
                {
                    "ok": True,
                    "dir": str(dest),
                    "since": since,
                    "vm_state": l1.get("vm_state"),
                    "event_count": len(events),
                    "dump_count": len(l1.get("dump_files") or []),
                    "l1_error": l1.get("error"),
                    "l2_ok": bool((data.get("l2") or {}).get("ok")),
                },
                2048,
            )
        return _err("invalid_input", f"unsupported diag kind: {kind!r}")

    def hv_set_env(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "")
        guest = str(args.get("guest") or "l2")
        name = args.get("name")
        if action == "cancel_job":
            job_id = str(args.get("job_id") or "").strip()
            if not job_id:
                return _err("invalid_input", "cancel_job requires job_id")
            return _bound(runner.cancel_job(job_id), 2048)
        if action == "prune":
            dry = bool(args.get("dry_run", False))
            keep_jobs = int(args.get("keep_jobs", 20))
            keep_probes = int(args.get("keep_probes", 50))
            max_age_days = args.get("max_age_days")
            if dry:
                res = maintenance.prune_artifacts(
                    keep_jobs=keep_jobs,
                    keep_probes=keep_probes,
                    max_age_days=float(max_age_days) if max_age_days is not None else None,
                    dry_run=True,
                )
            else:
                with runner.lab_lock():
                    res = maintenance.prune_artifacts(
                        keep_jobs=keep_jobs,
                        keep_probes=keep_probes,
                        max_age_days=float(max_age_days) if max_age_days is not None else None,
                        dry_run=False,
                    )
            compact = {
                "ok": bool(res.get("ok")),
                "dry_run": bool(res.get("dry_run")),
                "freed_bytes": res.get("freed_bytes"),
                "pruned_count": res.get("pruned_count"),
                "mux_cleaned": res.get("mux_cleaned"),
                "roots": {
                    k: {
                        "scanned": v.get("scanned"),
                        "removed_count": v.get("removed_count"),
                        "kept_count": v.get("kept_count"),
                        "freed_bytes": v.get("freed_bytes"),
                    }
                    for k, v in (res.get("roots") or {}).items()
                },
            }
            return _bound(compact, 2048)
        backend = self.pool.get(guest)
        if action == "checkpoint_list":
            return _bound(backend.checkpoint_list(), 2048)
        if action == "mode_status":
            return _bound(
                backend.set_lab_mode(mode="status", kd_transport=str(args.get("kd_transport") or "net")),
                2048,
            )
        with runner.lab_lock():
            if action == "checkpoint_save":
                if not name:
                    return _err("invalid_input", "checkpoint_save requires name")
                return _bound(backend.checkpoint("save", str(name)), 2048)
            if action == "checkpoint_restore":
                if not name:
                    return _err("invalid_input", "checkpoint_restore requires name")
                res = backend.checkpoint("restore", str(name))
                self.pool.invalidate(guest)
                return _bound(res, 2048)
            if action == "ensure":
                if not name:
                    return _err("invalid_input", "ensure requires name")
                target = str(name)
                if target == "sensitivity-status":
                    return _bound(
                        {"ok": True, "resource": target, "actual_state": backend.sensitivity_state()},
                        2048,
                    )
                if target.startswith("sensitivity-"):
                    prof = target.removeprefix("sensitivity-")
                    if prof not in ("none", "pageheap", "verifier", "both"):
                        return _err("invalid_input", f"unknown sensitivity profile: {prof}")
                    return _bound(
                        backend.ensure_sensitivity(
                            prof,
                            allow_reboot=bool(args.get("allow_reboot", False)),
                            plugin=args.get("plugin"),
                        ),
                        2048,
                    )
                if target in ("secureboot-off", "secureboot-on", "mok"):
                    return _bound(backend.ensure(target), 2048)
                return _bound(backend.ensure("checkpoint", target), 2048)
            if action in ("mode_fuzz", "mode_clean"):
                mode = "fuzz" if action == "mode_fuzz" else "clean"
                res = backend.set_lab_mode(
                    mode=mode,
                    kd_transport=str(args.get("kd_transport") or "net"),
                    allow_reboot=bool(args.get("allow_reboot", False)),
                )
                if res.get("reboot_triggered"):
                    self.pool.close_all()
                return _bound(res, 2048)
            if action == "recover":
                res = backend.recover(
                    reason=str(args.get("reason") or "wedge"),
                    checkpoint=args.get("checkpoint"),
                    allow_host_wide_recovery=(
                        bool(args["allow_host_wide_recovery"])
                        if "allow_host_wide_recovery" in args else None
                    ),
                )
                if res.get("ok"):
                    runner.clear_lab_anomaly()
                self.pool.invalidate(guest)
                db.add_event("mcp_recover", {"guest": guest, "ok": bool(res.get("ok"))})
                return _bound(res, 2048)
        return _err("invalid_input", f"unsupported env action: {action!r}")

    def hv_session_open(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_target = str(args.get("target") or "l2")
        surfaces = ("synthvid", "vmbus_core", "vmbus_unbound", "balloon", "hvcall")
        surface = str(args.get("surface") or "").strip()
        if raw_target in surfaces and not surface:
            surface, guest = raw_target, "l2"
        else:
            guest = "l2" if raw_target.startswith("container:") else raw_target
            surface = surface or "synthvid"
        if guest not in config.GUESTS:
            return _err("invalid_input", f"unsupported session target: {raw_target!r}")
        if surface not in surfaces:
            return _err("invalid_input", f"unsupported session surface: {surface!r}")
        ttl = args.get("idle_ttl_s")
        try:
            res = self.sessions.open(
                surface, guest, idle_ttl_s=float(ttl) if ttl is not None else None
            )
        except (TypeError, ValueError) as exc:
            return _err("invalid_input", str(exc), next_action="hv_session_open()")
        return _bound(res, 2048)

    def hv_session_step(self, args: dict[str, Any]) -> dict[str, Any]:
        sid = str(args.get("session_id") or "").strip()
        action = str(args.get("action") or "").strip()
        if not sid or not action:
            return _err("invalid_input", "session_id and action are required")
        raw_params = args.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        merged = {k: v for k, v in args.items() if k not in ("session_id", "action", "params")}
        merged.update(params)
        try:
            res = self.sessions.step(sid, action, merged)
        except session_mod.SessionError as exc:
            msg = str(exc)
            kind = "not_found" if "not found or expired" in msg else "invalid_input"
            return _err(kind, msg, next_action="hv_session_open()" if kind == "not_found" else "fix session args")
        return _bound(res, 2048)

    def hv_session_close(self, args: dict[str, Any]) -> dict[str, Any]:
        sid = str(args.get("session_id") or "").strip()
        if not sid:
            return _err("invalid_input", "session_id is required")
        return _bound(self.sessions.close(sid), 2048)

    def close(self) -> None:
        try:
            self.sessions.close_all()
        except Exception:
            pass

    def hv_export_repro(self, args: dict[str, Any]) -> dict[str, Any]:
        job_id = str(args.get("job_id") or "").strip()
        case_id = str(args.get("case_id") or "").strip()
        if not job_id or not case_id:
            return _err("invalid_input", "hv_export_repro requires job_id and case_id")
        out_dir = (
            probe.validate_allowed_path(str(args["out_dir"]))
            if args.get("out_dir")
            else (config.state_dir() / "repro" / f"{job_id}-{case_id}")
        )
        res = export_repro(job_id, case_id, out_dir)
        return _bound(res, 2048)


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 Dispatcher
# ---------------------------------------------------------------------------
class McpDispatcher:
    def __init__(self, service: ToolService) -> None:
        self.service = service

    def handle(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return self._rpc_error(None, -32600, "Invalid Request")
        req_id = msg.get("id")
        is_notification = "id" not in msg
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return None if is_notification else self._rpc_error(req_id, -32600, "Invalid Request")
        raw_params = msg.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return None
        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or "")
            proto = client_proto if client_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
            return self._rpc_result(
                req_id,
                {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "hvlab-mcp", "version": __version__},
                },
            )
        if method == "ping":
            return self._rpc_result(req_id, {})
        if method == "tools/list":
            return self._rpc_result(req_id, {"tools": TOOL_DEFS})
        if method == "resources/list":
            return self._rpc_result(req_id, {"resources": []})
        if method == "prompts/list":
            return self._rpc_result(req_id, {"prompts": []})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                return self._rpc_error(req_id, -32602, "tools/call requires string 'name'")
            arguments = params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return self._rpc_error(req_id, -32602, "tools/call 'arguments' must be an object")
            res = self.service.call(name, arguments)
            text = json.dumps(res, ensure_ascii=False, separators=(",", ":"))
            return self._rpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": text}],
                    "isError": not bool(res.get("ok", False)),
                },
            )
        if is_notification:
            return None
        return self._rpc_error(req_id, -32601, f"Method not found: {method}")

    @staticmethod
    def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


# ---------------------------------------------------------------------------
# Transports: stdio & Streamable HTTP
# ---------------------------------------------------------------------------
def run_stdio(dispatcher: McpDispatcher) -> int:
    real_out = sys.stdout
    sys.stdout = sys.stderr
    try:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            resp: dict[str, Any] | None
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError as exc:
                resp = McpDispatcher._rpc_error(None, -32700, f"Parse error: {exc}")
            else:
                resp = dispatcher.handle(msg)
            if resp is not None:
                real_out.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
                real_out.flush()
    finally:
        sys.stdout = real_out
        try:
            dispatcher.service.close()
        except Exception:
            pass
        dispatcher.service.pool.close_all()
    return 0


class _SessionRegistry:
    def __init__(self, ttl_s: float = 300.0) -> None:
        self._ttl_s = max(10.0, float(ttl_s))
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}

    def create(self) -> str:
        sid = uuid.uuid4().hex
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._sessions[sid] = now
        return sid

    def valid_and_touch(self, sid: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            if sid in self._sessions:
                self._sessions[sid] = now
                return True
            return False

    def delete(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)

    def count(self) -> int:
        with self._lock:
            self._prune_locked(time.monotonic())
            return len(self._sessions)

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, ts in self._sessions.items() if (now - ts) > self._ttl_s]
        for k in expired:
            self._sessions.pop(k, None)


def create_http_server(
    dispatcher: McpDispatcher,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    mcp_path: str = "/mcp",
    token: str | None = None,
    session_ttl_s: float = 300.0,
) -> ThreadingHTTPServer:
    path_norm = "/" + mcp_path.strip("/")
    sessions = _SessionRegistry(ttl_s=session_ttl_s)
    expected_auth = f"Bearer {token}" if token else None

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stderr.write(f"[hvlab-mcp] {format % args}\n")

        def _send_json(self, code: int, obj: dict[str, Any], headers: dict[str, str] | None = None) -> None:
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_empty(self, code: int) -> None:
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _check_auth(self) -> bool:
            if not expected_auth:
                return True
            got = self.headers.get("Authorization") or ""
            if not hmac.compare_digest(got, expected_auth):
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            clean_path = self.path.split("?", 1)[0]
            if clean_path == "/health":
                # Unauthenticated liveness only; no topology/job leakage.
                self._send_json(200, {"ok": True})
                return
            if clean_path == "/status":
                if not self._check_auth():
                    return
                mode = os.environ.get("HVLAB_BACKEND", "ssh").strip().lower() or "ssh"
                js = runner.jobs_summary(active=True, limit=20)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "hvlab-mcp",
                        "version": __version__,
                        "schema_version": 1,
                        "backend": mode,
                        "sessions": sessions.count(),
                        "session_pool": dispatcher.service.pool.stats(),
                        "active_jobs": js.get("jobs", []),
                        "pool_stats": dispatcher.service.pool.stats(),
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            clean_path = self.path.split("?", 1)[0]
            if clean_path != path_norm:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            if not self._check_auth():
                return
            sid = self.headers.get("Mcp-Session-Id") or ""
            if sid:
                sessions.delete(sid)
            self._send_empty(204)

        def do_POST(self) -> None:  # noqa: N802
            clean_path = self.path.split("?", 1)[0]
            if clean_path != path_norm:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            if not self._check_auth():
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                return
            if length > MAX_HTTP_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "payload too large"})
                return
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                msg = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(200, McpDispatcher._rpc_error(None, -32700, f"Parse error: {exc}"))
                return

            method = msg.get("method") if isinstance(msg, dict) else None
            in_sid = self.headers.get("Mcp-Session-Id") or ""
            out_headers: dict[str, str] = {}
            if method == "initialize":
                sid = sessions.create()
                out_headers["Mcp-Session-Id"] = sid
            elif in_sid:
                if not sessions.valid_and_touch(in_sid):
                    self._send_json(404, {"ok": False, "error": "session not found or expired"})
                    return
                out_headers["Mcp-Session-Id"] = in_sid

            resp = dispatcher.handle(msg)
            if resp is None:
                self._send_empty(202)
                return
            self._send_json(200, resp, headers=out_headers)

    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    return _Server((host, port), Handler)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hvlab-mcp",
        description="Hyper-V Lab MCP Server (stdio and Streamable HTTP transports)",
    )
    p.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    p.add_argument("--host", default=os.environ.get("HVLAB_MCP_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("HVLAB_MCP_PORT", "8765")))
    p.add_argument("--path", default="/mcp")
    p.add_argument(
        "--allow-insecure-local",
        action="store_true",
        help="allow loopback HTTP without a token (default: require token file/env)",
    )
    p.add_argument(
        "--idle-ttl-s",
        type=float,
        default=float(os.environ.get("HVLAB_MCP_IDLE_TTL_S", "300")),
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    pool = SessionPool(idle_ttl_s=args.idle_ttl_s)
    service = ToolService(pool)
    dispatcher = McpDispatcher(service)
    if args.transport == "stdio":
        return run_stdio(dispatcher)
    token, token_err = resolve_http_token(
        args.host, allow_insecure_local=bool(args.allow_insecure_local)
    )
    if token_err:
        sys.stderr.write(f"[hvlab-mcp] startup refused: {token_err}\n")
        sys.stderr.flush()
        return 2
    server = create_http_server(
        dispatcher,
        host=args.host,
        port=args.port,
        mcp_path=args.path,
        token=token,
        session_ttl_s=args.idle_ttl_s,
    )
    sys.stderr.write(
        f"[hvlab-mcp] listening on http://{args.host}:{server.server_address[1]}/{args.path.strip('/')}\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            service.close()
        except Exception:
            pass
        pool.close_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
