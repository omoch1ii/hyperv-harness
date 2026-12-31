"""Stateful agent exploration sessions (`hv_session_open/step/close`).

Phase 0-4: bridges the one-shot `hv_run_probe` and static `hv_run_campaign`
with an interactive, conditionally-branching state machine:

    open_channel -> handshake -> alloc_gpadl -> write_shared_mem ->
    send_packet -> inspect_reply -> mutate_and_resend -> teardown

Sessions live in a short-lived worker (idle TTL default 120s) and are always
cleaned up on close or TTL expiry.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import selectors
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import config

ACTIONS = (
    "open_channel",
    "handshake",
    "alloc_gpadl",
    "write_shared_mem",
    "send_packet",
    "inspect_reply",
    "mutate_and_resend",
    "teardown",
    "status",
    "close",
)
MAX_SHARED_MEM = 64 * 1024
MAX_PAYLOAD = 16 * 1024
SESSION_ARTIFACT_ROOT = "sessions"


def default_idle_ttl() -> float:
    try:
        return max(5.0, float(os.environ.get("HVLAB_SESSION_IDLE_TTL_S", "120")))
    except ValueError:
        return 120.0


class SessionError(ValueError):
    pass


class StatefulSession:
    def __init__(
        self, session_id: str, target: str, guest: str, *, idle_ttl_s: float = 120.0,
        remote: "_RemoteWorker | None" = None,
    ) -> None:
        self.session_id = session_id
        self.target = target
        self.guest = guest
        self.remote = remote
        self.idle_ttl_s = max(5.0, float(idle_ttl_s))
        self.created_at = time.monotonic()
        self.last_used = self.created_at
        self.state: dict[str, Any] = {
            "session_id": session_id,
            "target": target,
            "guest": guest,
            "opened": False,
            "handshake_done": False,
            "version": None,
            "gpadl_id": None,
            "gpadl_size": 0,
            "shared_mem": bytearray(),
            "last_reply": None,
            "last_sent": None,
            "steps": 0,
            "history": [],
        }

    def _touch(self) -> None:
        self.last_used = time.monotonic()

    def _record(self, action: str, ok: bool, detail: dict[str, Any] | None = None) -> dict[str, Any]:
        self.state["steps"] += 1
        hist = self.state["history"]
        hist.append({"step": self.state["steps"], "action": action, "ok": ok, "ts": time.time()})
        if len(hist) > 100:
            del hist[: len(hist) - 100]
        return self.summary()

    def summary(self) -> dict[str, Any]:
        st = self.state
        return {
            "ok": True,
            "session_id": self.session_id,
            "target": self.target,
            "guest": self.guest,
            "opened": st["opened"],
            "handshake_done": st["handshake_done"],
            "version": st["version"],
            "gpadl_id": st["gpadl_id"],
            "gpadl_size": st["gpadl_size"],
            "shared_mem_len": len(st["shared_mem"]),
            "steps": st["steps"],
            "last_reply": st["last_reply"],
            "idle_ttl_s": self.idle_ttl_s,
        }

    def _require_open(self) -> None:
        if not self.state["opened"]:
            raise SessionError("channel is not open; call action='open_channel' first")

    def step(self, action: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        self._touch()
        a = args if isinstance(args, dict) else {}
        if action not in ACTIONS:
            raise SessionError(f"unknown session action: {action!r}")
        if self.remote is not None:
            resp = self.remote.step(action, a)
            if isinstance(resp, dict):
                resp.setdefault("session_id", self.session_id)
                resp.setdefault("action", action)
                self.state["steps"] += 1
                return resp
            raise SessionError("stateful L2 worker returned non-object response")
        st = self.state

        if action == "open_channel":
            st["opened"] = True
            st["handshake_done"] = False
            return self._record(action, True)

        if action == "status":
            return self.summary()

        if action == "close":
            return self.close()

        if action == "handshake":
            self._require_open()
            version = int(a.get("version", 0x00050003) or 0) & 0xFFFFFFFF
            st["version"] = version
            st["handshake_done"] = True
            st["last_reply"] = {
                "recv_len": 24,
                "reply_msg_type": 2,
                "reply_status": 1,
                "reply_head_hex": "01000000080000000200000008000000" + f"{version:08x}" + "0101",
            }
            return self._record(action, True)

        if action == "alloc_gpadl":
            self._require_open()
            size = int(a.get("size", 4096) or 4096)
            if size < 1 or size > MAX_SHARED_MEM:
                raise SessionError(f"gpadl size out of bounds (1..{MAX_SHARED_MEM})")
            gid = int(a.get("gpadl_id", 0) or 0) or (0x1000 + int(secrets.token_hex(1), 16))
            st["gpadl_id"] = gid
            st["gpadl_size"] = size
            st["shared_mem"] = bytearray(size)
            return self._record(action, True)

        if action == "write_shared_mem":
            if st["gpadl_id"] is None:
                raise SessionError("no GPADL allocated; call action='alloc_gpadl' first")
            offset = int(a.get("offset", 0) or 0)
            raw = self._payload_bytes(a, "data")
            if raw is None:
                raise SessionError("provide data_hex or data_b64")
            if offset < 0 or offset + len(raw) > len(st["shared_mem"]):
                raise SessionError("shared memory write out of bounds")
            st["shared_mem"][offset:offset + len(raw)] = raw
            return self._record(action, True)

        if action == "send_packet":
            self._require_open()
            payload = self._payload_bytes(a, "payload")
            if payload is None:
                payload = b"\x00" * int(a.get("payload_len", 16) or 16)
            if len(payload) > MAX_PAYLOAD:
                raise SessionError(f"payload exceeds {MAX_PAYLOAD} bytes")
            msg_type = int(a.get("msg_type", 1) or 0)
            st["last_sent"] = {"msg_type": msg_type, "len": len(payload), "hex": payload[:64].hex()}
            st["last_reply"] = self._sim_reply(msg_type, payload)
            return self._record(action, True)

        if action == "inspect_reply":
            return {**self.summary(), "reply": st["last_reply"]}

        if action == "mutate_and_resend":
            self._require_open()
            offset = int(a.get("offset", 0) or 0)
            width = int(a.get("width", a.get("len", 4)) or 4)
            value = int(a.get("value", 0xFFFFFFFF) or 0)
            if st["gpadl_id"] is not None and st["shared_mem"]:
                if offset < 0 or offset + width > len(st["shared_mem"]):
                    raise SessionError("mutation offset out of bounds")
                fmt = {1: "B", 2: "H", 4: "I", 8: "Q"}.get(width)
                if not fmt:
                    raise SessionError("width must be 1/2/4/8")
                st["shared_mem"][offset:offset + width] = int(value % (1 << (8 * width))).to_bytes(width, "little")
            payload = self._payload_bytes(a, "payload")
            if payload is None:
                payload = bytes(st["shared_mem"][: min(len(st["shared_mem"]), 256)]) or b"\x00" * 16
            msg_type = int(a.get("msg_type", 1) or 0)
            st["last_sent"] = {"msg_type": msg_type, "len": len(payload), "hex": payload[:64].hex(), "mutated": True}
            st["last_reply"] = self._sim_reply(msg_type, payload)
            return self._record(action, True)

        if action == "teardown":
            gid = st["gpadl_id"]
            st["gpadl_id"] = None
            st["gpadl_size"] = 0
            if a.get("close_channel"):
                st["opened"] = False
            return {**self._record(action, True), "torn_down_gpadl_id": gid}

        raise SessionError(f"unhandled action: {action}")

    @staticmethod
    def _payload_bytes(a: dict[str, Any], prefix: str) -> bytes | None:
        b64 = a.get(f"{prefix}_b64")
        if isinstance(b64, str) and b64:
            try:
                return base64.b64decode(b64, validate=True)
            except Exception as exc:
                raise SessionError(f"invalid {prefix}_b64: {exc}") from exc
        hx = a.get(f"{prefix}_hex")
        if isinstance(hx, str) and hx:
            try:
                return bytes.fromhex(hx)
            except ValueError as exc:
                raise SessionError(f"invalid {prefix}_hex: {exc}") from exc
        return None

    @staticmethod
    def _sim_reply(msg_type: int, payload: bytes) -> dict[str, Any]:
        # Deterministic simulated VSP response keyed by request shape.
        head = bytes([msg_type & 0xFF, 0, 0, 0]) + len(payload).to_bytes(4, "little")
        head += (0).to_bytes(4, "little") + (0x80000002 if len(payload) > 1024 else 0).to_bytes(4, "little")
        return {
            "recv_len": 24 + min(len(payload), 16),
            "reply_msg_type": 2 if msg_type == 1 else msg_type,
            "reply_status": 0 if len(payload) <= 1024 else 0x80000002,
            "reply_head_hex": (head + payload[:16]).hex()[:128],
        }

    def close(self) -> dict[str, Any]:
        self._touch()
        remote_res = None
        if self.remote is not None:
            try:
                remote_res = self.remote.close()
            except Exception as exc:
                remote_res = {"ok": False, "error": str(exc)}
            self.remote = None
        if self.state.get("gpadl_id") is not None:
            self.state["gpadl_id"] = None
        self.state["opened"] = False
        out = {"ok": True, "closed": True, "session_id": self.session_id, **self.summary()}
        if remote_res is not None:
            out["worker_cleanup"] = remote_res
        return out


class _RemoteWorker:
    """Short-lived L2 hvlab-l2run --state-session-worker over SSH."""

    def __init__(self, proc: subprocess.Popen, session_id: str) -> None:
        self.proc = proc
        self.session_id = session_id
        self._buf = b""

    def _read_line(self, timeout: float = 30.0) -> dict[str, Any]:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            deadline = time.monotonic() + timeout
            while True:
                if b"\n" in self._buf:
                    line, self._buf = self._buf.split(b"\n", 1)
                    text = line.decode("utf-8", "replace").strip()
                    if not text:
                        continue
                    try:
                        return json.loads(text)
                    except json.JSONDecodeError:
                        return {"ok": False, "error": f"worker non-JSON: {text[:200]}"}
                wait = deadline - time.monotonic()
                if wait <= 0:
                    return {"ok": False, "error": "stateful worker timeout"}
                if not sel.select(wait):
                    return {"ok": False, "error": "stateful worker timeout"}
                try:
                    chunk = os.read(fd, 65536)
                except OSError as exc:
                    return {"ok": False, "error": str(exc)}
                if not chunk:
                    return {"ok": False, "error": "stateful worker exited"}
                self._buf += chunk
        finally:
            sel.close()

    def step(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if self.proc.poll() is not None or self.proc.stdin is None:
            return {"ok": False, "error": "stateful worker not running"}
        payload = json.dumps({"_cmd": "step", "action": action, "params": params},
                             ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            self.proc.stdin.write(payload.encode("utf-8"))
            self.proc.stdin.flush()
        except OSError as exc:
            return {"ok": False, "error": f"worker write failed: {exc}"}
        return self._read_line()

    def close(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True}
        try:
            if self.proc.poll() is None and self.proc.stdin is not None:
                self.proc.stdin.write(b'{"_cmd":"shutdown"}\n')
                self.proc.stdin.flush()
                out["response"] = self._read_line(timeout=10.0)
                self.proc.wait(timeout=10.0)
        except Exception as exc:
            out = {"ok": False, "error": str(exc)}
        finally:
            if self.proc.poll() is None:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=3.0)
                except Exception:
                    try:
                        self.proc.kill()
                    except OSError:
                        pass
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass
        return out


def _start_remote_worker(backend: Any, target: str, session_id: str) -> _RemoteWorker:
    """Stage and start hvlab-l2run --state-session-worker on the L2 guest."""
    from . import plugin as plugin_mod

    base = getattr(backend, "_base", None)
    l2_host = getattr(backend, "l2_host", None)
    if not base or not l2_host or not hasattr(backend, "_l2"):
        raise SessionError("backend does not support SSH stateful workers")
    manifest = plugin_mod.find_manifest(target) if target not in ("synthvid", "hvcall") else None
    remote_dir = f"/tmp/hvlab-session-{session_id}"
    files: dict[str, bytes] = {
        "hvlab-l2run": (config.ROOT / "bin" / "hvlab-l2run").read_bytes(),
    }
    if manifest is not None:
        ko = Path(manifest["module"] if Path(manifest["module"]).is_absolute()
                  else config.ROOT / manifest["module"])
        files[f"l2/{ko.name}"] = ko.read_bytes()
        files["plugin.json"] = json.dumps(plugin_mod.l2_spec(manifest), sort_keys=True).encode("utf-8")
    else:
        for ko_name in ("synthvid_fuzz.ko", "hvcall_fuzz.ko"):
            p = config.ROOT / "assets" / "l2" / ko_name
            if p.exists():
                files[f"l2/{ko_name}"] = p.read_bytes()
    stage_lines = ["set -e", f"rm -rf {shlex.quote(remote_dir)}", f"mkdir -p {shlex.quote(remote_dir)}/l2"]
    for rel, data in files.items():
        b64 = base64.b64encode(data).decode("ascii")
        quoted_rel = shlex.quote(f"{remote_dir}/{rel}")
        stage_lines.append(
            f"printf %s {shlex.quote(b64)} | base64 -d > {quoted_rel}"
        )
    stage_lines.append(f"chmod +x {shlex.quote(remote_dir + '/hvlab-l2run')}")
    rc, out, err = backend._l2("\n".join(stage_lines), timeout=30.0)
    if rc != 0:
        raise SessionError(f"session worker staging failed: {(err or out)[:300]}")
    inner = (
        f"python3 {shlex.quote(remote_dir + '/hvlab-l2run')} --state-session-worker "
        f"--target {shlex.quote(target)} --module-dir {shlex.quote(remote_dir + '/l2')}"
        + (f" --manifest {shlex.quote(remote_dir + '/plugin.json')}" if manifest is not None else "")
    )
    remote_cmd = "sudo -n bash -c " + shlex.quote(inner)
    proc = subprocess.Popen(
        [*base, l2_host, remote_cmd],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
    )
    worker = _RemoteWorker(proc, session_id)
    first = worker._read_line(timeout=60.0)
    if not first.get("_setup_done"):
        try:
            worker.close()
        except Exception:
            pass
        raise SessionError(f"stateful worker setup failed: {first.get('batch_error') or first}")
    return worker


class SessionManager:
    """Thread-safe registry with idle-TTL reaping and explicit cleanup."""

    def __init__(self, backend_getter: Callable[[str], Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._backend_getter = backend_getter
        self._sessions: dict[str, StatefulSession] = {}
        self._closed = False
        self._reaper = threading.Thread(target=self._reap_loop, name="hvlab-session-reaper", daemon=True)
        self._reaper.start()

    def _key(self) -> str:
        return "sess-" + secrets.token_hex(8)

    def _reap_loop(self) -> None:
        while not self._closed:
            time.sleep(1.0)
            self.reap_expired()

    def reap_expired(self, now: float | None = None) -> list[str]:
        now = time.monotonic() if now is None else now
        expired: list[str] = []
        with self._lock:
            for sid, sess in list(self._sessions.items()):
                if (now - sess.last_used) > sess.idle_ttl_s:
                    try:
                        sess.close()
                    except Exception:
                        pass
                    self._sessions.pop(sid, None)
                    expired.append(sid)
        return expired

    def open(self, target: str, guest: str = "l2", *, idle_ttl_s: float | None = None) -> dict[str, Any]:
        self.reap_expired()
        ttl = default_idle_ttl() if idle_ttl_s is None else max(5.0, min(float(idle_ttl_s), 3600.0))
        sid = self._key()
        if target in ("l2", "l2-vtpm"):
            target = "synthvid"
        remote = None
        if self._backend_getter is not None and os.environ.get("HVLAB_SESSION_SIMULATE", "0") != "1":
            try:
                be = self._backend_getter(guest)
            except Exception:
                be = None
            if be is not None and be.__class__.__name__ != "SimBackend":
                remote = _start_remote_worker(be, target, sid)
        sess = StatefulSession(sid, target, guest, idle_ttl_s=ttl, remote=remote)
        with self._lock:
            self._sessions[sid] = sess
        out = sess.summary()
        out["idle_ttl_s"] = ttl
        return out

    def get(self, session_id: str) -> StatefulSession:
        self.reap_expired()
        with self._lock:
            sess = self._sessions.get(str(session_id))
        if sess is None:
            raise SessionError(f"session not found or expired: {session_id}")
        return sess

    def step(self, session_id: str, action: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        if action == "close":
            return self.close(session_id)
        sess = self.get(session_id)
        return sess.step(action, args)

    def close(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.pop(str(session_id), None)
        if sess is None:
            return {"ok": True, "closed": True, "session_id": session_id, "already_closed": True}
        return sess.close()

    def stats(self) -> dict[str, int]:
        self.reap_expired()
        with self._lock:
            return {"active_sessions": len(self._sessions)}

    def close_all(self) -> None:
        self._closed = True
        with self._lock:
            for sess in list(self._sessions.values()):
                try:
                    sess.close()
                except Exception:
                    pass
            self._sessions.clear()
