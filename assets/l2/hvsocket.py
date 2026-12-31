#!/usr/bin/env python3
"""Hyper-V sockets (hv_sock over Linux AF_VSOCK family 40) lifecycle probe.

The Linux guest API for Hyper-V sockets is AF_VSOCK (numeric 40 on x86_64)
with the hv_sock transport.  The Windows API name AF_HYPERV maps to the same
protocol family number on Windows.  This script only uses documented
socket operations and bounded, non-blocking connect attempts.
"""
import errno
import json
import os
import select
import socket
import sys

AF_HYPERV = getattr(socket, "AF_HYPERV", 40)
AF_VSOCK = getattr(socket, "AF_VSOCK", 40)
CID_ANY = getattr(socket, "VMADDR_CID_ANY", 0xFFFFFFFF)
CID_HOST = getattr(socket, "VMADDR_CID_HOST", 2)
OPS = ("socket_create", "bind", "listen", "connect_try", "lifecycle")
SOCK_TYPES = {
    "stream": socket.SOCK_STREAM,
    "seqpacket": getattr(socket, "SOCK_SEQPACKET", 5),
    "dgram": socket.SOCK_DGRAM,
}


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def module_loaded():
    for p in ("/sys/module/hv_sock", "/sys/bus/vmbus/drivers/hv_sock"):
        if os.path.exists(p):
            return True
    return False


def make_socket(family, stype):
    return socket.socket(family, stype)


def probe():
    status = {
        "opened": "0",
        "family": AF_VSOCK,
        "module_loaded": int(module_loaded()),
    }
    try:
        s = make_socket(AF_VSOCK, socket.SOCK_STREAM)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"AF_VSOCK family {AF_VSOCK} socket failed errno={e.errno}; load hv_sock", "status": status}, 1)
    try:
        port = 0x12345678
        try:
            s.bind((CID_ANY, port))
            status["bound_port"] = hex(port)
            status["bind_ok"] = 1
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"AF_VSOCK bind failed errno={e.errno}", "status": status}, 1)
        status["opened"] = "1"
        emit({"ok": True, "status": status}, 0)
    finally:
        try:
            s.close()
        except OSError:
            pass


def main():
    params = json.loads(sys.stdin.read() or "{}")
    if params.get("_expect_reject"):
        emit({"ok": False, "error": "negative control", "status": {}}, 22)
    op = str(params.get("op", "bind"))
    if op not in OPS:
        emit({"ok": False, "error": f"invalid op {op!r}", "status": {}}, 22)
    sock_type = str(params.get("sock_type", "stream"))
    if sock_type not in SOCK_TYPES:
        emit({"ok": False, "error": f"invalid sock_type {sock_type!r}", "status": {}}, 22)
    try:
        cid = int(params.get("cid", CID_HOST))
        port = int(params.get("port", 0x12345678))
        backlog = int(params.get("backlog", 1))
        timeout_ms = int(params.get("timeout_ms", 100))
        repeat = int(params.get("repeat", 1))
        family = int(params.get("family", AF_VSOCK))
        buf_size = int(params.get("buf_size", 0))
    except (TypeError, ValueError):
        emit({"ok": False, "error": "non-integer parameter", "status": {}}, 22)
    if not (0 <= cid <= 0xFFFFFFFF) or not (0 <= port <= 0xFFFFFFFF):
        emit({"ok": False, "error": "cid/port out of uint32 range", "status": {}}, 22)
    if not (0 <= backlog <= 128) or not (0 <= timeout_ms <= 2000):
        emit({"ok": False, "error": "backlog/timeout out of bounds", "status": {}}, 22)
    if not (1 <= repeat <= 16) or family not in (AF_VSOCK, AF_HYPERV):
        emit({"ok": False, "error": "repeat/family out of range", "status": {}}, 22)
    if not (0 <= buf_size <= 1 << 20):
        emit({"ok": False, "error": "buf_size out of bounds", "status": {}}, 22)
    status = {
        "opened": "1", "op": op, "family": family, "sock_type": sock_type,
        "cid": cid, "port": port, "backlog": backlog,
        "timeout_ms": timeout_ms, "repeat": repeat, "buf_size": buf_size,
        "module_loaded": int(module_loaded()),
    }
    stype = SOCK_TYPES[sock_type]
    if sock_type != "stream":
        status["note"] = "hv_sock exposes SOCK_STREAM; non-stream socket creation is a boundary probe"
    try:
        for idx in range(repeat):
            s = make_socket(family, stype)
            try:
                if buf_size:
                    try:
                        s.setsockopt(family, getattr(socket, "SO_VM_SOCKETS_BUFFER_SIZE", 0), buf_size)
                    except OSError as e:
                        status.setdefault("setsockopt_errno", e.errno)
                if op == "socket_create":
                    pass
                elif op == "bind":
                    s.bind((cid, port))
                    status["sockname"] = list(s.getsockname()) if isinstance(s.getsockname(), tuple) else str(s.getsockname())
                elif op == "listen":
                    s.bind((cid, port))
                    s.listen(backlog)
                    status["listening"] = 1
                elif op == "lifecycle":
                    s.bind((cid, port))
                    s.listen(backlog)
                    status["listening"] = 1
                elif op == "connect_try":
                    s.setblocking(False)
                    r = s.connect_ex((cid, port))
                    so_err = None
                    state = "error"
                    if r == 0:
                        state = "connected"
                    elif r in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                        _, w, _ = select.select([], [s], [], timeout_ms / 1000.0)
                        if w:
                            so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                            state = "connected" if so_err == 0 else "error"
                            r = so_err
                        else:
                            state = "timeout"
                            r = errno.ETIMEDOUT
                    else:
                        so_err = r
                    status["connect_rc"] = r
                    status["state"] = state
                    if so_err is not None:
                        status["errno"] = so_err
                    if state == "connected":
                        status["connected"] = 1
                if idx == 0 and op == "bind":
                    sn = s.getsockname()
                    status["sockname"] = list(sn) if isinstance(sn, tuple) else str(sn)
            finally:
                try:
                    s.close()
                except OSError:
                    pass
        status["iterations"] = repeat
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"{op} failed errno={e.errno}: {e.strerror or e}", "status": status}, 1)
    except (TypeError, ValueError) as e:
        emit({"ok": False, "error": f"address rejected: {e}", "status": status}, 22)
    emit({"ok": True, "status": status}, 0)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "probe":
        probe()
    main()
