#!/usr/bin/env python3
"""Integrated Components (KVP / VSS) userspace boundary probe for HVLab-L2.

Protocol:
  python3 ic_services.py probe      -> one JSON line {"ok":true,"status":{...}}
  echo '{...params...}' | python3 ic_services.py -> one JSON line result
Exit code 0 = accepted/executed, non-zero = rejected/error.
"""
import json
import os
import select
import struct
import sys

DEV = {"kvp": "/dev/vmbus/hv_kvp", "vss": "/dev/vmbus/hv_vss"}
OPS = ("open_close", "kvp_write", "vss_write")


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def parse_hex(s):
    s = str(s or "")
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def probe():
    status = {"opened": "1", "service": "kvp", "devices": {}}
    for name, path in DEV.items():
        status["devices"][name] = os.path.exists(path)
    if not any(status["devices"].values()):
        emit({"ok": False, "error": "no hv_kvp/hv_vss device present", "status": status}, 1)
    emit({"ok": True, "status": status}, 0)


def main():
    params = json.loads(sys.stdin.read() or "{}")
    if params.get("_expect_reject"):
        emit({"ok": False, "error": "negative control", "status": {}}, 22)
    service = str(params.get("service", "kvp"))
    op = str(params.get("op", "open_close"))
    if service not in DEV:
        emit({"ok": False, "error": f"invalid service {service!r}", "status": {}}, 22)
    if op not in OPS:
        emit({"ok": False, "error": f"invalid op {op!r}", "status": {}}, 22)
    try:
        msg_op = int(params.get("msg_op", 100))
        payload_len = int(params.get("payload_len", 0))
        timeout_ms = int(params.get("timeout_ms", 200))
    except (TypeError, ValueError):
        emit({"ok": False, "error": "non-integer size/op parameter", "status": {}}, 22)
    if payload_len < 0 or payload_len > 65536 or timeout_ms < 0 or timeout_ms > 10000:
        emit({"ok": False, "error": "size/timeout out of bounds", "status": {}}, 22)
    if not (0 <= msg_op <= 255):
        emit({"ok": False, "error": "msg_op out of range", "status": {}}, 22)
    raw = parse_hex(params.get("payload_hex", ""))
    if raw is None:
        emit({"ok": False, "error": "payload_hex is not valid hex", "status": {}}, 22)
    if len(raw) > payload_len:
        raw = raw[:payload_len]
    dev = DEV[service]
    status = {
        "opened": "1", "service": service, "op": op, "msg_op": msg_op,
        "payload_len": payload_len, "device": dev,
        "available": int(os.path.exists(dev)),
    }
    if not os.path.exists(dev):
        emit({"ok": False, "error": f"device missing: {dev}", "status": status}, 1)
    try:
        fd = os.open(dev, os.O_RDWR | os.O_NONBLOCK)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"open failed errno={e.errno}", "status": status}, 1)
    try:
        status["opened"] = "1"
        if op == "open_close":
            emit({"ok": True, "status": status}, 0)
        if service == "kvp" and op != "kvp_write":
            emit({"ok": False, "error": "op/service mismatch", "status": status}, 22)
        if service == "vss" and op != "vss_write":
            emit({"ok": False, "error": "op/service mismatch", "status": status}, 22)
        if service == "kvp":
            buf = bytearray(7432)
            if payload_len:
                buf = bytearray(payload_len if payload_len >= 4 else 4)
        else:
            buf = bytearray(max(12, payload_len))
        if buf:
            buf[0] = msg_op & 0xff
            if raw:
                end = min(len(buf), len(raw))
                buf[:end] = raw[:end]
        try:
            n = os.write(fd, bytes(buf))
            status["write_rc"] = n
        except OSError as e:
            status["errno"] = e.errno
        r, _, _ = select.select([fd], [], [], min(timeout_ms / 1000.0, 2.0))
        if r:
            try:
                data = os.read(fd, 8192)
                status["read_len"] = len(data)
                status["read_prefix_hex"] = data[:32].hex()
            except OSError as e:
                status["errno"] = e.errno
        else:
            status["read_len"] = 0
        emit({"ok": True, "status": status}, 0)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "probe":
        probe()
    main()
