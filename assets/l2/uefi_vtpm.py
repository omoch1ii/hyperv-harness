#!/usr/bin/env python3
"""UEFI runtime variable services and vTPM capability-gated boundary probe.

The UEFI half uses efivarfs (read-only) and, when the in-tree efi_test driver
has been loaded, the /dev/efi_test ioctl ABI for read-only variable queries.
The vTPM half is capability-gated on /dev/tpm* and never required for the
UEFI surface probe to succeed.
"""
import ctypes
import glob
import json
import os
import re
import select
import struct
import sys

EFIVARS = "/sys/firmware/efi/efivars"
EFI_TEST = "/dev/efi_test"
GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
VAR_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
TEST_GUID = "5a2f8b9e-1111-4222-8333-944455556666"
OPS = (
    "efi_capabilities", "efivar_list", "efivar_read",
    "efi_test_qvi", "efi_test_get", "vtpm_capabilities",
    "vtpm_open_close", "vtpm_txn",
    "efivar_set", "efivar_mass", "vtpm_cmd_boundary",
)
STATUS_NAMES = {
    0: "SUCCESS",
    0x8000000000000002: "INVALID_PARAMETER",
    0x8000000000000003: "UNSUPPORTED",
    0x8000000000000005: "BUFFER_TOO_SMALL",
    0x8000000000000007: "DEVICE_ERROR",
    0x8000000000000008: "WRITE_PROTECTED",
    0x8000000000000009: "OUT_OF_RESOURCES",
    0x800000000000000e: "NOT_FOUND",
    0x800000000000000f: "ACCESS_DENIED",
    0x800000000000001a: "SECURITY_VIOLATION",
    0x800000000000001b: "INTEGRITY_VIOLATION",
}

# Linux asm-generic ioctl encoding (x86_64).
_IOC_WRITE = 1
_IOC_READ = 2


def _ioc(direction, typ, nr, size):
    return ((direction << 30) | (size << 16) | (ord(typ) << 8) | nr) & 0xFFFFFFFF


class EfiGuid(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("b", ctypes.c_uint8 * 16)]


class EfiGetVariable(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("variable_name", ctypes.c_void_p),
        ("vendor_guid", ctypes.c_void_p),
        ("attributes", ctypes.c_void_p),
        ("data_size", ctypes.c_void_p),
        ("data", ctypes.c_void_p),
        ("status", ctypes.c_void_p),
    ]


class EfiQueryVariableInfo(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("attributes", ctypes.c_uint32),
        ("maximum_variable_storage_size", ctypes.c_void_p),
        ("remaining_variable_storage_size", ctypes.c_void_p),
        ("maximum_variable_size", ctypes.c_void_p),
        ("status", ctypes.c_void_p),
    ]


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def guid_bytes(text):
    if not GUID_RE.match(text):
        raise ValueError("invalid GUID")
    clean = text.replace("-", "")
    raw = bytearray(bytes.fromhex(clean))
    # EFI mixed-endian: first three fields are little-endian in memory.
    raw[0:4] = raw[0:4][::-1]
    raw[4:6] = raw[4:6][::-1]
    raw[6:8] = raw[6:8][::-1]
    return bytes(raw)


def efi_status_name(st):
    return STATUS_NAMES.get(st, "OTHER")


def tpm_devices():
    devs = sorted(glob.glob("/dev/tpm*"))
    cls = []
    if os.path.isdir("/sys/class/tpm"):
        cls = sorted(os.listdir("/sys/class/tpm"))
    return devs, cls


def efivar_entries(limit):
    entries = []
    if os.path.isdir(EFIVARS):
        try:
            with os.scandir(EFIVARS) as it:
                for ent in it:
                    if ent.name.startswith("."):
                        continue
                    entries.append(ent.name)
                    if len(entries) >= limit:
                        break
        except OSError:
            pass
    return sorted(entries)


def read_efivar(name, guid, max_read):
    path = os.path.join(EFIVARS, f"{name}-{guid.lower()}")
    with open(path, "rb") as f:
        data = f.read(max_read)
    if len(data) >= 4:
        attr = struct.unpack_from("<I", data, 0)[0]
        body = data[4:]
    else:
        attr = 0
        body = b""
    return attr, body


def efivar_write(name, guid, attrs, data, delete_after=False):
    """SetVariable via efivarfs on an isolated TEST GUID namespace only."""
    if guid.lower() == GLOBAL_GUID.lower():
        raise ValueError("refusing SetVariable on the global EFI GUID; use an isolated test GUID")
    if not VAR_RE.match(name) or not GUID_RE.match(guid):
        raise ValueError("invalid var_name or guid")
    path = os.path.join(EFIVARS, f"{name}-{guid.lower()}")
    blob = struct.pack("<I", attrs & 0xFFFFFFFF) + bytes(data)
    out = {"path": path, "name": name, "guid": guid, "attributes": attrs & 0xFFFFFFFF,
           "data_len": len(data), "write_len": len(blob)}
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            out["write_rc"] = os.write(fd, blob)
        finally:
            os.close(fd)
        out["ok_write"] = True
    except OSError as e:
        out["errno"] = e.errno
        out["ok_write"] = False
    if delete_after:
        try:
            os.unlink(path)
            out["deleted"] = True
        except OSError as e:
            out["delete_errno"] = e.errno
            out["deleted"] = False
    return out


def efivar_mass(count, size, attrs, guid, delete_after=True):
    results = {"created": 0, "deleted": 0, "errors": {}, "max_data_len": 0}
    count = max(1, min(int(count), 512))
    size = max(0, min(int(size), 65536))
    payload = b"A" * size
    for i in range(count):
        name = f"HVLAB_M{i:04d}"
        r = efivar_write(name, guid, attrs, payload, delete_after=delete_after)
        if r.get("ok_write"):
            results["created"] += 1
            results["max_data_len"] = max(results["max_data_len"], size)
        elif "errno" in r:
            k = str(r["errno"])
            results["errors"][k] = results["errors"].get(k, 0) + 1
        if r.get("deleted"):
            results["deleted"] += 1
    return results


def vtpm_cmd_boundary(dev, params, timeout_ms):
    """TPM2 command-buffer boundary probe on /dev/tpmrm0 (or /dev/tpm0)."""
    devs, _ = tpm_devices()
    path = tpm_path(str(params.get("tpm_dev", "auto")))
    if path is None:
        raise ValueError("invalid tpm_dev path")
    if not path or not os.path.exists(path):
        raise OSError(2, "no TPM device")
    raw_hex = str(params.get("tpm_cmd_hex", "") or "")
    if raw_hex:
        cmd = bytes.fromhex(raw_hex)
    else:
        # Structured TPM2 command header: tag, size (overridable), ordinal.
        size_override = int(params.get("tpm_size_override", 0) or 0)
        ordinal = int(params.get("tpm_ordinal", 0x80) or 0x80)
        body_len = max(0, min(int(params.get("tpm_body_len", 0) or 0), 4096))
        declared = size_override if size_override else 10 + body_len
        cmd = struct.pack(">HII", 0x8001, declared & 0xFFFFFFFF, ordinal & 0xFFFFFFFF) + b"\x00" * body_len
    if len(cmd) > 65536:
        cmd = cmd[:65536]
    out = {"device": path, "cmd_len": len(cmd), "cmd_prefix_hex": cmd[:16].hex(),
           "devices": devs}
    try:
        fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
    except OSError as e:
        out["errno"] = e.errno
        return out
    try:
        try:
            n = os.write(fd, cmd) if cmd else 0
            out["write_rc"] = n
        except OSError as e:
            out["write_errno"] = e.errno
            n = 0
        r, _, _ = select.select([fd], [], [], max(0.01, min(timeout_ms, 3000) / 1000.0))
        if r:
            try:
                data = os.read(fd, 4096)
                out["read_len"] = len(data)
                out["read_prefix_hex"] = data[:64].hex()
                if len(data) >= 6:
                    out["tpm_rc"] = struct.unpack_from(">I", data, 2)[0]
            except OSError as e:
                out["read_errno"] = e.errno
        else:
            out["read_len"] = 0
        out["tpm_rc"] = out.get("tpm_rc", 0xFFFFFFFF)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return out


def probe():
    status = {
        "opened": "0",
        "efivars": int(os.path.isdir(EFIVARS)),
        "efi_test": int(os.path.exists(EFI_TEST)),
    }
    devs, _ = tpm_devices()
    status["tpm_available"] = int(bool(devs))
    if not os.path.isdir(EFIVARS):
        emit({"ok": False, "error": "efivarfs not mounted at /sys/firmware/efi/efivars", "status": status}, 1)
    try:
        attr, body = read_efivar("SecureBoot", GLOBAL_GUID, 64)
        status["secureboot_attr"] = attr
        status["secureboot_len"] = len(body)
        status["efivars_readable"] = 1
    except OSError:
        # Some firmware hides SecureBoot; fall back to enumerating any var.
        try:
            names = efivar_entries(1)
            if not names:
                raise OSError("no efivars")
            with open(os.path.join(EFIVARS, names[0]), "rb") as f:
                f.read(16)
            status["efivars_readable"] = 1
        except OSError as e:
            status["errno"] = getattr(e, "errno", None)
            emit({"ok": False, "error": f"efivarfs read failed: {e}", "status": status}, 1)
    status["opened"] = "1"
    emit({"ok": True, "status": status}, 0)


def run_efi_test():
    fd = os.open(EFI_TEST, os.O_RDWR)
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    size_get = ctypes.sizeof(EfiGetVariable)
    size_qvi = ctypes.sizeof(EfiQueryVariableInfo)
    ioctl_get = _ioc(_IOC_WRITE | _IOC_READ, "p", 0x01, size_get)
    ioctl_qvi = _ioc(_IOC_READ, "p", 0x08, size_qvi)
    return fd, libc, ioctl_get, ioctl_qvi


def efi_test_qvi(attrs, timeout_free=True):
    fd, libc, _, ioctl_qvi = run_efi_test()
    try:
        st = ctypes.c_uint64(0xDEADBEEFDEADBEEF)
        maxst = ctypes.c_uint64(0)
        rem = ctypes.c_uint64(0)
        maxsz = ctypes.c_uint64(0)
        q = EfiQueryVariableInfo()
        q.attributes = attrs & 0xFFFFFFFF
        q.maximum_variable_storage_size = ctypes.addressof(maxst)
        q.remaining_variable_storage_size = ctypes.addressof(rem)
        q.maximum_variable_size = ctypes.addressof(maxsz)
        q.status = ctypes.addressof(st)
        ctypes.set_errno(0)
        r = libc.ioctl(fd, ctypes.c_ulong(ioctl_qvi), ctypes.byref(q))
        e = ctypes.get_errno()
        return {
            "ret": int(r), "errno": int(e),
            "efi_status": int(st.value),
            "efi_status_name": efi_status_name(int(st.value)),
            "max_storage": int(maxst.value),
            "remaining_storage": int(rem.value),
            "max_variable_size": int(maxsz.value),
        }
    finally:
        os.close(fd)


def efi_test_get(name, guid, data_size, attrs_hint=None):
    fd, libc, ioctl_get, _ = run_efi_test()
    try:
        raw_name = (name + "\x00").encode("utf-16-le")
        name_buf = ctypes.create_string_buffer(raw_name, len(raw_name))
        gb = guid_bytes(guid)
        gbuf = ctypes.create_string_buffer(gb, 16)
        st = ctypes.c_uint64(0xDEADBEEFDEADBEEF)
        attrs = ctypes.c_uint32(attrs_hint if attrs_hint is not None else 0)
        dsize = ctypes.c_ulong(data_size)
        dbuf = ctypes.create_string_buffer(max(1, data_size))
        g = EfiGetVariable()
        g.variable_name = ctypes.addressof(name_buf)
        g.vendor_guid = ctypes.addressof(gbuf)
        g.attributes = ctypes.addressof(attrs)
        g.data_size = ctypes.addressof(dsize)
        g.data = ctypes.addressof(dbuf)
        g.status = ctypes.addressof(st)
        ctypes.set_errno(0)
        r = libc.ioctl(fd, ctypes.c_ulong(ioctl_get), ctypes.byref(g))
        e = ctypes.get_errno()
        out = {
            "ret": int(r), "errno": int(e),
            "efi_status": int(st.value),
            "efi_status_name": efi_status_name(int(st.value)),
            "attributes": int(attrs.value),
            "data_size": int(dsize.value),
        }
        if r == 0 and dsize.value <= data_size:
            out["data_prefix_hex"] = bytes(dbuf.raw[:min(int(dsize.value), 64)]).hex()
        return out
    finally:
        os.close(fd)


def tpm_path(dev):
    if dev in ("", "auto"):
        devs, _ = tpm_devices()
        for pref in ("/dev/tpmrm0", "/dev/tpm0"):
            if pref in devs:
                return pref
        return devs[0] if devs else ""
    if not re.match(r"^/dev/tpm(rm)?[0-9]+$", dev):
        return None
    return dev


def main():
    params = json.loads(sys.stdin.read() or "{}")
    if params.get("_expect_reject"):
        emit({"ok": False, "error": "negative control", "status": {}}, 22)
    op = str(params.get("op", "efivar_read"))
    if op not in OPS:
        emit({"ok": False, "error": f"invalid op {op!r}", "status": {}}, 22)
    var_name = str(params.get("var_name", "SecureBoot"))
    guid = str(params.get("guid", GLOBAL_GUID))
    if not VAR_RE.match(var_name) or not GUID_RE.match(guid):
        emit({"ok": False, "error": "invalid var_name or guid", "status": {}}, 22)
    try:
        max_read = int(params.get("max_read", 256))
        limit = int(params.get("limit", 64))
        attrs = int(params.get("attributes", 7))
        data_size = int(params.get("data_size", 256))
        timeout_ms = int(params.get("timeout_ms", 200))
    except (TypeError, ValueError):
        emit({"ok": False, "error": "non-integer parameter", "status": {}}, 22)
    if not (0 <= max_read <= 4096) or not (1 <= limit <= 1024):
        emit({"ok": False, "error": "max_read/limit out of bounds", "status": {}}, 22)
    if not (0 <= data_size <= 4096) or not (0 <= timeout_ms <= 2000):
        emit({"ok": False, "error": "data_size/timeout out of bounds", "status": {}}, 22)
    if not (0 <= attrs <= 0xFFFFFFFF):
        emit({"ok": False, "error": "attributes out of range", "status": {}}, 22)
    raw = str(params.get("payload_hex", ""))
    try:
        tpm_payload = bytes.fromhex(raw) if raw else b""
    except ValueError:
        emit({"ok": False, "error": "payload_hex is not valid hex", "status": {}}, 22)
    if len(tpm_payload) > 65536:
        emit({"ok": False, "error": "payload_hex too large", "status": {}}, 22)

    devs, tpm_cls = tpm_devices()
    status = {
        "opened": "1", "op": op, "efivars": int(os.path.isdir(EFIVARS)),
        "efi_test": int(os.path.exists(EFI_TEST)),
        "tpm_available": int(bool(devs)), "tpm_class": tpm_cls,
        "var_name": var_name, "guid": guid, "max_read": max_read,
        "limit": limit, "attributes": attrs, "data_size": data_size,
        "timeout_ms": timeout_ms,
    }
    if op in ("efivar_set", "efivar_mass"):
        if not os.path.isdir(EFIVARS):
            emit({"ok": False, "error": "efivarfs not mounted", "status": status}, 1)
        test_guid = str(params.get("test_guid", TEST_GUID))
        if not GUID_RE.match(test_guid):
            emit({"ok": False, "error": "invalid test_guid", "status": status}, 22)
        test_name = str(params.get("test_var_name", "HVLAB_SET"))
        delete_after = bool(int(params.get("delete_after", 1) or 0))
        try:
            if op == "efivar_set":
                payload = bytes.fromhex(str(params.get("payload_hex", "") or "")) if params.get("payload_hex") else (
                    bytes([params.get("fill_byte", 0x41) & 0xFF]) * data_size
                )
                res = efivar_write(test_name, test_guid, attrs, payload, delete_after=delete_after)
                status.update(res)
                status["op"] = op
                emit({"ok": bool(res.get("ok_write")), "status": status,
                      "error": "" if res.get("ok_write") else f"efivar write failed errno={res.get('errno')}"},
                     0 if res.get("ok_write") else 1)
            res = efivar_mass(int(params.get("mass_count", limit) or limit), data_size,
                              attrs, test_guid, delete_after=delete_after)
            status.update(res)
            status["op"] = op
            status["test_guid"] = test_guid
            emit({"ok": res.get("created", 0) > 0, "status": status}, 0 if res.get("created", 0) > 0 else 1)
        except (ValueError, OSError) as e:
            status["error"] = str(e)
            emit({"ok": False, "error": str(e), "status": status}, 1)
    if op == "vtpm_cmd_boundary":
        try:
            res = vtpm_cmd_boundary(str(params.get("vtpm_dev", "auto")), params, timeout_ms)
        except (ValueError, OSError) as e:
            status["error"] = str(e)
            emit({"ok": False, "error": str(e), "status": status}, 1)
        status.update(res)
        status["op"] = op
        emit({"ok": True, "status": status}, 0)
    if op in ("efi_capabilities", "efivar_list", "efivar_read", "efi_test_qvi", "efi_test_get"):
        if not os.path.isdir(EFIVARS):
            emit({"ok": False, "error": "efivarfs not mounted", "status": status}, 1)
    if op == "efi_capabilities":
        names = efivar_entries(limit)
        status["var_count_sample"] = len(names)
        status["var_sample"] = names[:8]
        status["secureboot_present"] = int(any(n.startswith("SecureBoot-") for n in names))
        emit({"ok": True, "status": status}, 0)
    if op == "efivar_list":
        names = efivar_entries(limit)
        status["var_count_sample"] = len(names)
        status["var_sample"] = names[:16]
        emit({"ok": True, "status": status}, 0)
    if op == "efivar_read":
        try:
            attr, body = read_efivar(var_name, guid, max_read)
        except OSError as e:
            status["errno"] = getattr(e, "errno", None)
            emit({"ok": False, "error": f"efivar read failed: {e}", "status": status}, 1)
        status["attr"] = attr
        status["data_len"] = len(body)
        status["data_prefix_hex"] = body[:64].hex()
        emit({"ok": True, "status": status}, 0)
    if op in ("efi_test_qvi", "efi_test_get"):
        if not os.path.exists(EFI_TEST):
            status["efi_test_errno"] = 2
            emit({"ok": False, "error": "efi_test unavailable: /dev/efi_test missing (modprobe efi_test required)", "status": status}, 1)
        try:
            if op == "efi_test_qvi":
                res = efi_test_qvi(attrs)
            else:
                res = efi_test_get(var_name, guid, data_size, attrs)
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"efi_test ioctl failed errno={e.errno}", "status": status}, 1)
        status.update(res)
        if res.get("errno"):
            emit({"ok": False, "error": f"efi_test ioctl errno={res['errno']}", "status": status}, 1)
        emit({"ok": True, "status": status}, 0)
    # vTPM operations
    in_dev = params.get("vtpm_dev", "auto")
    dev = tpm_path(str(in_dev))
    if dev is None:
        emit({"ok": False, "error": "invalid vtpm_dev path", "status": status}, 22)
    if not dev or not os.path.exists(dev):
        status["device"] = dev
        emit({"ok": False, "error": "no vTPM device available (/dev/tpm0 missing)", "status": status}, 1)
    status["device"] = dev
    if op == "vtpm_capabilities":
        status["tpm_devices"] = devs
        for cand in ("tpm_version_major", "description", "capabilities"):
            p = f"/sys/class/tpm/{os.path.basename(dev)}/{cand}"
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    status[cand] = f.read(128).strip()
            except OSError:
                pass
        emit({"ok": True, "status": status}, 0)
    try:
        fd = os.open(dev, os.O_RDWR | os.O_NONBLOCK)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"vtpm open failed errno={e.errno}", "status": status}, 1)
    try:
        if op == "vtpm_open_close":
            emit({"ok": True, "status": status}, 0)
        if tpm_payload:
            try:
                n = os.write(fd, tpm_payload)
                status["write_rc"] = n
                r, _, _ = select.select([fd], [], [], timeout_ms / 1000.0)
                if r:
                    data = os.read(fd, 4096)
                    status["read_len"] = len(data)
                    status["read_prefix_hex"] = data[:64].hex()
                else:
                    status["read_len"] = 0
            except OSError as e:
                status["errno"] = e.errno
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
