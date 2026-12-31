#!/usr/bin/env python3
"""vSMB / Plan9 shared-filesystem surface probe.

Hyper-V vSMB/Plan9 shares are exposed in the guest as 9p/v9fs or vsmb
mounts (or, on Windows guests, as an isolation-container share).  This
probe performs read-only VFS boundary operations inside a detected share
mount.  Channel-level raw 9P framing is capability-gated on a plan9/vsmb
device and returns a clear unavailable error when the share/channel is
not present.
"""
import glob
import json
import os
import random
import stat
import sys
import threading
import time

OPS = (
    "capabilities", "mount_list", "stat_path", "readdir", "read_file", "channel_probe",
    "fuzz_raw", "fuzz_traversal", "fuzz_symlink_race", "fuzz_write_race",
)
FUZZ_OPS = ("fuzz_raw", "fuzz_traversal", "fuzz_symlink_race", "fuzz_write_race")
FS_TYPES = ("9p", "v9fs", "vsmb")
CHANNEL_GLOBS = ("/dev/vsmb*", "/dev/9p*", "/dev/vmbus/vsmb*", "/dev/vmbus/9p*")


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def decode_mount_field(s):
    return s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def share_mounts():
    out = []
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            lines = f.read(262144).splitlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        src, target, fstype, opts = parts[0], parts[1], parts[2], parts[3]
        if any(ft == fstype or fstype.startswith(ft + ".") for ft in FS_TYPES):
            out.append({
                "source": decode_mount_field(src),
                "target": decode_mount_field(target),
                "fstype": fstype,
                "options": decode_mount_field(opts)[:256],
            })
    return out


def available_filesystems():
    out = []
    try:
        with open("/proc/filesystems", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                name = line.strip().split()[-1] if line.strip() else ""
                if any(ft in name for ft in ("9p", "v9fs", "vsmb")):
                    out.append(name)
    except OSError:
        pass
    return out


def loaded_modules():
    out = []
    try:
        with open("/proc/modules", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                name = line.split()[0] if line.split() else ""
                if any(ft in name for ft in ("9p", "vsmb", "v9fs")):
                    out.append(name)
    except OSError:
        pass
    return out


def channel_devices():
    out = []
    for pat in CHANNEL_GLOBS:
        out.extend(sorted(glob.glob(pat)))
    return out


def mount_root(mounts, wanted):
    if not mounts:
        return ""
    if wanted:
        for m in mounts:
            if m["target"] == wanted:
                return m["target"]
        return ""
    return mounts[0]["target"]


def safe_path(root, rel_path):
    root_real = os.path.realpath(root)
    if rel_path in ("", ".", "/"):
        return root_real
    if rel_path.startswith("/"):
        candidate = os.path.realpath(rel_path)
    else:
        candidate = os.path.realpath(os.path.join(root_real, rel_path))
    if candidate != root_real and not candidate.startswith(root_real + os.sep):
        raise ValueError("path escapes share mount")
    return candidate


def _fuzz_dir(root):
    d = os.path.join(root, f".hvlab-fuzz-{os.getpid()}-{random.randrange(1 << 24):06x}")
    os.makedirs(d, exist_ok=True)
    return d


def fuzz_traversal(root, iters=32):
    """Send ../ chains straight to the vSMB/Plan9 VSP (no safe_path)."""
    probes = []
    for n in range(1, 9):
        rel = ("../" * n) + "etc/passwd"
        log = ("../" * n) + "Windows/System32/win.ini"
        for cand in (rel, log, ("..\\" * n) + "Windows\\System32\\win.ini"):
            path = os.path.join(root, cand)
            rec = {"cand": cand[:64]}
            try:
                st = os.lstat(path)
                rec["exists"] = True
                rec["size"] = int(st.st_size)
                rec["mode"] = oct(stat.S_IMODE(st.st_mode))
            except OSError as e:
                rec["errno"] = e.errno
            probes.append(rec)
            if len(probes) >= max(1, min(int(iters), 256)):
                return {"probes": probes, "count": len(probes), "non_enoent": sum(
                    1 for r in probes if r.get("exists") or (r.get("errno") not in (2, 20, 22, 36))
                )}
    return {"probes": probes, "count": len(probes), "non_enoent": sum(
        1 for r in probes if r.get("exists") or (r.get("errno") not in (2, 20, 22, 36))
    )}


def fuzz_symlink_race(root, iters=64):
    """Alternate a symlink target while opening the racing path (TOCTOU)."""
    d = _fuzz_dir(root)
    victim = os.path.join(d, "victim")
    link = os.path.join(d, "race")
    outside = "/etc/passwd"
    try:
        with open(victim, "w", encoding="utf-8") as f:
            f.write("benign")
        with open(os.path.join(d, "b.bin"), "w", encoding="utf-8") as f:
            f.write("benign")
    except OSError as e:
        return {"error": f"cannot prepare race dir: {e}", "errno": e.errno}
    stop = threading.Event()
    flips = [0]

    def flipper():
        i = 0
        while not stop.is_set():
            try:
                tmp = link + ".tmp"
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                os.symlink(outside if (i & 1) else victim, tmp)
                os.replace(tmp, link)
                flips[0] += 1
            except OSError:
                pass
            i += 1

    t = threading.Thread(target=flipper, daemon=True)
    t.start()
    opens = 0
    escapes = 0
    errnos = {}
    for _ in range(max(1, min(int(iters), 512))):
        try:
            # Deliberately omit O_NOFOLLOW inside fuzz_raw: the race must reach
            # the host vSMB/Plan9 VSP symlink resolution path.
            fd = os.open(link, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as e:
            errnos[str(e.errno)] = errnos.get(str(e.errno), 0) + 1
            continue
        opens += 1
        try:
            data = os.read(fd, 64)
            if b"root:" in data:
                escapes += 1
        except OSError:
            pass
        finally:
            os.close(fd)
    stop.set()
    t.join(timeout=1.0)
    try:
        os.unlink(link)
    except OSError:
        pass
    try:
        os.unlink(victim)
    except OSError:
        pass
    try:
        os.rmdir(d)
    except OSError:
        pass
    return {"iters": iters, "flips": flips[0], "opens": opens,
            "escapes": escapes, "errnos": errnos}


def fuzz_write_race(root, iters=32):
    """O_RDWR / ftruncate / rename race against a disposable scratch file."""
    d = _fuzz_dir(root)
    a = os.path.join(d, "a.bin")
    b = os.path.join(d, "b.bin")
    for p0 in (a, b):
        try:
            with open(p0, "wb") as f:
                f.write(b"seed")
        except OSError:
            pass
    results = {"iters": iters, "open_rw": 0, "ftruncate": 0, "rename": 0, "errnos": {}}
    for i in range(max(1, min(int(iters), 256))):
        try:
            fd = os.open(a, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
            results["open_rw"] += 1
            try:
                os.ftruncate(fd, (i * 4096) & 0xFFFF)
                results["ftruncate"] += 1
                os.write(fd, b"X" * min(4096, (i + 1) * 64))
            finally:
                os.close(fd)
            os.replace(a if (i & 1) else b, b if (i & 1) else a)
            results["rename"] += 1
        except OSError as e:
            key = str(e.errno)
            results["errnos"][key] = results["errnos"].get(key, 0) + 1
    for path in (a, b):
        try:
            os.unlink(path)
        except OSError:
            pass
    try:
        os.rmdir(d)
    except OSError:
        pass
    return results


def probe():
    mounts = share_mounts()
    status = {
        "opened": "0",
        "mounts": mounts,
        "mount_count": len(mounts),
        "filesystems": available_filesystems(),
        "modules": loaded_modules(),
        "channel_devices": channel_devices(),
    }
    if not mounts:
        emit({"ok": False, "error": "no 9p/vSMB/v9fs share mount present on L2 (vSMB/Plan9 share or isolation container not configured)", "status": status}, 1)
    status["opened"] = "1"
    status["primary_mount"] = mounts[0]["target"]
    emit({"ok": True, "status": status}, 0)


def main():
    params = json.loads(sys.stdin.read() or "{}")
    if params.get("_expect_reject"):
        emit({"ok": False, "error": "negative control", "status": {}}, 22)
    op = str(params.get("op", "capabilities"))
    if op not in OPS:
        emit({"ok": False, "error": f"invalid op {op!r}", "status": {}}, 22)
    try:
        max_bytes = int(params.get("max_bytes", 4096))
        max_entries = int(params.get("max_entries", 64))
        timeout_ms = int(params.get("timeout_ms", 200))
        limit = int(params.get("limit", 32))
    except (TypeError, ValueError):
        emit({"ok": False, "error": "non-integer parameter", "status": {}}, 22)
    if not (0 <= max_bytes <= 1 << 20) or not (1 <= max_entries <= 4096):
        emit({"ok": False, "error": "max_bytes/max_entries out of bounds", "status": {}}, 22)
    if not (0 <= timeout_ms <= 3000) or not (1 <= limit <= 256):
        emit({"ok": False, "error": "timeout_ms/limit out of bounds", "status": {}}, 22)
    mode = str(params.get("mode", "safe"))
    if mode not in ("safe", "fuzz_raw"):
        emit({"ok": False, "error": f"invalid mode {mode!r}", "status": {}}, 22)
    rel_path = str(params.get("rel_path", ""))
    if "\x00" in rel_path or len(rel_path) > 1024:
        emit({"ok": False, "error": "invalid rel_path", "status": {}}, 22)
    mounts = share_mounts()
    wanted = str(params.get("mount_path", ""))
    root = mount_root(mounts, wanted)
    status = {
        "opened": "1", "op": op, "mount_count": len(mounts),
        "mounts": mounts[:8], "mount_path": wanted or root,
        "rel_path": rel_path, "max_bytes": max_bytes,
        "max_entries": max_entries, "timeout_ms": timeout_ms, "limit": limit,
    }
    if op == "capabilities":
        status["filesystems"] = available_filesystems()
        status["modules"] = loaded_modules()
        status["channel_devices"] = channel_devices()
        status["mount_count"] = len(mounts)
        emit({"ok": True, "status": status}, 0)
    if op == "mount_list":
        status["mounts"] = mounts[:limit]
        status["mount_count"] = len(mounts)
        emit({"ok": True, "status": status}, 0)
    if op == "channel_probe":
        devs = channel_devices()
        status["channel_devices"] = devs
        if not devs:
            emit({"ok": False, "error": "no vSMB/Plan9 channel device present", "status": status}, 1)
        emit({"ok": True, "status": status}, 0)
    if not root:
        emit({"ok": False, "error": "no 9p/vSMB/v9fs share mount present", "status": status}, 1)
    if op in FUZZ_OPS:
        if mode != "fuzz_raw":
            emit({"ok": False, "error": f"{op} requires mode='fuzz_raw' on a dedicated disposable share", "status": status}, 22)
        disposable = bool(int(params.get("allow_disposable", 0) or 0))
        marker = os.path.exists(os.path.join(root, ".hvlab-disposable"))
        env_ok = os.environ.get("HVLAB_DISPOSABLE_SHARE") == "1"
        if not (disposable or marker or env_ok or "hvlab" in os.path.basename(root.rstrip("/")).lower()):
            emit({"ok": False, "error": "fuzz_raw refused: share is not marked disposable (.hvlab-disposable marker or allow_disposable=1)", "status": status}, 22)
        fuzz_kind = str(params.get("fuzz_kind", "traversal"))
        iters = int(params.get("fuzz_iters", params.get("limit", 32)) or 32)
        status["mode"] = "fuzz_raw"
        status["fuzz_op"] = op
        status["fuzz_kind"] = fuzz_kind if op == "fuzz_raw" else op.removeprefix("fuzz_")
        try:
            if op == "fuzz_traversal" or fuzz_kind == "traversal":
                status["fuzz"] = fuzz_traversal(root, iters)
            elif op == "fuzz_symlink_race" or fuzz_kind == "symlink_race":
                status["fuzz"] = fuzz_symlink_race(root, iters)
            elif op == "fuzz_write_race" or fuzz_kind == "write_race":
                status["fuzz"] = fuzz_write_race(root, iters)
            else:
                emit({"ok": False, "error": f"unknown fuzz_kind {fuzz_kind!r}", "status": status}, 22)
        except Exception as exc:
            status["fuzz_error"] = f"{type(exc).__name__}: {exc}"[:200]
            emit({"ok": False, "error": status["fuzz_error"], "status": status}, 1)
        emit({"ok": True, "status": status}, 0)
    try:
        target = safe_path(root, rel_path)
    except ValueError as e:
        emit({"ok": False, "error": str(e), "status": status}, 22)
    status["target"] = target
    if op == "stat_path":
        try:
            st = os.lstat(target)
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"stat failed errno={e.errno}", "status": status}, 1)
        status["size"] = int(st.st_size)
        status["mode"] = oct(stat.S_IMODE(st.st_mode))
        status["is_dir"] = int(stat.S_ISDIR(st.st_mode))
        status["is_reg"] = int(stat.S_ISREG(st.st_mode))
        emit({"ok": True, "status": status}, 0)
    if op == "readdir":
        try:
            names = sorted(os.listdir(target))[:max_entries]
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"readdir failed errno={e.errno}", "status": status}, 1)
        status["entry_count"] = len(names)
        status["entries"] = names[:32]
        emit({"ok": True, "status": status}, 0)
    # read_file
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"open failed errno={e.errno}", "status": status}, 1)
    try:
        try:
            data = os.read(fd, max_bytes)
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"read failed errno={e.errno}", "status": status}, 1)
        status["read_len"] = len(data)
        status["data_prefix_hex"] = data[:64].hex()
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
