#!/usr/bin/env python3
"""StorVSP / hv_storvsc read-only SG_IO CDB boundary surface."""
import ctypes
import errno
import glob
import json
import mmap
import os
import struct
import sys
import time

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3
COMMANDS = ("tur", "inquiry", "readcap10", "readcap16", "reqsense",
            "modesense6", "reportluns",
            "write10", "write_same10", "unmap", "mode_select", "start_stop",
            "sync_cache", "format", "verify10")


class SgIoHdr(ctypes.Structure):
    _fields_ = [
        ("interface_id", ctypes.c_int),
        ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte),
        ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort),
        ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint),
        ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte),
        ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte),
        ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort),
        ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint),
    ]


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def cdb_for(cmd, evpd, page, alloc, lba=0, xfer=0):
    if cmd == "tur":
        return bytes(6)
    if cmd == "inquiry":
        a = alloc & 0xffff
        return bytes([0x12, evpd & 1, page & 0xff, (a >> 8) & 0xff, a & 0xff, 0])
    if cmd == "readcap10":
        return bytes(10)
    if cmd == "readcap16":
        a = alloc & 0xffffffff
        return bytes([0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0]) + struct.pack(">I", a) + b"\x00\x00"
    if cmd == "reqsense":
        return bytes([0x03, 0, 0, 0, alloc & 0xff, 0])
    if cmd == "modesense6":
        return bytes([0x1a, 0, page & 0xff, 0, alloc & 0xff, 0])
    if cmd == "reportluns":
        a = alloc & 0xffffffff
        return bytes([0xa0, 0, 0, 0, 0, 0]) + struct.pack(">I", a) + b"\x00\x00"
    if cmd == "write10":
        a = alloc & 0xffff
        return bytes([0x2a, 0, 0, 0]) + b"\x00\x00\x00\x00" + bytes([(a >> 8) & 0xff, a & 0xff, 0])
    if cmd == "write_same10":
        a = alloc & 0xffff
        return bytes([0x41, 0, 0, 0, 0, 0, 0, 0]) + bytes([(a >> 8) & 0xff, a & 0xff, 0])
    if cmd == "unmap":
        a = alloc & 0xffff
        return bytes([0x42, 0, 0, 0, 0, 0, 0, 0]) + bytes([(a >> 8) & 0xff, a & 0xff, 0])
    if cmd == "mode_select":
        return bytes([0x55, 0x10 if alloc else 0, 0, 0, 0, 0, 0, 0, alloc & 0xff, 0])
    if cmd == "start_stop":
        return bytes([0x1b, 0, 0, 0, 1 if lba else 0, 0])
    if cmd == "sync_cache":
        return bytes([0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    if cmd == "format":
        return bytes([0x04, 0, 0, 0, 0, 0])
    if cmd == "verify10":
        a = alloc & 0xffff
        return bytes([0x2f, 0, 0, 0, 0, 0, 0, 0, (a >> 8) & 0xff, a & 0xff])
    raise ValueError(cmd)


def run_sg(dev, cdb, dxfer_len, timeout_ms, mx_sb_len, direction=None, write_data=None, writable=False):
    if direction is None:
        direction = SG_DXFER_FROM_DEV if dxfer_len else SG_DXFER_NONE
    fd = os.open(dev, (os.O_RDWR if writable or direction == SG_DXFER_TO_DEV else os.O_RDONLY) | os.O_NONBLOCK)
    try:
        raw = ctypes.create_string_buffer(dxfer_len + 64) if dxfer_len else None
        dxferp = None
        if raw is not None:
            base = ctypes.addressof(raw)
            dxferp = base + ((64 - (base % 64)) % 64)
            if direction == SG_DXFER_TO_DEV and write_data:
                n = min(len(write_data), dxfer_len)
                ctypes.memmove(dxferp, write_data[:n], n)
        cdb_buf = ctypes.create_string_buffer(bytes(cdb), 16)
        sb = ctypes.create_string_buffer(max(mx_sb_len, 1))
        hdr = SgIoHdr()
        hdr.interface_id = ord("S")
        hdr.dxfer_direction = direction
        hdr.cmd_len = len(cdb)
        hdr.mx_sb_len = max(mx_sb_len, 1)
        hdr.iovec_count = 0
        hdr.dxfer_len = dxfer_len
        hdr.dxferp = dxferp
        hdr.cmdp = ctypes.addressof(cdb_buf)
        hdr.sbp = ctypes.addressof(sb)
        hdr.timeout = timeout_ms
        hdr.flags = 0
        err = None
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            ctypes.set_errno(0)
            libc.ioctl(fd, ctypes.c_ulong(SG_IO), ctypes.byref(hdr))
            e = ctypes.get_errno()
            if e:
                err = e
        except OSError as exc:
            err = exc.errno or -1
        out = {
            "status": int(hdr.status), "host_status": int(hdr.host_status),
            "driver_status": int(hdr.driver_status), "sb_len_wr": int(hdr.sb_len_wr),
            "resid": int(hdr.resid), "duration": int(hdr.duration),
            "errno": err,
        }
        if dxfer_len and dxferp:
            out["data_prefix_hex"] = ctypes.string_at(dxferp, min(dxfer_len, 64)).hex()
        if hdr.sb_len_wr:
            out["sense_hex"] = bytes(sb.raw[:hdr.sb_len_wr]).hex()
        return out
    finally:
        os.close(fd)


PAGE = 4096
RING_PAGES = 512
DSIZE = (RING_PAGES - 1) * PAGE
OUT_BASE = 0
IN_BASE = RING_PAGES * PAGE


class UioRing:
    """Minimal uio_hv_generic ring for raw StorVSP VMBus packet injection."""

    def __init__(self, path, child_relid=16, mon_id=2):
        self.child_relid = int(child_relid)
        self.mon_id = int(mon_id)
        self.fd = os.open(path, os.O_RDWR | os.O_SYNC)
        self.txrx = mmap.mmap(self.fd, 0x400000, prot=mmap.PROT_READ | mmap.PROT_WRITE,
                              flags=mmap.MAP_SHARED, offset=0)
        self.intp = mmap.mmap(self.fd, PAGE, prot=mmap.PROT_READ | mmap.PROT_WRITE,
                              flags=mmap.MAP_SHARED, offset=PAGE)
        self.monp = mmap.mmap(self.fd, PAGE, prot=mmap.PROT_READ | mmap.PROT_WRITE,
                              flags=mmap.MAP_SHARED, offset=2 * PAGE)

    def close(self):
        for mm in (self.monp, self.intp, self.txrx):
            try:
                mm.close()
            except Exception:
                pass
        try:
            os.close(self.fd)
        except OSError:
            pass

    def wi(self, base):
        return struct.unpack_from("<I", self.txrx, base)[0]

    def ri(self, base):
        return struct.unpack_from("<I", self.txrx, base + 4)[0]

    def set_wi(self, base, v):
        struct.pack_into("<I", self.txrx, base, v & 0xFFFFFFFF)

    def set_ri(self, base, v):
        struct.pack_into("<I", self.txrx, base + 4, v & 0xFFFFFFFF)

    def write_ring(self, base, pos, data):
        dstart = base + PAGE
        first = min(len(data), DSIZE - pos)
        self.txrx[dstart + pos:dstart + pos + first] = data[:first]
        if first < len(data):
            self.txrx[dstart:dstart + len(data) - first] = data[first:]
        return (pos + len(data)) % DSIZE

    def read_ring(self, base, pos, n):
        dstart = base + PAGE
        first = min(n, DSIZE - pos)
        out = bytes(self.txrx[dstart + pos:dstart + pos + first])
        if first < n:
            out += bytes(self.txrx[dstart:dstart + n - first])
        return out

    def signal_host(self):
        off = 2048 + self.child_relid // 8
        self.intp[off] = self.intp[off] | (1 << (self.child_relid % 8))
        poff = 8 + (self.mon_id // 32) * 8
        cur = struct.unpack_from("<I", self.monp, poff)[0]
        struct.pack_into("<I", self.monp, poff, cur | (1 << (self.mon_id % 32)))

    def send_packet(self, payload, flags=0, trans_id=0, pkt_type=6):
        wi = self.wi(OUT_BASE)
        packetlen = 16 + len(payload)
        len8 = ((packetlen + 7) // 8) & 0xFFFF
        desc = struct.pack("<HHHHQ", pkt_type, 2, len8, flags, trans_id & 0xFFFFFFFFFFFFFFFF)
        pkt = desc + payload
        pkt += b"\x00" * ((-len(pkt)) % 8)
        trailer = struct.pack("<Q", (wi << 32) & 0xFFFFFFFFFFFFFFFF)
        new_wi = self.write_ring(OUT_BASE, wi, pkt + trailer)
        self.set_wi(OUT_BASE, new_wi)
        self.signal_host()
        return new_wi

    def poll_inbound(self, timeout_s):
        end = time.time() + timeout_s
        msgs = []
        while True:
            wi = self.wi(IN_BASE)
            ri = self.ri(IN_BASE)
            if wi == ri:
                if time.time() >= end:
                    break
                time.sleep(0.01)
                continue
            hdr = self.read_ring(IN_BASE, ri, 16)
            pkt_type, off8, len8, flags, trans_id = struct.unpack("<HHHHQ", hdr)
            pktlen = max(16, min(len8 * 8, 65536))
            raw = self.read_ring(IN_BASE, ri, pktlen + 8)
            payload = raw[min(off8 * 8, pktlen):pktlen]
            ri = (ri + pktlen + 8) % DSIZE
            self.set_ri(IN_BASE, ri)
            msgs.append({
                "type": pkt_type, "off8": off8, "len8": len8, "flags": flags,
                "trans_id": trans_id, "payload_len": len(payload),
                "payload_prefix_hex": payload[:64].hex(),
            })
            if len(msgs) >= 8 or time.time() >= end:
                break
        return msgs


def raw_vmbus_send(dev, raw_hex, timeout_ms, child_relid, mon_id, trans_id):
    devs = sorted(glob.glob("/dev/uio*"))
    path = dev if dev and dev != "auto" else (devs[0] if devs else "")
    if not path or not os.path.exists(path):
        return None, "no /dev/uio device (bind uio_hv_generic to StorVSP channel)"
    try:
        payload = bytes.fromhex(raw_hex) if raw_hex else struct.pack("<I", 0)
    except ValueError:
        return None, "raw_hex is not valid hex"
    ring = None
    try:
        ring = UioRing(path, child_relid, mon_id)
        new_wi = ring.send_packet(payload, flags=1, trans_id=trans_id)
        replies = ring.poll_inbound(min(timeout_ms / 1000.0, 1.0))
        return {
            "uio_dev": path, "out_wi": new_wi, "out_ri": ring.ri(OUT_BASE),
            "consumed": int(ring.ri(OUT_BASE) == new_wi),
            "reply_count": len(replies), "replies": replies[:4],
            "recv_len": replies[0]["payload_len"] if replies else 0,
            "reply_msg_type": replies[0]["type"] if replies else 0,
            "reply_status": replies[0]["flags"] if replies else 0,
            "reply_head_hex": replies[0]["payload_prefix_hex"] if replies else "",
        }, None
    except OSError as e:
        return None, f"uio open/send failed errno={e.errno}"
    finally:
        if ring is not None:
            ring.close()


def probe():
    dev = "/dev/sda"
    status = {"opened": "1", "device": dev, "available": int(os.path.exists(dev))}
    if not os.path.exists(dev):
        emit({"ok": False, "error": "no block device /dev/sda", "status": status}, 1)
    try:
        r = run_sg(dev, bytes(6), 0, 2000, 32)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"SG_IO probe failed errno={e.errno}", "status": status}, 1)
    if r.get("errno"):
        status["errno"] = r["errno"]
        emit({"ok": False, "error": f"SG_IO probe errno={r['errno']}", "status": status}, 1)
    emit({"ok": True, "status": status}, 0)


def main():
    params = json.loads(sys.stdin.read() or "{}")
    if params.get("_expect_reject"):
        emit({"ok": False, "error": "negative control", "status": {}}, 22)
    mode = str(params.get("mode", "sg"))
    if mode not in ("sg", "write_boundary", "raw_vmbus"):
        emit({"ok": False, "error": f"invalid mode {mode!r}", "status": {}}, 22)
    dev = str(params.get("dev", "/dev/sda"))
    scratch_dev = str(params.get("scratch_dev", ""))
    command = str(params.get("command", "inquiry"))
    if command not in COMMANDS:
        emit({"ok": False, "error": f"invalid command {command!r}", "status": {}}, 22)
    if mode == "write_boundary":
        if not scratch_dev or os.path.realpath(scratch_dev) in ("/dev/sda", "/dev/vda", "/dev/nvme0n1"):
            emit({"ok": False, "error": "mode='write_boundary' requires a disposable scratch_dev (refusing boot/system disks)", "status": {}}, 22)
        dev = scratch_dev
    if not dev.startswith("/dev/") or "\x00" in dev:
        emit({"ok": False, "error": f"invalid dev {dev!r}", "status": {}}, 22)
    try:
        evpd = int(params.get("evpd", 0))
        page = int(params.get("page", 0))
        alloc = int(params.get("alloc_len", 36))
        dxfer = int(params.get("dxfer_len", 0))
        lba = int(params.get("lba", 0))
        timeout_ms = int(params.get("timeout_ms", 2000))
        mx_sb_len = int(params.get("mx_sb_len", 32))
    except (TypeError, ValueError):
        emit({"ok": False, "error": "non-integer parameter", "status": {}}, 22)
    if not (0 <= alloc <= 1 << 20) or not (0 <= dxfer <= 1 << 20):
        emit({"ok": False, "error": "alloc_len/dxfer_len out of bounds", "status": {}}, 22)
    if not (0 <= timeout_ms <= 10000) or not (0 <= mx_sb_len <= 255):
        emit({"ok": False, "error": "timeout/mx_sb_len out of bounds", "status": {}}, 22)
    if not os.path.exists(dev):
        emit({"ok": False, "error": f"device missing: {dev}", "status": {"opened": "1"}}, 1)
    cdb = cdb_for(command, evpd, page, alloc, lba)
    dlen = dxfer if dxfer else (0 if command == "tur" else min(alloc, 4096))
    status = {
        "opened": "1", "device": dev, "command": command, "evpd": evpd,
        "page": page, "alloc_len": alloc, "dxfer_len": dlen, "lba": lba,
        "timeout_ms": timeout_ms, "cdb_hex": cdb.hex(),
    }
    if mode == "raw_vmbus":
        res, err = raw_vmbus_send(
            str(params.get("uio_dev", "auto")), str(params.get("raw_hex", "")),
            timeout_ms, int(params.get("child_relid", 16) or 16),
            int(params.get("mon_id", 2) or 2), int(params.get("trans_id", 0x5001) or 0x5001),
        )
        if res is None:
            status["uio_error"] = err
            emit({"ok": False, "error": err, "status": status}, 1)
        status.update(res)
        status["mode"] = "raw_vmbus"
        emit({"ok": True, "status": status}, 0)
    if mode == "write_boundary":
        direction = SG_DXFER_TO_DEV if dlen or params.get("write_hex") else SG_DXFER_FROM_DEV
        wdata = bytes.fromhex(str(params.get("write_hex", "") or "")) if params.get("write_hex") else None
        if wdata is not None and not dlen:
            dlen = len(wdata)
        try:
            status.update(run_sg(dev, cdb, max(dlen, int(params.get("write_len", 0) or 0)),
                                 timeout_ms, mx_sb_len, direction=direction,
                                 write_data=wdata, writable=True))
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"SG_DXFER_TO_DEV open/ioctl failed errno={e.errno}", "status": status}, 1)
        status["mode"] = "write_boundary"
        status["dxfer_direction"] = direction
        if status.get("errno"):
            emit({"ok": False, "error": f"SG_IO errno={status['errno']}", "status": status}, 1)
        emit({"ok": True, "status": status}, 0)
    try:
        status.update(run_sg(dev, cdb, dlen, timeout_ms, mx_sb_len))
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"ioctl/open failed errno={e.errno}", "status": status}, 1)
    if status.get("errno"):
        emit({"ok": False, "error": f"SG_IO errno={status['errno']}", "status": status}, 1)
    emit({"ok": True, "status": status}, 0)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "probe":
        probe()
    main()
