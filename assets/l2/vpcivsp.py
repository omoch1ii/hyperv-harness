#!/usr/bin/env python3
"""vPCI VSP surface: read-only PCI config/resource probing and capability
detection of the Hyper-V VPCI VMBus channel.

vPCI devices only exist when the VM is assigned virtual PCI devices or a
synthetic VPCI channel.  When neither the VMBus VPCI class nor any PCI
device is present the probe fails with a clear hardware-gated error.
"""
import glob
import json
import mmap
import os
import re
import struct
import sys
import time

OPS = ("capabilities", "pci_read_config", "pci_resource", "vpci_channel_info", "vpci_ring_msg")
VPCI_GUID = "44c4f61d-4444-4400-9d52-802e27ede967"
VMBUS_DIR = "/sys/bus/vmbus/devices"
PCI_DIR = "/sys/bus/pci/devices"
PCI_ADDR_RE = re.compile(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$")
PAGE = 4096
RING_PAGES = 512
DSIZE = (RING_PAGES - 1) * PAGE
OUT_BASE = 0
IN_BASE = RING_PAGES * PAGE
VM_PKT_DATA_INBAND = 0x6
FLAG_COMPLETION = 1


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def read_file(path, limit=256):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit).strip()
    except OSError:
        return None


def pci_devices():
    if not os.path.isdir(PCI_DIR):
        return []
    return sorted(os.listdir(PCI_DIR))


def vpci_channels():
    out = []
    if not os.path.isdir(VMBUS_DIR):
        return out
    for name in sorted(os.listdir(VMBUS_DIR)):
        cid = read_file(os.path.join(VMBUS_DIR, name, "class_id")) or ""
        norm = cid.strip().strip("{}").lower()
        if norm == VPCI_GUID:
            out.append({
                "id": name,
                "class_id": cid,
                "device_id": read_file(os.path.join(VMBUS_DIR, name, "device_id")),
            })
    return out


def uio_devices():
    return sorted(glob.glob("/dev/uio*"))


def probe():
    chans = vpci_channels()
    pcidevs = pci_devices()
    devs = uio_devices()
    status = {
        "opened": "0", "vpci_channels": chans, "pci_devices": pcidevs,
        "pci_count": len(pcidevs), "uio_count": len(devs),
    }
    if not chans and not pcidevs:
        emit({"ok": False, "error": "no VPCI VMBus channel or PCI device present (vPCI hardware not assigned to this VM)", "status": status}, 1)
    status["opened"] = "1"
    emit({"ok": True, "status": status}, 0)


class UioRing:
    def __init__(self, path, child_relid, mon_id):
        self.child_relid = child_relid
        self.mon_id = mon_id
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

    def send_packet(self, payload, trans_id=0):
        wi = self.wi(OUT_BASE)
        packetlen = 16 + len(payload)
        len8 = ((packetlen + 7) // 8) & 0xFFFF
        desc = struct.pack("<HHHHQ", VM_PKT_DATA_INBAND, 2, len8, FLAG_COMPLETION,
                           trans_id & 0xFFFFFFFFFFFFFFFF)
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
            pktlen = len8 * 8
            if pktlen < 16 or pktlen > 65536:
                pktlen = 16
            total = pktlen + 8
            raw = self.read_ring(IN_BASE, ri, total)
            payload = raw[min(off8 * 8, pktlen):pktlen]
            ri = (ri + total) % DSIZE
            self.set_ri(IN_BASE, ri)
            msgs.append({"type": pkt_type, "len8": len8, "flags": flags,
                         "trans_id": trans_id, "payload_len": len(payload),
                         "payload_prefix_hex": payload[:64].hex()})
            if len(msgs) >= 8 or time.time() >= end:
                break
        return msgs


def main():
    params = json.loads(sys.stdin.read() or "{}")
    if params.get("_expect_reject"):
        emit({"ok": False, "error": "negative control", "status": {}}, 22)
    op = str(params.get("op", "capabilities"))
    if op not in OPS:
        emit({"ok": False, "error": f"invalid op {op!r}", "status": {}}, 22)
    try:
        offset = int(params.get("offset", 0))
        length = int(params.get("length", 64))
        limit = int(params.get("limit", 32))
        timeout_ms = int(params.get("timeout_ms", 200))
        child_relid = int(params.get("child_relid", 16))
        mon_id = int(params.get("mon_id", 2))
        trans_id = int(params.get("trans_id", 0x5101))
    except (TypeError, ValueError):
        emit({"ok": False, "error": "non-integer parameter", "status": {}}, 22)
    if not (0 <= offset <= 4096) or not (1 <= length <= 256):
        emit({"ok": False, "error": "offset/length out of bounds", "status": {}}, 22)
    if not (1 <= limit <= 256) or not (0 <= timeout_ms <= 3000):
        emit({"ok": False, "error": "limit/timeout out of bounds", "status": {}}, 22)
    if not (0 <= child_relid <= 255) or not (0 <= mon_id <= 255):
        emit({"ok": False, "error": "child_relid/mon_id out of bounds", "status": {}}, 22)
    payload_hex = str(params.get("payload_hex", ""))
    try:
        payload = bytes.fromhex(payload_hex) if payload_hex else b""
    except ValueError:
        emit({"ok": False, "error": "payload_hex is not valid hex", "status": {}}, 22)
    if len(payload) > 1024:
        emit({"ok": False, "error": "payload_hex too large", "status": {}}, 22)

    chans = vpci_channels()
    pcidevs = pci_devices()
    devs = uio_devices()
    dev_req = str(params.get("pci_dev", "auto"))
    if dev_req in ("", "auto"):
        pci_dev = pcidevs[0] if pcidevs else ""
    else:
        if not PCI_ADDR_RE.match(dev_req):
            emit({"ok": False, "error": "invalid PCI address", "status": {}}, 22)
        pci_dev = dev_req if os.path.isdir(os.path.join(PCI_DIR, dev_req)) else ""
    status = {
        "opened": "1", "op": op, "vpci_channels": chans,
        "pci_count": len(pcidevs), "pci_dev": pci_dev,
        "uio_count": len(devs), "offset": offset, "length": length,
        "limit": limit, "timeout_ms": timeout_ms,
        "child_relid": child_relid, "mon_id": mon_id, "trans_id": trans_id,
        "payload_len": len(payload),
    }
    if op == "capabilities":
        status["pci_devices_sample"] = pcidevs[:16]
        if not chans and not pcidevs:
            emit({"ok": False, "error": "no VPCI VMBus channel or PCI device present", "status": status}, 1)
        emit({"ok": True, "status": status}, 0)
    if op in ("pci_read_config", "pci_resource"):
        if not pci_dev:
            emit({"ok": False, "error": "no PCI device present for vPCI operation", "status": status}, 1)
        if op == "pci_read_config":
            path = os.path.join(PCI_DIR, pci_dev, "config")
            try:
                with open(path, "rb") as f:
                    f.seek(offset)
                    data = f.read(length)
            except OSError as e:
                status["errno"] = e.errno
                emit({"ok": False, "error": f"PCI config read failed: {e}", "status": status}, 1)
            status["config_len"] = len(data)
            status["config_hex"] = data.hex()
            emit({"ok": True, "status": status}, 0)
        path = os.path.join(PCI_DIR, pci_dev, "resource")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = [ln.strip() for ln in f.read(65536).splitlines() if ln.strip()]
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"PCI resource read failed: {e}", "status": status}, 1)
        status["resource_count"] = len(lines)
        status["resources"] = lines[:limit]
        emit({"ok": True, "status": status}, 0)
    if op == "vpci_channel_info":
        if not chans:
            emit({"ok": False, "error": "no VPCI VMBus channel present", "status": status}, 1)
        cid = str(params.get("channel_id", "")) or chans[0]["id"]
        if not re.match(r"^[0-9a-fA-F-]{36}$", cid):
            emit({"ok": False, "error": "invalid channel_id", "status": status}, 22)
        base = os.path.join(VMBUS_DIR, cid)
        if not os.path.isdir(base):
            emit({"ok": False, "error": f"VPCI channel not found: {cid}", "status": status}, 1)
        status["channel"] = {
            k: read_file(os.path.join(base, k))
            for k in ("class_id", "device_id", "in_monitor_ring", "state", "driver")
        }
        emit({"ok": True, "status": status}, 0)
    # vpci_ring_msg
    if not chans:
        emit({"ok": False, "error": "no VPCI VMBus channel present for ring message", "status": status}, 1)
    if not devs:
        emit({"ok": False, "error": "VPCI ring unavailable: no /dev/uio device (bind uio_hv_generic to VPCI channel)", "status": status}, 1)
    req = str(params.get("uio_dev", "auto"))
    dev = (devs[0] if req in ("", "auto") else req) if (req in ("", "auto") or req.startswith("/dev/uio")) else ""
    if not dev or not os.path.exists(dev):
        emit({"ok": False, "error": "invalid or missing uio device", "status": status}, 22)
    status["uio_dev"] = dev
    try:
        ring = UioRing(dev, child_relid, mon_id)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"uio open/mmap failed errno={e.errno}", "status": status}, 1)
    try:
        new_wi = ring.send_packet(payload, trans_id=trans_id)
        replies = ring.poll_inbound(min(timeout_ms / 1000.0, 1.0))
        status["out_wi"] = new_wi
        status["out_ri"] = ring.ri(OUT_BASE)
        status["consumed"] = int(status["out_ri"] == new_wi)
        status["reply_count"] = len(replies)
        status["replies"] = replies[:4]
        emit({"ok": True, "status": status}, 0)
    finally:
        ring.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "probe":
        probe()
    main()
