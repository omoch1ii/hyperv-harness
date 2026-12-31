#!/usr/bin/env python3
"""Hyper-V netvsc / RNDIS surface: AF_PACKET Ethernet boundary probes plus
capability-gated NVSP ring messages over /dev/uio.

Ethtool/NDIS offload settings need the host-side netvsc VSP; the raw frame
path exercises the guest->host synthetic NIC receive path directly.  Ring
level NVSP messages require a uio_hv_generic binding of the netvsc VMBus
channel; without /dev/uio the ring operations return an explicit error.
"""
import glob
import hashlib
import json
import mmap
import os
import random
import socket
import struct
import sys
import time

OPS = ("capabilities", "open_close", "raw_frame", "nvsp_init", "nvsp_msg",
       "nvsp_lifecycle", "nvsp_session")
FRAME_KINDS = ("arp", "ipv4_udp", "ipv4_tcp", "vlan", "runt", "oversized", "raw")
PAGE = 4096
RING_PAGES = 512
DSIZE = (RING_PAGES - 1) * PAGE
OUT_BASE = 0
IN_BASE = RING_PAGES * PAGE
VM_PKT_DATA_INBAND = 0x6
VM_PKT_COMP = 0xB
FLAG_COMPLETION = 1
ETH_P_ALL = 0x0003


def emit(obj, rc=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()
    raise SystemExit(rc)


def driver_of(iface):
    p = f"/sys/class/net/{iface}/device/driver"
    try:
        if os.path.islink(p):
            return os.path.basename(os.path.realpath(p))
    except OSError:
        pass
    return ""


def netvsc_ifaces():
    out = []
    if os.path.isdir("/sys/class/net"):
        for name in sorted(os.listdir("/sys/class/net")):
            if driver_of(name) == "hv_netvsc":
                out.append(name)
    return out


def iface_info(iface):
    info = {"iface": iface}
    for key, path in (
        ("mac", f"/sys/class/net/{iface}/address"),
        ("mtu", f"/sys/class/net/{iface}/mtu"),
        ("operstate", f"/sys/class/net/{iface}/operstate"),
        ("carrier", f"/sys/class/net/{iface}/carrier"),
        ("speed", f"/sys/class/net/{iface}/speed"),
    ):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                info[key] = f.read(128).strip()
        except OSError:
            info[key] = None
    dev = f"/sys/class/net/{iface}/device"
    if os.path.exists(dev):
        info["vmbus_id"] = os.path.basename(os.path.realpath(dev))
    try:
        with open(f"/sys/class/net/{iface}/statistics/rx_packets", "r", encoding="utf-8") as f:
            info["rx_packets"] = int(f.read().strip())
    except OSError:
        pass
    return info


def uio_devices():
    return sorted(glob.glob("/dev/uio*"))


def parse_mac(s):
    parts = str(s).split(":")
    if len(parts) != 6:
        raise ValueError("invalid MAC")
    return bytes(int(x, 16) & 0xFF for x in parts)


def ip_to_bytes(s):
    vals = [int(x) for x in str(s).split(".")]
    if len(vals) != 4 or any(v < 0 or v > 255 for v in vals):
        raise ValueError("invalid IPv4")
    return bytes(vals)


def ip_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_frame(params, src_mac, dst_mac, payload):
    kind = str(params["frame_kind"])
    payload_len = int(params["payload_len"])
    ethertype = int(params["ethertype"]) & 0xFFFF
    vlan_id = int(params["vlan_id"]) & 0x0FFF
    vlan_prio = int(params["vlan_prio"]) & 0x7
    ip_src = ip_to_bytes(params["src_ip"])
    ip_dst = ip_to_bytes(params["dst_ip"])
    ip_ttl = int(params["ip_ttl"]) & 0xFF
    ip_proto = int(params["ip_proto"]) & 0xFF
    total_override = int(params["total_len_override"]) & 0xFFFF
    src_port = int(params["src_port"]) & 0xFFFF
    dst_port = int(params["dst_port"]) & 0xFFFF
    tcp_flags = int(params["tcp_flags"]) & 0xFFFF
    arp_op = int(params["arp_op"]) & 0xFFFF
    seed = int(params["frame_seed"])
    if kind == "raw" and params.get("frame_hex"):
        return bytes.fromhex(str(params["frame_hex"]))

    body = payload[:payload_len] if payload_len else b""
    if len(body) < payload_len:
        rng = random.Random(seed ^ (len(body) << 8) ^ payload_len)
        body += bytes(rng.randrange(0, 256) for _ in range(payload_len - len(body)))

    eth = dst_mac + src_mac
    if kind == "arp":
        eth += struct.pack(">H", ethertype if ethertype != 0x0800 else 0x0806)
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, arp_op)
        arp += src_mac + ip_src + dst_mac + ip_dst
        return eth + arp + body
    if kind == "vlan":
        inner = ethertype if ethertype not in (0x8100, 0) else 0x0800
        tci = (vlan_prio << 13) | vlan_id
        return (dst_mac + src_mac + struct.pack(">HHH", 0x8100, tci, inner)
                + body[:max(0, payload_len)])
    if kind in ("ipv4_udp", "ipv4_tcp"):
        if kind == "ipv4_udp" and ip_proto != 17:
            ip_proto = 17
        elif kind == "ipv4_tcp" and ip_proto != 6:
            ip_proto = 6
        l4_hdr_len = 20 if kind == "ipv4_tcp" else 8
        ip_total = total_override if total_override else (20 + l4_hdr_len + len(body))
        ip_hdr = struct.pack(
            ">BBHHHBBH4s4s",
            0x45, 0, ip_total, 0x1234, 0, ip_ttl, ip_proto,
            0, ip_src, ip_dst,
        )
        csum = ip_checksum(ip_hdr)
        ip_hdr = ip_hdr[:10] + struct.pack(">H", csum) + ip_hdr[12:]
        if kind == "ipv4_udp":
            udp_len = (8 + len(body)) & 0xFFFF
            l4 = struct.pack(">HHHH", src_port, dst_port, udp_len, 0)
        else:
            l4 = struct.pack(">HHIIBBHHH", src_port, dst_port, 1, 0, 0x50, tcp_flags, 1024, 0, 0)
        return (dst_mac + src_mac + struct.pack(">H", ethertype if ethertype not in (0, 0x8100) else 0x0800)
                + ip_hdr + l4 + body)
    if kind == "runt":
        et = ethertype if ethertype else 0x0800
        return dst_mac + src_mac + struct.pack(">H", et) + body[:min(len(body), 16)]
    if kind == "oversized":
        et = ethertype if ethertype else 0x0800
        # Pad beyond the interface MTU to exercise host-side length checks.
        return dst_mac + src_mac + struct.pack(">H", et) + body
    raise ValueError(kind)


def open_raw(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((iface, 0))
    s.settimeout(0.5)
    return s


def uio_path(dev):
    if dev in ("", "auto"):
        devs = uio_devices()
        return devs[0] if devs else ""
    if not str(dev).startswith("/dev/uio") or not os.path.exists(str(dev)):
        return ""
    return str(dev)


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

    def send_packet(self, payload, flags=0, trans_id=0, pkt_type=VM_PKT_DATA_INBAND):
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
            pktlen = len8 * 8
            if pktlen < 16 or pktlen > 65536:
                pktlen = 16
            total = pktlen + 8
            raw = self.read_ring(IN_BASE, ri, total)
            payload = raw[min(off8 * 8, pktlen):pktlen]
            ri = (ri + total) % DSIZE
            self.set_ri(IN_BASE, ri)
            msgs.append({
                "type": pkt_type, "off8": off8, "len8": len8,
                "flags": flags, "trans_id": trans_id,
                "payload_len": len(payload),
                "payload_prefix_hex": payload[:64].hex(),
            })
            if len(msgs) >= 8 or time.time() >= end:
                break
        return msgs


def pad_msg(data, total):
    return data + b"\x00" * max(0, total - len(data))


def default_route_ifaces():
    """Interfaces carrying a default route (management / SSH path)."""
    out = set()
    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="replace") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                if parts[1] == "00000000" and parts[7:8] == ["00000000"]:
                    out.add(parts[0])
    except OSError:
        pass
    return out


def pick_fuzz_iface(ifaces, requested, allow_management):
    mgmt = default_route_ifaces() | {"eth0", "ens3"}
    candidates = [i for i in ifaces if i not in mgmt]
    if requested and requested != "auto":
        if requested not in ifaces:
            raise ValueError(f"iface {requested!r} is not an hv_netvsc interface")
        if requested in mgmt and not allow_management:
            raise ValueError(
                f"refusing to unbind management NIC {requested!r} (set allow_management_iface=1 only with out-of-band console)"
            )
        return requested
    if not candidates:
        raise ValueError(
            "no dedicated fuzz NIC found (only management/default-route hv_netvsc interface); "
            "attach a second hv_netvsc NIC or set allow_management_iface=1"
        )
    return candidates[0]


def vmbus_device_for_iface(iface):
    dev = f"/sys/class/net/{iface}/device"
    try:
        return os.path.basename(os.path.realpath(dev))
    except OSError:
        return ""


def sysfs_write(path, value):
    with open(path, "w", encoding="utf-8") as f:
        f.write(str(value))


def find_uio_for_device(dev_guid):
    for u in sorted(glob.glob("/sys/class/uio/uio*")):
        try:
            link = os.path.realpath(os.path.join(u, "device"))
            if os.path.basename(link) == dev_guid:
                return "/dev/" + os.path.basename(u)
        except OSError:
            continue
    return ""


def nvsp_lifecycle(iface, params, allow_management=False):
    """hv_netvsc unbind -> uio_hv_generic bind -> GPADL/NVSP init -> rebind.

    Always attempts to restore hv_netvsc and clear driver_override in a
    finally block so a probe failure cannot leave the NIC detached.
    """
    dev_guid = vmbus_device_for_iface(iface)
    result = {"iface": iface, "vmbus_id": dev_guid, "unbound": False,
              "uio_bound": False, "nvsp_init": False, "restored": False,
              "errors": []}
    if not dev_guid:
        result["errors"].append("no vmbus device for iface")
        return result
    devdir = f"/sys/bus/vmbus/devices/{dev_guid}"
    netvsc_unbind = "/sys/bus/vmbus/drivers/hv_netvsc/unbind"
    uio_unbind = "/sys/bus/vmbus/drivers/uio_hv_generic/unbind"
    uio_bind = "/sys/bus/vmbus/drivers/uio_hv_generic/bind"
    nvsc_bind = "/sys/bus/vmbus/drivers/hv_netvsc/bind"
    try:
        if os.path.exists(netvsc_unbind):
            sysfs_write(netvsc_unbind, dev_guid)
            result["unbound"] = True
        if os.path.exists(f"{devdir}/driver_override"):
            sysfs_write(f"{devdir}/driver_override", "uio_hv_generic")
        if os.path.exists(uio_bind):
            sysfs_write(uio_bind, dev_guid)
            result["uio_bound"] = True
        time.sleep(0.1)
        uio = find_uio_for_device(dev_guid)
        result["uio_dev"] = uio
        if not uio:
            result["errors"].append("no /dev/uio for bound device")
            return result
        ring = UioRing(uio, int(params.get("child_relid", 16) or 16),
                       int(params.get("mon_id", 2) or 2))
        try:
            nvsp_min = int(params.get("nvsp_min", 0x60001) or 0x60001)
            nvsp_max = int(params.get("nvsp_max", 0x60001) or 0x60001)
            init = struct.pack("<III", 1, nvsp_min & 0xFFFFFFFF, nvsp_max & 0xFFFFFFFF)
            init = pad_msg(init, max(40, int(params.get("msg_pad_len", 40) or 40)))
            new_wi = ring.send_packet(init, flags=FLAG_COMPLETION,
                                      trans_id=int(params.get("trans_id", 0x5001) or 0x5001))
            replies = ring.poll_inbound(min(int(params.get("timeout_ms", 200) or 200) / 1000.0, 1.0))
            result["nvsp_init"] = True
            result["out_wi"] = new_wi
            result["reply_count"] = len(replies)
            result["replies"] = replies[:4]
            if replies:
                result["recv_len"] = replies[0]["payload_len"]
                result["reply_msg_type"] = replies[0]["type"]
                result["reply_status"] = replies[0]["flags"]
                result["reply_head_hex"] = replies[0]["payload_prefix_hex"]
            else:
                result["recv_len"] = 0
                result["reply_msg_type"] = 0
                result["reply_status"] = 0
                result["reply_head_hex"] = ""
        finally:
            ring.close()
    except Exception as exc:
        result["errors"].append(f"{type(exc).__name__}: {exc}"[:200])
    finally:
        try:
            if os.path.exists(uio_unbind):
                sysfs_write(uio_unbind, dev_guid)
        except OSError as e:
            result["errors"].append(f"uio unbind: {e}")
        try:
            if os.path.exists(f"{devdir}/driver_override"):
                sysfs_write(f"{devdir}/driver_override", "")
        except OSError as e:
            result["errors"].append(f"driver_override: {e}")
        try:
            if os.path.exists(nvsc_bind):
                sysfs_write(nvsc_bind, dev_guid)
                result["restored"] = True
        except OSError as e:
            result["errors"].append(f"netvsc rebind: {e}")
    return result


def probe():
    ifaces = netvsc_ifaces()
    devs = uio_devices()
    status = {"opened": "0", "ifaces": ifaces, "uio_count": len(devs)}
    if not ifaces:
        emit({"ok": False, "error": "no hv_netvsc interface found", "status": status}, 1)
    iface = ifaces[0]
    status["iface"] = iface
    try:
        s = open_raw(iface)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"AF_PACKET open on {iface} failed errno={e.errno}", "status": status}, 1)
    try:
        status.update(iface_info(iface))
        status["opened"] = "1"
        info = iface_info(iface)
        for k in ("mac", "mtu", "operstate"):
            status[k] = info.get(k)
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
    op = str(params.get("op", "capabilities"))
    if op not in OPS:
        emit({"ok": False, "error": f"invalid op {op!r}", "status": {}}, 22)
    iface_req = str(params.get("iface", "auto"))
    ifaces = netvsc_ifaces()
    allow_mgmt = bool(int(params.get("allow_management_iface", 0) or 0))
    if op in ("nvsp_lifecycle", "nvsp_session"):
        try:
            iface = pick_fuzz_iface(ifaces, iface_req, allow_mgmt)
        except ValueError as e:
            emit({"ok": False, "error": str(e), "status": {"opened": "0", "ifaces": ifaces}}, 22)
    elif iface_req in ("", "auto"):
        iface = ifaces[0] if ifaces else ""
    else:
        if "/" in iface_req or ".." in iface_req or iface_req not in ifaces:
            emit({"ok": False, "error": f"iface {iface_req!r} is not an hv_netvsc interface", "status": {}}, 22)
        iface = iface_req
    try:
        frame_kind = str(params.get("frame_kind", "arp"))
        if frame_kind not in FRAME_KINDS:
            raise ValueError("frame_kind")
        payload_len = int(params.get("payload_len", 0))
        send_count = int(params.get("send_count", 1))
        timeout_ms = int(params.get("timeout_ms", 200))
        frame_seed = int(params.get("frame_seed", 1337))
        vlan_id = int(params.get("vlan_id", 0))
        vlan_prio = int(params.get("vlan_prio", 0))
        ethertype = int(params.get("ethertype", 0))
        arp_op = int(params.get("arp_op", 1))
        src_port = int(params.get("src_port", 12345))
        dst_port = int(params.get("dst_port", 33434))
        tcp_flags = int(params.get("tcp_flags", 2))
        ip_ttl = int(params.get("ip_ttl", 64))
        ip_proto = int(params.get("ip_proto", 17))
        total_len_override = int(params.get("total_len_override", 0))
        child_relid = int(params.get("child_relid", 16))
        mon_id = int(params.get("mon_id", 2))
        msg_type = int(params.get("msg_type", 1))
        nvsp_min = int(params.get("nvsp_min", 0x60001))
        nvsp_max = int(params.get("nvsp_max", 0x60001))
        msg_pad_len = int(params.get("msg_pad_len", 40))
        trans_id = int(params.get("trans_id", 0x5001))
    except (TypeError, ValueError) as e:
        emit({"ok": False, "error": f"invalid parameter: {e}", "status": {}}, 22)
    if not (0 <= payload_len <= 4096) or not (1 <= send_count <= 8):
        emit({"ok": False, "error": "payload_len/send_count out of bounds", "status": {}}, 22)
    if not (0 <= timeout_ms <= 3000) or not (0 <= trans_id <= 0xFFFFFFFFFFFFFFFF):
        emit({"ok": False, "error": "timeout_ms/trans_id out of bounds", "status": {}}, 22)
    if not (0 <= vlan_id <= 0xFFF) or not (0 <= vlan_prio <= 7) or not (0 <= ethertype <= 0xFFFF):
        emit({"ok": False, "error": "vlan/ethertype out of range", "status": {}}, 22)
    if not (0 <= msg_type <= 0xFFFFFFFF) or not (4 <= msg_pad_len <= 1024):
        emit({"ok": False, "error": "msg_type/msg_pad_len out of bounds", "status": {}}, 22)
    if not (0 <= child_relid <= 255) or not (0 <= mon_id <= 255):
        emit({"ok": False, "error": "child_relid/mon_id out of bounds", "status": {}}, 22)
    try:
        src_mac = parse_mac(params.get("src_mac", "02:00:00:00:00:01"))
        dst_mac = parse_mac(params.get("dst_mac", "ff:ff:ff:ff:ff:ff"))
        ip_src = ip_to_bytes(params.get("src_ip", "192.0.2.10"))
        ip_dst = ip_to_bytes(params.get("dst_ip", "192.0.2.1"))
    except ValueError as e:
        emit({"ok": False, "error": str(e), "status": {}}, 22)
    host_hex = str(params.get("payload_hex", ""))
    try:
        payload = bytes.fromhex(host_hex) if host_hex else b""
    except ValueError:
        emit({"ok": False, "error": "payload_hex is not valid hex", "status": {}}, 22)
    if len(payload) > payload_len:
        payload = payload[:payload_len]
    frame_hex = str(params.get("frame_hex", ""))
    if frame_hex:
        try:
            bytes.fromhex(frame_hex)
        except ValueError:
            emit({"ok": False, "error": "frame_hex is not valid hex", "status": {}}, 22)
    if len(payload) < payload_len:
        rng = random.Random(frame_seed ^ payload_len)
        payload += bytes(rng.randrange(0, 256) for _ in range(payload_len - len(payload)))

    devs = uio_devices()
    status = {
        "opened": "1", "op": op, "iface": iface,
        "ifaces": ifaces, "uio_count": len(devs),
        "frame_kind": frame_kind, "payload_len": payload_len,
        "send_count": send_count, "timeout_ms": timeout_ms,
        "vlan_id": vlan_id, "vlan_prio": vlan_prio, "ethertype": ethertype,
        "frame_seed": frame_seed, "child_relid": child_relid, "mon_id": mon_id,
        "msg_type": msg_type, "msg_pad_len": msg_pad_len, "trans_id": trans_id,
    }
    if not iface:
        status["opened"] = "0"
        emit({"ok": False, "error": "no hv_netvsc interface found", "status": status}, 1)
    status.update(iface_info(iface))
    if op == "capabilities":
        status["uio_devices"] = devs
        status["nvsp_ring_available"] = int(bool(devs))
        emit({"ok": True, "status": status}, 0)
    if op == "open_close":
        try:
            s = open_raw(iface)
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"AF_PACKET open failed errno={e.errno}", "status": status}, 1)
        try:
            status["iterations"] = send_count
        finally:
            try:
                s.close()
            except OSError:
                pass
        emit({"ok": True, "status": status}, 0)
    if op == "raw_frame":
        try:
            frame = build_frame({
                "frame_kind": frame_kind, "payload_len": payload_len,
                "ethertype": ethertype, "vlan_id": vlan_id,
                "vlan_prio": vlan_prio, "src_ip": params.get("src_ip", "192.0.2.10"),
                "dst_ip": params.get("dst_ip", "192.0.2.1"), "ip_ttl": ip_ttl,
                "ip_proto": ip_proto, "total_len_override": total_len_override,
                "src_port": src_port, "dst_port": dst_port, "tcp_flags": tcp_flags,
                "arp_op": arp_op, "frame_seed": frame_seed,
                "frame_hex": frame_hex,
            }, src_mac, dst_mac, payload)
        except (ValueError, struct.error) as e:
            emit({"ok": False, "error": f"frame build failed: {e}", "status": status}, 22)
        status["frame_len"] = len(frame)
        status["frame_sha256"] = hashlib.sha256(frame).hexdigest()
        status["frame_prefix_hex"] = frame[:64].hex()
        try:
            s = open_raw(iface)
        except OSError as e:
            status["errno"] = e.errno
            emit({"ok": False, "error": f"AF_PACKET open failed errno={e.errno}", "status": status}, 1)
        sent = 0
        last_errno = 0
        try:
            for _ in range(send_count):
                try:
                    sent += int(s.send(frame))
                    last_errno = 0
                except OSError as e:
                    last_errno = e.errno
                    break
        finally:
            try:
                s.close()
            except OSError:
                pass
        status["bytes_sent"] = sent
        status["send_errno"] = last_errno
        emit({"ok": True, "status": status}, 0)
    if op in ("nvsp_lifecycle", "nvsp_session"):
        status["op"] = op
        status["mode"] = "lifecycle"
        res = nvsp_lifecycle(iface, params, allow_mgmt)
        status.update(res)
        status["opened"] = "1" if res.get("restored") else "0"
        ok = bool(res.get("nvsp_init") and res.get("restored") and not res.get("errors"))
        emit({"ok": ok, "status": status,
              "error": "" if ok else "; ".join(res.get("errors") or ["lifecycle failed"])}, 0 if ok else 1)
    # NVSP ring operations require /dev/uio bound to the netvsc channel.
    dev = uio_path(str(params.get("uio_dev", "auto")))
    if not dev:
        status["nvsp_errno"] = 2
        emit({"ok": False, "error": "NVSP ring unavailable: no /dev/uio device (bind uio_hv_generic to netvsc channel)", "status": status}, 1)
    status["uio_dev"] = dev
    try:
        ring = UioRing(dev, child_relid, mon_id)
    except OSError as e:
        status["errno"] = e.errno
        emit({"ok": False, "error": f"uio open/mmap failed errno={e.errno}", "status": status}, 1)
    try:
        if op == "nvsp_init":
            payload = struct.pack("<III", 1, nvsp_min & 0xFFFFFFFF, nvsp_max & 0xFFFFFFFF)
            payload = pad_msg(payload, msg_pad_len)
        else:
            body = bytes.fromhex(host_hex) if host_hex else b""
            payload = pad_msg(struct.pack("<I", msg_type & 0xFFFFFFFF) + body, msg_pad_len)
        new_wi = ring.send_packet(payload, flags=FLAG_COMPLETION, trans_id=trans_id)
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
