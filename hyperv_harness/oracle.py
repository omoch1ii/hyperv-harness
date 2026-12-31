from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

DEFAULT_KNOWN_SIGNATURES = {"synthvid-wedge-msg0-size8"}
SIGNAL_VERDICTS = {"host_bugcheck", "host_wedge", "vmwp_crash"}
ALL_VERDICTS = SIGNAL_VERDICTS | {"guest_crash", "negative", "inconclusive", "host_error", "host_reset"}

# ---------------------------------------------------------------------------
# Slice 3: signature v1 + registry + repro quarantine
# ---------------------------------------------------------------------------
_HOST_IMPACT = {
    "host_bugcheck": "host_down",
    "host_wedge": "vm_wedged",
    "vmwp_crash": "vmwp_down",
    "guest_crash": "guest_down",
}
_FRAME_RE = re.compile(r"([A-Za-z0-9_.-]+)(?:!([A-Za-z0-9_.$<>:-]+))?(?:\+(?:0x)?([0-9a-fA-F]+))?")
REQUIRED_SIGNATURE_KEYS = ("signature", "kind", "description", "first_seen")


def normalize_frame(frame: Any) -> str:
    """module+offset form; symbol names kept, addresses dropped."""
    text = str(frame).strip()
    m = _FRAME_RE.search(text)
    if not m:
        return re.sub(r"0x[0-9a-fA-F]+", "0x?", text)[:80]
    module, symbol, offset = m.group(1), m.group(2), m.group(3)
    out = module
    if symbol:
        out += "!" + symbol
    if offset:
        out += "+0x" + offset.lower()
    return out


def signature_v1(
    kind: str,
    frames: list[Any] | None = None,
    module_offset: str | None = None,
    host_impact: str | None = None,
) -> str:
    """kind|module+offset|frame1,frame2,frame3|host_impact hash.

    Coarse immediate dedup (ClusterFuzz shape): same signature does
    not prove the same defect, and summary must not treat it as
    final grouping.
    """
    norm = [normalize_frame(f) for f in (frames or [])][:3]
    if module_offset is None:
        module_offset = norm[0] if norm else "unknown"
    impact = host_impact or _HOST_IMPACT.get(kind, "unknown")
    material = "|".join([kind, module_offset, ",".join(norm), impact])
    return "sigv1-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _frames_from(result: dict[str, Any], l1_delta: dict[str, Any] | None) -> list[Any]:
    for src in (result, l1_delta or {}):
        for key in ("frames", "stack", "stack_frames"):
            val = src.get(key)
            if isinstance(val, list) and val:
                return val
    detail = result.get("vmwp_signature") or result.get("bugcheck_code")
    return [str(detail)] if detail else []


def registry_path() -> Path:
    from . import config

    home_copy = config.harness_home() / "signatures.yaml"
    if home_copy.exists():
        return home_copy
    return config.ROOT / "signatures.yaml"


_REGISTRY_CACHE: dict[Path, tuple[int, int, dict[str, dict[str, Any]]]] = {}


def validate_signatures_registry(
    path_or_data: Path | str | dict[str, Any] | list[Any],
) -> dict[str, dict[str, Any]]:
    """Validate signatures.yaml schema and return signature -> entry mapping.

    Every entry must be a mapping containing non-empty required keys:
    signature, kind, description, first_seen. Raises ValueError on any
    malformed structure, missing key, invalid kind, or duplicate signature.
    """
    data: Any = path_or_data
    if isinstance(path_or_data, (Path, str)):
        p = Path(path_or_data)
        try:
            import yaml

            raw_text = p.read_text(encoding="utf-8")
            data = yaml.safe_load(raw_text)
        except Exception as exc:
            raise ValueError(f"failed to load signatures registry {p}: {exc}") from exc

    if isinstance(data, dict):
        if "signatures" not in data or not isinstance(data["signatures"], list):
            raise ValueError("signatures registry must contain a 'signatures' list")
        entries = data["signatures"]
    elif isinstance(data, list):
        entries = data
    else:
        raise ValueError("signatures registry must be a mapping with 'signatures' list or a list of entries")

    out: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"signature entry #{idx} must be a mapping")
        for key in REQUIRED_SIGNATURE_KEYS:
            val = entry.get(key)
            if val is None or (isinstance(val, str) and not val.strip()):
                raise ValueError(f"signature entry #{idx} missing required key: {key}")
        sig = str(entry["signature"]).strip()
        kind = str(entry["kind"]).strip()
        if kind not in ALL_VERDICTS:
            raise ValueError(f"signature entry #{idx} ({sig}) has invalid kind: {kind!r}")
        if sig in out:
            raise ValueError(f"duplicate signature in registry: {sig}")
        out[sig] = dict(entry)
    return out


def load_registry(
    path: Path | None = None,
    *,
    strict: bool = False,
) -> dict[str, dict[str, Any]]:
    """signature -> entry, from signatures.yaml (missing file = empty).

    When strict=True, validates the file via validate_signatures_registry()
    and raises ValueError on malformed entries.
    """
    p = (path or registry_path()).resolve()
    try:
        st = p.stat()
    except OSError:
        _REGISTRY_CACHE.pop(p, None)
        return {}
    key = (st.st_mtime_ns, st.st_size)
    if not strict:
        cached = _REGISTRY_CACHE.get(p)
        if cached is not None and cached[0] == key[0] and cached[1] == key[1]:
            return dict(cached[2])
    try:
        import yaml

        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        if strict:
            raise ValueError(f"failed to parse signatures registry {p}: {exc}") from exc
        return {}
    if strict:
        out = validate_signatures_registry(data)
        _REGISTRY_CACHE[p] = (key[0], key[1], out)
        return dict(out)
    if not isinstance(data, dict):
        return {}
    out = {}
    for entry in data.get("signatures") or []:
        if isinstance(entry, dict) and entry.get("signature"):
            out[str(entry["signature"])] = entry
        elif isinstance(entry, str):
            out[entry] = {"signature": entry}
    _REGISTRY_CACHE[p] = (key[0], key[1], out)
    return dict(out)


def load_known_signatures(
    path: Path | None = None,
    *,
    strict: bool = False,
) -> set[str]:
    """Backward-compatible helper returning known signature names."""
    return DEFAULT_KNOWN_SIGNATURES | set(load_registry(path, strict=strict))


def repro_assessment(attempts: int, successes: int) -> dict[str, Any]:
    """Reproducibility as counts; <1/3 success is quarantined and
    not raised as a finding candidate."""
    rate = (successes / attempts) if attempts else 0.0
    quarantined = attempts > 0 and rate < (1.0 / 3.0)
    return {
        "attempts": int(attempts),
        "successes": int(successes),
        "rate": round(rate, 6),
        "quarantined": bool(quarantined),
        "finding_candidate": bool(attempts and not quarantined),
    }


def effective_params(case: dict[str, Any], result: dict[str, Any] | None = None) -> dict[str, Any]:
    """Params that produced the signal: the last executed op's params
    for ops-sequence cases, else the case params."""
    p = dict(case.get("params", {}) or {})
    ops = p.get("_ops")
    if isinstance(ops, list) and ops:
        idx = (result or {}).get("last_op_index")
        if isinstance(idx, int) and 0 <= idx < len(ops):
            op = ops[idx]
            if isinstance(op, dict) and isinstance(op.get("params"), dict):
                merged = {k: v for k, v in p.items() if not k.startswith("_")}
                merged.update(op["params"])
                return merged
    return p


def _int_param(p: dict[str, Any], key: str, default: int = 0) -> int:
    try:
        return int(p.get(key, default))
    except (TypeError, ValueError):
        return default


def _sig_from_params(case: dict[str, Any], result: dict[str, Any] | None = None) -> str:
    target = str(case.get("target", "unknown"))
    p = effective_params(case, result)
    if target == "synthvid":
        return (
            f"synthvid-wedge-msg{_int_param(p, 'msg_type')}-decl{_int_param(p, 'declared_size')}"
            f"-wire{_int_param(p, 'wire_len')}"
        )
    if target == "hvcall":
        return (
            f"hvcall-wedge-code{_int_param(p, 'code'):#x}-fast{_int_param(p, 'fast')}"
            f"-rep{_int_param(p, 'rep')}"
        )
    if target == "vmbus_core":
        op = re.sub(r"[^A-Za-z0-9_-]", "", str(p.get("op", "")))[:32]
        return f"vmbus_core-wedge-op{op}" if op else "vmbus_core-wedge"
    return f"{target}-wedge"


def _guest_crash_signature(result: dict[str, Any]) -> str:
    text = "\n".join(str(x) for x in result.get("l2_dmesg", []) if x)
    for pat in (
        r"BUG:.*",
        r"Oops:.*",
        r"general protection fault.*",
        r"kernel panic.*",
        r"panic.*",
    ):
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            line = m.group(0)[:120]
            return "guest-crash:" + re.sub(r"\s+", " ", line).strip()
    return "guest-crash:unknown"


_WER_KERNEL_RE = re.compile(
    r"\b(bugcheck|bluescreen|livekernelevent|vmbus|vmbusr|vmswitch|storvsp|vpcivsp|vid\.sys|hvix64|hvax64|hypervideo)\b",
    re.IGNORECASE,
)
_WER_CRASH_RE = re.compile(
    r"\b(appcrash|crash|fault|exception|0xc000[0-9a-f]{4})\b",
    re.IGNORECASE,
)


def _event_map(e: dict[str, Any]) -> dict[str, str]:
    """Return named XML EventData as a case-insensitive lookup map."""
    raw = e.get("event_data_map")
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if v is not None:
                out[str(k).strip().lower()] = str(v).strip()
    return out


def _map_get(m: dict[str, str], *names: str) -> str:
    for n in names:
        v = m.get(n.lower())
        if v not in (None, ""):
            return str(v)
    return ""


def _int_auto(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    s = str(value).strip().lower()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _system_event_signal(e: dict[str, Any]) -> tuple[str | None, str | None]:
    """Strict BugCheck rules (Phase B-2).

    Rule 1 (explicit BugCheck): System + Provider BugCheck or
      Microsoft-Windows-WER-SystemErrorReporting + Event ID 1001.
    Rule 2 (Kernel-Power abnormal shutdown): System + Provider
      Microsoft-Windows-Kernel-Power + Event ID 41 + BugcheckCode != 0.
      BugcheckCode == 0 is a plain power/reset -> host_reset (not a bugcheck).
    EventLog 6008 is only auxiliary evidence; Hyper-V-Compute-Admin 1001 is
    never a bugcheck.
    """
    log = str(e.get("log", "")).lower().strip()
    if log != "system":
        return None, None
    eid = e.get("id")
    try:
        eid_i = int(eid) if eid is not None else -1
    except (TypeError, ValueError):
        eid_i = -1
    provider = str(e.get("provider", "")).strip().lower()
    m = _event_map(e)
    if eid_i == 1001 and provider in (
        "bugcheck",
        "microsoft-windows-wer-systemerrorreporting",
    ):
        code = _map_get(m, "BugcheckCode", "param1", "P1")
        if not code:
            mm = re.search(r"0x[0-9a-fA-F]+", str(e.get("message", "")))
            code = mm.group(0) if mm else "1001"
        code_l = code.lower()
        if code_l.startswith("0x"):
            try:
                code_l = hex(int(code_l, 16))
            except ValueError:
                pass
        return "host_bugcheck", "host-bugcheck:" + code_l
    if eid_i == 41 and provider == "microsoft-windows-kernel-power":
        raw_bc = _map_get(m, "BugcheckCode")
        bc = _int_auto(raw_bc)
        if bc is None:
            # Missing named field is UNKNOWN, not an explicit zero. Only fall
            # back to a concrete 0x... code in the message; otherwise do not
            # assert either a bugcheck or a clean power reset.
            mm = re.search(r"0x[0-9a-fA-F]+", str(e.get("message", "")))
            if not mm:
                return None, None
            bc = int(mm.group(0), 16)
        if bc != 0:
            return "host_bugcheck", "host-bugcheck:" + hex(bc)
        return "host_reset", "host-reset:kernel-power-41"
    # EventLog 6008 / other providers are deliberately NOT bugchecks.
    return None, None


def _parse_wer_event(e: dict[str, Any]) -> tuple[str | None, str | None]:
    """Classify a Windows Application WER event (Event ID 1000 / 1001)."""
    log = str(e.get("log", "")).lower()
    eid = e.get("id")
    try:
        eid_i = int(eid) if eid is not None else -1
    except (TypeError, ValueError):
        eid_i = -1
    if log != "application" or eid_i not in (1000, 1001):
        return None, None
    provider = str(e.get("provider", ""))
    msg = str(e.get("message", ""))
    hay = f"{provider} {msg}".lower()
    m = _event_map(e)
    app = _map_get(m, "AppName", "FaultingApplicationName", "ApplicationName")
    mod = _map_get(m, "ModuleName", "FaultingModuleName")
    exc = _map_get(m, "ExceptionCode", "ExceptionCodeHex", "Param2")
    event_name = _map_get(m, "EventName", "EventType")
    if not app:
        app_m = re.search(r"(?:faulting application name|アプリケーション名|AppName)[:]?\s*([A-Za-z0-9_.-]+\.exe)", msg, re.IGNORECASE)
        app = app_m.group(1) if app_m else ""
    if not mod:
        mod_m = re.search(r"(?:faulting module name|モジュール名|ModuleName)[:]?\s*([A-Za-z0-9_.-]+)", msg, re.IGNORECASE)
        mod = mod_m.group(1) if mod_m else ""
    if not exc:
        exc_m = re.search(r"0x[0-9a-fA-F]{6,8}", msg)
        exc = exc_m.group(0) if exc_m else ""
    app_l = app.lower()
    mod_l = mod.lower()
    exc_l = exc.lower() if exc else ""
    hay_all = " ".join([hay, app_l, mod_l, event_name.lower()])
    if app_l in ("vmwp.exe", "vmms.exe", "vmcompute.exe") or "vmwp" in hay_all or "vmms" in hay_all:
        target = "vmms" if ("vmms" in app_l or "vmms" in hay) else "vmwp"
        parts = [f"wer{eid_i}", target]
        if mod_l:
            parts.append(mod_l)
        if exc_l:
            parts.append(exc_l)
        return "vmwp_crash", "vmwp-crash:" + ":".join(parts)
    if (
        event_name.lower() in ("livekernelevent", "blueScreen", "bugcheck")
        or "livekernelevent" in hay_all
        or _WER_KERNEL_RE.search(hay_all)
        or (("hyper-v" in hay_all or "hyper-v" in hay) and eid_i == 1001)
    ):
        code = ""
        if exc_l:
            code = exc_l
        else:
            cm = re.search(r"0x[0-9a-fA-F]+", msg)
            code = cm.group(0).lower() if cm else ""
        if not code:
            code = "livekernelevent" if "livekernelevent" in hay_all else f"wer{eid_i}"
        return "host_bugcheck", "host-bugcheck:" + code.lower()
    if "hyper-v" in hay or "hyper-v" in hay_all:
        if eid_i == 1000 or _WER_CRASH_RE.search(hay):
            parts = [f"wer{eid_i}", "hyper-v"]
            if mod_l:
                parts.append(mod_l)
            if exc_l:
                parts.append(exc_l)
            return "vmwp_crash", "vmwp-crash:" + ":".join(parts)
        return "host_error", f"host-error:wer{eid_i}-hyperv"
    return None, None


_DIAG_LIVE_DUMP_RE = re.compile(
    r"^(?:(?:vmwp|vmms|vmcompute)-live-\d{8}t\d{6}z\.dmp|hvlab-[0-9a-f]{8}-.+\.dmp)$",
    re.IGNORECASE,
)


def is_diagnostic_dump(item: Any) -> bool:
    """Return True for harness-generated diagnostic/temp dumps (not crash dumps)."""
    if isinstance(item, dict):
        path = str(item.get("path", ""))
    else:
        path = str(item or "")
    if not path:
        return False
    name = re.split(r"[\\/]", path)[-1]
    return bool(_DIAG_LIVE_DUMP_RE.match(name))


def _dump_signal(l1_delta: dict[str, Any]) -> tuple[str | None, str | None]:
    """Classify newly collected dump files in l1_delta."""
    entries: list[Any] = []
    for key in ("new_dump_files", "new_dumps", "dump_files"):
        val = l1_delta.get(key)
        if isinstance(val, list):
            entries.extend(val)
    if not entries:
        return None, None

    usermode_match: tuple[str, str] | None = None
    for item in entries:
        if is_diagnostic_dump(item):
            continue
        if isinstance(item, dict):
            path = str(item.get("path", ""))
            source = str(item.get("source", "")).lower()
        else:
            path = str(item)
            source = ""
        if not path and not source:
            continue
        path_l = path.lower()
        name = re.split(r"[\\/]", path)[-1] if path else ""
        name_l = name.lower()

        if source == "live_kernel_report" or "livekernelreports" in path_l:
            return "host_bugcheck", "host-bugcheck:livekernelreport:" + (name or "dump")
        if source == "memory_dmp" or "memory.dmp" in path_l:
            return "host_bugcheck", "host-bugcheck:memory-dmp"
        if "\\minidump\\" in path_l or "/minidump/" in path_l:
            return "host_bugcheck", "host-bugcheck:minidump:" + (name or "dump")
        if "crashdumps" in path_l or "vmwp" in name_l or "vmms" in name_l:
            if usermode_match is None:
                usermode_match = ("vmwp_crash", "vmwp-crash:dump:" + (name or "vmwp"))
        elif path_l.endswith(".dmp"):
            return "host_bugcheck", "host-bugcheck:dump:" + (name or "dmp")
    if usermode_match is not None:
        return usermode_match
    return None, None


def auxiliary_event_signals(l1_delta: dict[str, Any] | None) -> list[str]:
    """Non-decisive restart evidence attached to a verdict (EventLog 6008)."""
    out: list[str] = []
    if not isinstance(l1_delta, dict):
        return out
    for e in l1_delta.get("new_events") or []:
        if not isinstance(e, dict):
            continue
        raw_id = e.get("id")
        try:
            eid = int(raw_id) if raw_id is not None else -1
        except (TypeError, ValueError):
            eid = -1
        log = str(e.get("log", "")).lower().strip()
        prov = str(e.get("provider", "")).lower()
        if log == "system" and eid == 6008 and ("eventlog" in prov or not prov):
            if "event6008" not in out:
                out.append("event6008")
    return out


def l1_delta_signal(l1_delta: dict[str, Any] | None) -> tuple[str | None, str | None]:
    """Return (verdict, signature) implied by a collected L1 delta, if any."""
    if not l1_delta:
        return None, None
    events = l1_delta.get("new_events") or []
    wer_vmwp: tuple[str, str] | None = None
    wer_error: tuple[str, str] | None = None
    host_reset_sig: tuple[str, str] | None = None
    for e in events:
        if not isinstance(e, dict):
            continue
        log = str(e.get("log", "")).lower()
        raw_eid = e.get("id")
        try:
            eid: int | str | None = int(raw_eid) if raw_eid is not None else -1
        except (TypeError, ValueError):
            eid = raw_eid
        msg = str(e.get("message", ""))
        # Strict System BugCheck rules first (Rule 1 / Rule 2, B-2).
        sv, ss = _system_event_signal(e)
        if sv == "host_bugcheck":
            return sv, ss
        if sv == "host_reset" and host_reset_sig is None:
            host_reset_sig = (sv, ss or "host-reset:kernel-power-41")
        if log == "application" and eid in (1000, 1001):
            wv, ws = _parse_wer_event(e)
            if wv == "host_bugcheck":
                return wv, ws
            if wv == "vmwp_crash" and wer_vmwp is None:
                wer_vmwp = (wv, ws or "vmwp-crash:wer")
            elif wv == "host_error" and wer_error is None:
                wer_error = (wv, ws or "host-error:wer")
            continue

    dump_verdict, dump_sig = _dump_signal(l1_delta)
    if dump_verdict == "host_bugcheck":
        return dump_verdict, dump_sig
    if wer_vmwp is not None:
        return wer_vmwp
    # Process state changes are recorded by the collector.
    if l1_delta.get("vmwp_crashed"):
        return "vmwp_crash", "vmwp-crash:" + str(l1_delta.get("vmwp_signature", "process"))
    if dump_verdict == "vmwp_crash":
        return dump_verdict, dump_sig
    for e in events:
        if not isinstance(e, dict):
            continue
        raw_eid = e.get("id")
        try:
            eid = int(raw_eid) if raw_eid is not None else -1
        except (TypeError, ValueError):
            eid = raw_eid
        msg = str(e.get("message", ""))
        if eid == 32701 or "32701" in msg or "0x80004005" in msg:
            # UiDevices input-validation error record. Static analysis
            # (2026-12-29) shows ValidateMessage rejects immediately
            # with no wait or state change, so 32701 alone is not a
            # hang. Real hangs are timeout/no-response (host_wedge).
            return "host_error", "host-error:event32701"
    if wer_error is not None:
        return wer_error
    if host_reset_sig is not None:
        return host_reset_sig
    if l1_delta.get("vmms_restarted") or l1_delta.get("vm_not_running"):
        return "host_wedge", "host-wedge:vm-lifecycle"
    return None, None


def classify_case(
    case: dict[str, Any],
    result: dict[str, Any],
    l1_delta: dict[str, Any] | None,
    campaign: dict[str, Any],
    cdb_analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    target = str(case.get("target", campaign.get("target", "")))
    known_list = set(campaign.get("oracle", {}).get("known_signatures", []))
    # Slice 3 registry: migrated known signatures (signatures.yaml).
    # Campaigns may opt out with oracle.use_registry: false.
    registry = (
        load_registry()
        if campaign.get("oracle", {}).get("use_registry", True)
        else {}
    )
    known_all = DEFAULT_KNOWN_SIGNATURES | known_list | set(registry)
    cdb = cdb_analysis if isinstance(cdb_analysis, dict) else (
        result.get("cdb_analysis") if isinstance(result.get("cdb_analysis"), dict) else None
    )

    host_signal = result.get("host_signal")
    guest_signal = result.get("guest_signal")
    timed_out = bool(result.get("timed_out"))
    conn_lost = bool(result.get("connection_lost"))
    rc = result.get("rc", 0)
    reason = result.get("error") or ""

    if not host_signal:
        l1_verdict, l1_sig = l1_delta_signal(l1_delta)
        if timed_out and l1_verdict in (None, "host_error"):
            # No response is the real hang; a 32701 validation record
            # in the same window must not mask or replace it.
            host_signal = "host_wedge"
            reason = "l2 write/trigger timed out"
        elif l1_verdict:
            host_signal = l1_verdict
            reason = l1_sig or "l1 event"
        elif timed_out:
            host_signal = "host_wedge"
            reason = "l2 write/trigger timed out"
        elif conn_lost:
            host_signal = "inconclusive"
            reason = "l2 ssh connection lost without confirmed host signal"
        elif guest_signal:
            host_signal = "guest_crash"
            reason = "guest kernel crashed"

    if host_signal in SIGNAL_VERDICTS:
        verdict = host_signal
    elif host_signal == "guest_crash":
        verdict = "guest_crash"
    elif host_signal == "negative":
        verdict = "negative"
    elif host_signal == "inconclusive":
        verdict = "inconclusive"
    elif host_signal == "host_error":
        verdict = "host_error"
    elif host_signal == "host_reset":
        verdict = "host_reset"
    else:
        dmesg = "\n".join(str(x) for x in result.get("l2_dmesg", []) if x)
        if guest_signal or re.search(
            r"\b(BUG:|Oops:|general protection fault|kernel panic)\b", dmesg
        ):
            verdict = "guest_crash"
            reason = "guest dmesg indicates a kernel fault"
        elif rc is None:
            # No result at all: the case never demonstrably reached
            # the target, so this is not a negative.
            verdict = "inconclusive"
            reason = reason or "no result from backend"
        elif rc != 0:
            verdict = "inconclusive"
            reason = reason or f"case rc={rc}"
        elif reason:
            verdict = "inconclusive"
            reason = f"case error without signal: {reason}"
        else:
            verdict = "negative"

    signature = None
    known = False
    new_signal = False
    if verdict == "host_wedge":
        if target == "synthvid":
            signature = _sig_from_params(case, result)
            eff = effective_params(case, result)
            if (
                _int_param(eff, "msg_type", -1) == 0
                and _int_param(eff, "declared_size", -1) == 8
                and _int_param(eff, "wire_len", -1) == 16
            ):
                signature = "synthvid-wedge-msg0-size8"
        else:
            signature = _sig_from_params(case, result)
        known = signature in known_all
        new_signal = not known
    elif verdict == "host_bugcheck":
        found_code = result.get("bugcheck_code") or (cdb.get("bugcheck_code") if cdb else None)
        if not found_code and l1_delta:
            _, l1_sig = l1_delta_signal(l1_delta)
            if l1_sig and ":" in l1_sig:
                found_code = l1_sig.split(":", 1)[1]
        signature = "host-bugcheck:" + str(found_code or "unknown")
        known = signature in known_all
        new_signal = not known
        reason = reason or "host bugcheck"
    elif verdict == "vmwp_crash":
        detail = result.get("vmwp_signature")
        if not detail and l1_delta:
            _, l1_sig = l1_delta_signal(l1_delta)
            if l1_sig and ":" in l1_sig:
                detail = l1_sig.split(":", 1)[1]
        if not detail and cdb:
            detail = cdb.get("faulting_module_offset") or cdb.get("exception_code")
        signature = "vmwp-crash:" + str(detail or "vmwp-process")[:120]
        known = signature in known_all
        new_signal = not known
        reason = reason or "vmwp crashed or restarted"
    elif verdict == "guest_crash":
        signature = _guest_crash_signature(result)
        reason = reason or "guest kernel fault (out of MSRC host scope)"
    elif verdict == "inconclusive":
        signature = "inconclusive:" + (reason[:80] if reason else "unknown")
    elif verdict == "host_error":
        _, l1_sig = l1_delta_signal(l1_delta) if l1_delta else (None, None)
        signature = l1_sig if (l1_sig and l1_sig.startswith("host-error:")) else "host-error:event32701"
        reason = reason or "host input-validation error event (not a hang)"
    elif verdict == "host_reset":
        _, l1_sig = l1_delta_signal(l1_delta) if l1_delta else (None, None)
        signature = l1_sig if (l1_sig and l1_sig.startswith("host-reset:")) else "host-reset:clean-power-event"
        reason = reason or "clean power reset (Kernel-Power 41 BugcheckCode==0)"

    sig_v1 = None
    if verdict in SIGNAL_VERDICTS or verdict == "guest_crash":
        cdb_frames = (cdb.get("top3_frames") or cdb.get("stack_frames") or []) if cdb else []
        cdb_mod_off = cdb.get("faulting_module_offset") if cdb else None
        if cdb and (cdb_frames or cdb_mod_off):
            sig_v1 = signature_v1(
                verdict,
                frames=cdb_frames,
                module_offset=cdb_mod_off,
            )
        else:
            frames = _frames_from(result, l1_delta)
            # Without a stack, the legacy signature is the module+offset
            # surrogate so distinct wedge shapes stay distinct.
            sig_v1 = signature_v1(
                verdict,
                frames=frames,
                module_offset=None if frames else (signature or target),
            )
        if verdict in SIGNAL_VERDICTS and sig_v1 and sig_v1 in known_all:
            known = True
            new_signal = False
    out = {
        "verdict": verdict,
        "signature": signature,
        "signature_v1": sig_v1,
        "known": bool(known),
        "new_signal": bool(new_signal),
        "reason": reason[:300],
        "is_signal": verdict in SIGNAL_VERDICTS,
        "last_op_index": result.get("last_op_index"),
        "op_rcs": result.get("op_rcs"),
        "cleanup_ok": result.get("cleanup_ok"),
    }
    aux = auxiliary_event_signals(l1_delta)
    if aux:
        out["auxiliary_evidence"] = aux
    return out


_MEM_CORRUPTION_BUGCHECKS = {
    "0x0000000a", "0x00000019", "0x0000003b", "0x00000050",
    "0x000000be", "0x000000c2", "0x000000c4", "0x000000c5",
    "0x000000d1", "0x000000fc", "0x00000139",
}
_MEM_CORRUPTION_EXCEPTIONS = {"0xc0000005", "0xc0000374", "0xc0000409"}
_CDB_WRAPPER_FRAMES = ("nt!KeBugCheckEx", "nt!KiBugCheckDispatch")


def _norm_hex_code(raw: str, width: int = 8) -> str:
    s = raw.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    try:
        return f"0x{int(s, 16):0{width}x}"
    except ValueError:
        return "0x" + s


def parse_cdb_analyze(text: str, verdict: str | None = None) -> dict[str, Any]:
    """Parse Windows Debugger (`!analyze -v`) output for kernel bugchecks
    and user-mode vmwp.exe crashes into structured triage metadata."""
    out: dict[str, Any] = {
        "bugcheck_code": None,
        "bugcheck_name": None,
        "exception_code": None,
        "module_name": None,
        "module": None,
        "image_name": None,
        "symbol_name": None,
        "failure_bucket_id": None,
        "stack_frames": [],
        "top3_frames": [],
        "faulting_module_offset": None,
        "offset": None,
        "signature_v1": None,
        "msrc_candidate": {"in_scope": False, "category": "unknown"},
    }
    if not text:
        return out

    m = re.search(r"^\s*BUGCHECK_CODE:\s*(?:0x)?([0-9a-fA-F]+)", text, re.MULTILINE | re.IGNORECASE)
    if not m:
        m = re.search(r"\bBugCheck\s+(?:0x)?([0-9a-fA-F]+)", text, re.IGNORECASE)
    if m:
        out["bugcheck_code"] = _norm_hex_code(m.group(1), 8)

    m = re.search(r"^\s*([A-Z][A-Z0-9_]{3,})\s*\([0-9a-fA-F]+\)", text, re.MULTILINE)
    if m:
        out["bugcheck_name"] = m.group(1)

    m = re.search(r"^\s*EXCEPTION_CODE_STR:\s*(?:0x)?([0-9a-fA-F]+)", text, re.MULTILINE | re.IGNORECASE)
    if not m:
        m = re.search(r"^\s*ExceptionCode:\s*(?:0x)?([0-9a-fA-F]+)", text, re.MULTILINE | re.IGNORECASE)
    if m:
        out["exception_code"] = _norm_hex_code(m.group(1), 8)

    for field, pat in (
        ("module_name", r"^\s*MODULE_NAME:\s*(\S+)"),
        ("image_name", r"^\s*IMAGE_NAME:\s*(\S+)"),
        ("symbol_name", r"^\s*SYMBOL_NAME:\s*(\S+)"),
        ("failure_bucket_id", r"^\s*FAILURE_BUCKET_ID:\s*(\S+)"),
    ):
        mm = re.search(pat, text, re.MULTILINE | re.IGNORECASE)
        if mm:
            out[field] = mm.group(1).strip()

    out["module"] = out["module_name"]

    # Extract STACK_TEXT frames (module!symbol+0xoff or module+0xoff).
    raw_frames: list[str] = []
    sm = re.search(r"^\s*STACK_TEXT:\s*\r?\n(.*?)(?:\r?\n\s*\r?\n|\r?\n\s*[A-Z][A-Z0-9_]+:|\Z)", text, re.DOTALL | re.MULTILINE)
    if sm:
        frame_pat = re.compile(r"([A-Za-z0-9_.-]+(?:![A-Za-z0-9_.$<>:-]+)?\+(?:0x)?[0-9a-fA-F]+)")
        for line in sm.group(1).splitlines():
            fm = frame_pat.search(line)
            if fm:
                raw_frames.append(normalize_frame(fm.group(1)))
    if raw_frames:
        non_wrappers = [
            f for f in raw_frames
            if not any(f.startswith(w) for w in _CDB_WRAPPER_FRAMES)
        ]
        frames = non_wrappers if non_wrappers else raw_frames
        out["stack_frames"] = frames[:5]
        out["top3_frames"] = frames[:3]

    faulting = None
    if out["symbol_name"]:
        faulting = normalize_frame(out["symbol_name"])
    elif out["stack_frames"]:
        faulting = out["stack_frames"][0]
    elif out["module_name"]:
        faulting = out["module_name"]
    elif out["image_name"]:
        faulting = out["image_name"]
    out["faulting_module_offset"] = faulting
    off_m = re.search(r"\+(0x[0-9a-fA-F]+)$", faulting or "")
    out["offset"] = off_m.group(1).lower() if off_m else None

    if verdict in SIGNAL_VERDICTS:
        kind = str(verdict)
    elif out["bugcheck_code"]:
        kind = "host_bugcheck"
    elif out["exception_code"]:
        kind = "vmwp_crash"
    else:
        kind = "unknown"

    if out["stack_frames"] or faulting:
        out["signature_v1"] = signature_v1(
            kind, frames=out["stack_frames"], module_offset=faulting
        )

    if verdict == "guest_crash":
        out["msrc_candidate"] = {"in_scope": False, "category": "out_of_scope"}
    elif kind == "host_wedge":
        out["msrc_candidate"] = {"in_scope": False, "category": "dos_wedge"}
    elif kind in ("host_bugcheck", "vmwp_crash"):
        is_mem = (
            (out["bugcheck_code"] in _MEM_CORRUPTION_BUGCHECKS)
            or (out["exception_code"] in _MEM_CORRUPTION_EXCEPTIONS)
        )
        out["msrc_candidate"] = {
            "in_scope": True,
            "category": "memory_corruption_candidate" if is_mem else "host_crash",
        }
    return out


def summarize_verdicts(verdicts: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for v in verdicts:
        key = str(v.get("verdict", "inconclusive"))
        counts[key] = counts.get(key, 0) + 1
    return counts
