"""Slice 3: sensitivity profiles (none | pageheap | verifier).

Measured lab state 2026-12-29: PageHeap on vmwp.exe (GlobalFlag
0x02000000, PageHeapFlags 3) AND Driver Verifier Special Pool
(flag 0x1) on vmswitch/storvsp/vmbus/HyperVideo/vpcivsp were both
already enabled, while campaigns recorded sensitivity: none. The
profile therefore has to be measured, never assumed: preflight
reports the actual state and a campaign whose requested profile
does not match the actual state does not start.

Profile semantics:
  none     = PageHeap off, Verifier off
  pageheap = PageHeap on (target exes), Verifier off
  verifier = Verifier Special Pool on (target drivers), PageHeap off
  both     = PageHeap AND Verifier on simultaneously (formally supported)
The A/B templates still generate the three single-variable profiles, but
sensitivity: both is a first-class profile: verifier drivers (*.sys) and
pageheap executables (*.exe) are validated separately instead of being
treated as mutually exclusive.

Toggling Verifier needs an L1 reboot; toggling PageHeap needs the
vmwp process (i.e. the L2 VM) restarted. ensure() therefore only
reports the mismatch plus the required steps by default, and only
performs the toggle + reboot when allow_reboot is explicit.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from . import config, db
from . import plugin as plugin_mod
from .util import parse_iso

PROFILES = ("none", "pageheap", "verifier", "both")
_DRIVER_NAME = re.compile(r"[a-z0-9_][a-z0-9_.-]*\.sys", re.IGNORECASE | re.ASCII)
_EXE_NAME = re.compile(r"[a-z0-9_][a-z0-9_.-]*\.exe", re.IGNORECASE | re.ASCII)
VERIFIER_DRIVERS = [
    "vmswitch.sys",
    "storvsp.sys",
    "vmbus.sys",
    "vmbusr.sys",
    "HyperVideo.sys",
    "vid.sys",
    "vpcivsp.sys",
    "hvsocket.sys",
]
PAGEHEAP_EXE = "vmwp.exe"
PAGEHEAP_EXES = ("vmwp.exe", "vmms.exe", "vmcompute.exe")
# FLG_HEAP_PAGE_ALLOCS | ... as measured on the lab (0x02000000).
PAGEHEAP_GLOBAL_FLAG = 0x02000000
PAGEHEAP_FLAGS = 3


def _normalize_drivers(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.replace(",", " ").split()]
    elif isinstance(raw, (list, tuple)):
        parts = [str(p).strip() for p in raw if p is not None]
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for p in parts:
        if p and p not in seen:
            if not _DRIVER_NAME.fullmatch(p):
                raise ValueError(f"invalid Verifier driver name: {p!r}")
            seen.add(p)
            out.append(p)
    return out


def resolve_verifier_drivers(
    plugin: str | dict[str, Any] | None = None,
    *,
    drivers: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Resolve Driver Verifier target drivers from explicit list, plugin
    manifest dict, or plugin name (`plugins/<name>.yaml` `verifier_drivers`),
    falling back to `VERIFIER_DRIVERS` when absent."""
    if drivers is not None:
        return _normalize_drivers(drivers)

    if isinstance(plugin, dict):
        if "verifier_drivers" in plugin:
            return _normalize_drivers(plugin.get("verifier_drivers"))
        return list(VERIFIER_DRIVERS)

    if isinstance(plugin, str) and plugin.strip():
        cand = plugin_mod.plugins_dir() / f"{plugin.strip()}.yaml"
        if cand.is_file():
            try:
                raw = yaml.safe_load(cand.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError):
                raw = None
            if isinstance(raw, dict):
                if "verifier_drivers" in raw:
                    return _normalize_drivers(raw.get("verifier_drivers"))
                return list(VERIFIER_DRIVERS)

    return list(VERIFIER_DRIVERS)


def _normalize_exes(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.replace(",", " ").split()]
    elif isinstance(raw, (list, tuple)):
        parts = [str(p).strip() for p in raw if p is not None]
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for p in parts:
        if not p or p in seen:
            continue
        if not _EXE_NAME.fullmatch(p):
            raise ValueError(f"invalid PageHeap executable name: {p!r}")
        seen.add(p)
        out.append(p)
    return out


def resolve_pageheap_exes(
    plugin: str | dict[str, Any] | None = None,
    *,
    exes: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Resolve PageHeap target exe names independently of verifier drivers."""
    if exes is not None:
        return _normalize_exes(exes)
    if isinstance(plugin, dict):
        if "pageheap_exes" in plugin:
            return _normalize_exes(plugin.get("pageheap_exes"))
        return list(PAGEHEAP_EXES)
    if isinstance(plugin, str) and plugin.strip():
        cand = plugin_mod.plugins_dir() / f"{plugin.strip()}.yaml"
        if cand.is_file():
            try:
                raw = yaml.safe_load(cand.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError):
                raw = None
            if isinstance(raw, dict):
                if "pageheap_exes" in raw:
                    return _normalize_exes(raw.get("pageheap_exes"))
                return list(PAGEHEAP_EXES)
    return list(PAGEHEAP_EXES)


def profile_from_flags(pageheap_on: bool, verifier_on: bool) -> str:
    if pageheap_on and verifier_on:
        return "both"
    if pageheap_on:
        return "pageheap"
    if verifier_on:
        return "verifier"
    return "none"


def desired_flags(profile: str) -> tuple[bool, bool]:
    """(pageheap_on, verifier_on) for a requested profile."""
    if profile not in PROFILES:
        raise ValueError(f"unknown sensitivity profile: {profile!r}")
    return profile in ("pageheap", "both"), profile in ("verifier", "both")


def assess(
    requested: str,
    actual: dict[str, Any],
    *,
    plugin: str | dict[str, Any] | None = None,
    verifier_drivers: list[str] | tuple[str, ...] | None = None,
    pageheap_exes: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Compare requested profile with a measured actual state dict."""
    actual_profile = str(actual.get("profile", "unknown"))
    want_ph, want_vf = desired_flags(requested)
    vf_raw = actual.get("verifier")
    vf_actual: dict[str, Any] = vf_raw if isinstance(vf_raw, dict) else {}
    ph_raw = actual.get("pageheap")
    ph_actual: dict[str, Any] = ph_raw if isinstance(ph_raw, dict) else {}
    have_ph = bool(ph_actual.get("on"))
    have_vf = bool(vf_actual.get("on"))
    target_drivers = resolve_verifier_drivers(plugin, drivers=verifier_drivers)
    target_exes = resolve_pageheap_exes(plugin, exes=pageheap_exes)
    drivers_ok = True
    exes_ok = True
    missing_drivers: list[str] = []
    missing_exes: list[str] = []
    if want_vf and "drivers" in vf_actual:
        have_drivers = {
            str(d).strip().lower()
            for d in (vf_actual.get("drivers") or [])
            if str(d).strip()
        }
        missing_drivers = [
            str(d).strip() for d in target_drivers if str(d).strip().lower() not in have_drivers
        ]
        drivers_ok = not missing_drivers
    if want_ph and "targets" in ph_actual and isinstance(ph_actual.get("targets"), dict):
        targets = ph_actual.get("targets") or {}
        missing_exes = [
            str(exe) for exe in target_exes if not bool((targets.get(exe) or {}).get("on"))
        ]
        exes_ok = not missing_exes
    match = actual_profile == requested and drivers_ok and exes_ok
    needs_reboot = (want_vf != have_vf) or (want_vf and not drivers_ok)
    needs_vm_restart = (want_ph != have_ph) or (want_ph and not exes_ok)
    steps: list[str] = []
    if needs_reboot:
        steps.append(
            "verifier /flags 0x1 /driver " + " ".join(target_drivers)
            if want_vf
            else "verifier /reset"
        )
    if needs_vm_restart:
        steps.append(
            f"set IFEO {PAGEHEAP_EXE} GlobalFlag=0x{PAGEHEAP_GLOBAL_FLAG:08x} "
            f"PageHeapFlags={PAGEHEAP_FLAGS}"
            if want_ph
            else f"remove IFEO {PAGEHEAP_EXE} GlobalFlag/PageHeapFlags"
        )
    if needs_reboot:
        steps.append("reboot L1, wait for VM Running, re-run preflight")
    elif needs_vm_restart:
        steps.append("restart L2 VM (vmwp picks up PageHeap at start), re-run preflight")
    return {
        "requested": requested,
        "actual": actual_profile,
        "match": match,
        "needs_reboot": bool(needs_reboot and not match),
        "needs_vm_restart": bool(needs_vm_restart and not match),
        "verifier_drivers": target_drivers,
        "pageheap_exes": target_exes,
        "drivers_match": bool(drivers_ok),
        "exes_match": bool(exes_ok),
        "missing_drivers": missing_drivers,
        "missing_exes": missing_exes,
        "steps": [] if match else steps,
        "next": (
            "sensitivity matches; proceed"
            if match
            else f"hvlabctl ensure sensitivity-{requested} --allow-reboot"
        ),
    }


PS_SENSITIVITY_QUERY = r"""
$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
$ifeo = @{}
foreach ($exe in @('vmwp.exe','vmms.exe','vmcompute.exe')) {
  $p = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe"
  $item = Get-ItemProperty $p -ErrorAction SilentlyContinue
  if ($item) {
    $ifeo[$exe] = [pscustomobject]@{GlobalFlag=[string]$item.GlobalFlag; PageHeapFlags=[string]$item.PageHeapFlags}
  } else {
    $ifeo[$exe] = $null
  }
}
$mm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -ErrorAction SilentlyContinue
[pscustomobject]@{
  verifier_query = ''
  ifeo = $ifeo
  verify_drivers = [string]$mm.VerifyDrivers
  verify_driver_level = [string]$mm.VerifyDriverLevel
} | ConvertTo-Json -Compress -Depth 5
"""


def parse_sensitivity_query(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize the PS query output into an actual-state dict."""
    if not isinstance(raw, dict):
        raw = {}
    raw_ifeo = raw.get("ifeo")
    ifeo = raw_ifeo if isinstance(raw_ifeo, dict) else {}
    targets: dict[str, dict[str, Any]] = {}
    for exe in PAGEHEAP_EXES:
        raw_entry = ifeo.get(exe)
        entry = raw_entry if isinstance(raw_entry, dict) else {}
        try:
            gf = int(str(entry.get("GlobalFlag") or "0"), 0)
        except ValueError:
            gf = 0
        try:
            pf = int(str(entry.get("PageHeapFlags") or "0"), 0)
        except ValueError:
            pf = 0
        targets[exe] = {
            "on": bool(gf & PAGEHEAP_GLOBAL_FLAG) and pf != 0,
            "global_flag": hex(gf),
            "pageheap_flags": pf,
        }
    vmwp = targets[PAGEHEAP_EXE]
    global_flag = int(vmwp["global_flag"], 16)
    pageheap_flags = int(vmwp["pageheap_flags"])
    pageheap_on = bool(vmwp["on"])
    drivers = [d for d in str(raw.get("verify_drivers") or "").split() if d]
    try:
        level = int(str(raw.get("verify_driver_level") or "0"), 0)
    except ValueError:
        level = 0
    verifier_on = bool(drivers) and bool(level & 0x1)
    return {
        "profile": profile_from_flags(pageheap_on, verifier_on),
        "pageheap": {
            "on": pageheap_on,
            "exe": PAGEHEAP_EXE,
            "global_flag": hex(global_flag),
            "pageheap_flags": pageheap_flags,
            "targets": targets,
        },
        "verifier": {
            "on": verifier_on,
            "drivers": drivers,
            "flags": hex(level),
            "special_pool": bool(level & 0x1),
        },
    }


def ps_sensitivity_apply(
    profile: str,
    *,
    plugin: str | dict[str, Any] | None = None,
    verifier_drivers: list[str] | tuple[str, ...] | None = None,
    pageheap_exes: list[str] | tuple[str, ...] | None = None,
) -> str:
    """PowerShell that applies a profile. Caller handles reboot/VM
    restart afterwards; this script only writes the settings."""
    want_ph, want_vf = desired_flags(profile)
    target_drivers = resolve_verifier_drivers(plugin, drivers=verifier_drivers)
    target_exes = resolve_pageheap_exes(plugin, exes=pageheap_exes)
    lines = [
        "$ErrorActionPreference='Stop'",
        "$ProgressPreference='SilentlyContinue'",
    ]
    if want_vf:
        lines.append(
            "& verifier /flags 0x1 /driver " + " ".join(target_drivers) + " | Out-Null"
        )
    else:
        lines.append("& verifier /reset | Out-Null")
    for exe in target_exes:
        ifeo = (
            "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
            f"Image File Execution Options\\{exe}"
        )
        if want_ph:
            lines += [
                f"New-Item -Path '{ifeo}' -Force | Out-Null",
                f"Set-ItemProperty -Path '{ifeo}' -Name GlobalFlag -Value {PAGEHEAP_GLOBAL_FLAG}",
                f"Set-ItemProperty -Path '{ifeo}' -Name PageHeapFlags -Value {PAGEHEAP_FLAGS}",
            ]
        else:
            lines += [
                f"Remove-ItemProperty -Path '{ifeo}' -Name GlobalFlag -ErrorAction SilentlyContinue",
                f"Remove-ItemProperty -Path '{ifeo}' -Name PageHeapFlags -ErrorAction SilentlyContinue",
            ]
    lines.append(
        "[pscustomobject]@{ok=$true; applied='" + profile + "'} | ConvertTo-Json -Compress"
    )
    return "\n".join(lines) + "\n"


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
        except json.JSONDecodeError:
            continue
    return rows


def _resolve_job_dir(job_id_or_dir: str | Path) -> tuple[str, Path]:
    p = Path(job_id_or_dir)
    if p.exists() and p.is_dir():
        return p.name, p
    jdir = config.job_dir(str(job_id_or_dir))
    if jdir.exists() and jdir.is_dir():
        return str(job_id_or_dir), jdir
    raise FileNotFoundError(f"job directory not found: {job_id_or_dir}")


def _extract_profile_metrics(profile: str, job_id_or_dir: str | Path) -> dict[str, Any]:
    raw_id, jdir = _resolve_job_dir(job_id_or_dir)
    summary = _read_json(jdir / "summary.json")
    state = _read_json(jdir / "state.json")
    manifest = _read_json(jdir / "manifest.json")
    progress_rows = _read_jsonl(jdir / "progress.jsonl")
    verdict_rows = _read_jsonl(jdir / "verdicts.jsonl")

    job_id = str(
        summary.get("job_id")
        or state.get("job_id")
        or manifest.get("job_id")
        or raw_id
    )

    # Verdict counts: prefer summary.counts -> verdicts.jsonl -> progress.jsonl -> DB.
    counts: dict[str, int] = {}
    if isinstance(summary.get("counts"), dict) and summary["counts"]:
        counts = {str(k): int(v) for k, v in summary["counts"].items()}
    else:
        source_rows = verdict_rows or progress_rows
        for r in source_rows:
            v = r.get("verdict")
            if v:
                key = str(v)
                counts[key] = counts.get(key, 0) + 1
        if not counts:
            try:
                db_counts = db.verdict_counts(job_id)
                if db_counts:
                    counts = {str(k): int(v) for k, v in db_counts.items()}
            except Exception:
                pass

    # cases_done
    if summary.get("cases_done") is not None:
        cases_done = int(summary["cases_done"])
    elif state.get("cases_done") is not None:
        cases_done = int(state["cases_done"])
    elif counts:
        cases_done = sum(counts.values())
    else:
        cases_done = len(verdict_rows or progress_rows)

    # cases_per_min
    metrics_raw = summary.get("metrics")
    metrics_block: dict[str, Any] = metrics_raw if isinstance(metrics_raw, dict) else {}
    cases_per_min: float | None = None
    if metrics_block.get("cases_per_min") is not None:
        try:
            cases_per_min = round(float(metrics_block["cases_per_min"]), 3)
        except (TypeError, ValueError):
            cases_per_min = None
    if cases_per_min is None:
        wall_s: float | None = None
        for src in (metrics_block, state, summary):
            if src.get("wall_s") is not None:
                try:
                    wall_s = float(src["wall_s"])
                    break
                except (TypeError, ValueError):
                    pass
        if wall_s is None:
            started = state.get("started_at") or manifest.get("created_at")
            finished = summary.get("finished_at") or state.get("finished_at") or state.get("updated_at")
            if started and finished:
                try:
                    dt_s = (parse_iso(str(finished)) - parse_iso(str(started))).total_seconds()
                    if dt_s > 0:
                        wall_s = dt_s
                except ValueError:
                    wall_s = None
        if wall_s is not None and wall_s > 0:
            cases_per_min = round(cases_done * 60.0 / wall_s, 3)

    # new_signals
    if summary.get("new_signals") is not None:
        new_signals = int(summary["new_signals"])
    elif verdict_rows or progress_rows:
        new_signals = sum(1 for r in (verdict_rows or progress_rows) if r.get("new_signal"))
    elif isinstance(state.get("summary_signals"), list):
        new_signals = len(state["summary_signals"])
    elif isinstance(summary.get("signals"), list):
        new_signals = len(summary["signals"])
    else:
        try:
            db_verdicts = db.job_verdicts(job_id)
            new_signals = sum(1 for v in db_verdicts if v.get("new_signal"))
        except Exception:
            new_signals = 0

    # inconclusive_ratio
    if cases_done > 0 and counts:
        inconclusive_ratio = round(int(counts.get("inconclusive", 0)) / cases_done, 6)
    elif metrics_block.get("inconclusive_rate") is not None:
        try:
            inconclusive_ratio = round(float(metrics_block["inconclusive_rate"]), 6)
        except (TypeError, ValueError):
            inconclusive_ratio = 0.0
    else:
        inconclusive_ratio = 0.0

    # none_repro_rate (sensitivity-off reproduction rate)
    repro_results = summary.get("repro_results")
    if not isinstance(repro_results, list) or not repro_results:
        repro_results = state.get("repro_results")
    none_repro_rate: float | None = None
    if isinstance(repro_results, list) and repro_results:
        reproduced = sum(1 for r in repro_results if isinstance(r, dict) and r.get("reproduced_sensitivity_off"))
        none_repro_rate = round(reproduced / len(repro_results), 6)
    else:
        # Fallback to signal_repro / new_signature_detail if present.
        attempts = 0
        successes = 0
        sig_detail = summary.get("new_signature_detail")
        if isinstance(sig_detail, list) and sig_detail:
            for item in sig_detail:
                repro = item.get("repro") if isinstance(item, dict) else None
                if isinstance(repro, dict):
                    attempts += int(repro.get("attempts", 0))
                    successes += int(repro.get("successes", 0))
        elif isinstance(state.get("signal_repro"), dict):
            for entry in state["signal_repro"].values():
                if isinstance(entry, dict):
                    attempts += int(entry.get("attempts", 0))
                    successes += int(entry.get("successes", 0))
        if attempts > 0:
            none_repro_rate = round(successes / attempts, 6)
        elif profile == "none" and new_signals > 0:
            none_repro_rate = 1.0

    sens_block = summary.get("sensitivity") or state.get("sensitivity") or {}
    actual_sens = (
        sens_block.get("actual")
        if isinstance(sens_block, dict)
        else (str(sens_block) if sens_block else None)
    )

    return {
        "profile": profile,
        "job_id": job_id,
        "job_dir": str(jdir),
        "campaign": summary.get("campaign") or manifest.get("campaign_id") or manifest.get("campaign"),
        "target": manifest.get("target") or state.get("target"),
        "seed": manifest.get("seed"),
        "state": summary.get("state") or state.get("state") or state.get("status"),
        "actual_sensitivity": actual_sens,
        "cases_done": cases_done,
        "cases_per_min": cases_per_min,
        "new_signals": new_signals,
        "inconclusive_ratio": inconclusive_ratio,
        "none_repro_rate": none_repro_rate,
        "counts": counts,
    }


def _profile_delta(base: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    b_cpm = base.get("cases_per_min")
    o_cpm = other.get("cases_per_min")
    cpm_delta = round(o_cpm - b_cpm, 3) if (b_cpm is not None and o_cpm is not None) else None
    cpm_ratio = round(o_cpm / b_cpm, 4) if (b_cpm is not None and o_cpm is not None and b_cpm > 0) else None
    overhead_pct = round((1.0 - (o_cpm / b_cpm)) * 100.0, 2) if (b_cpm is not None and o_cpm is not None and b_cpm > 0) else None
    return {
        "cases_done_delta": int(other["cases_done"]) - int(base["cases_done"]),
        "cases_per_min_delta": cpm_delta,
        "cases_per_min_ratio": cpm_ratio,
        "overhead_pct": overhead_pct,
        "new_signals_delta": int(other["new_signals"]) - int(base["new_signals"]),
        "inconclusive_ratio_delta": round(
            float(other["inconclusive_ratio"]) - float(base["inconclusive_ratio"]), 6
        ),
        "none_repro_rate": other.get("none_repro_rate"),
    }


def compare_sensitivity_jobs(
    job_none_id_or_dir: str | Path,
    job_pageheap_id_or_dir: str | Path,
    job_verifier_id_or_dir: str | Path,
) -> dict[str, Any]:
    """Compare none / pageheap / verifier sensitivity A/B jobs.

    Each argument may be either a job ID (resolved via `config.job_dir()`)
    or a direct Path/directory pointing to the job artifact directory.
    Returns structured comparison JSON with per-profile metrics and deltas.
    """
    m_none = _extract_profile_metrics("none", job_none_id_or_dir)
    m_ph = _extract_profile_metrics("pageheap", job_pageheap_id_or_dir)
    m_vf = _extract_profile_metrics("verifier", job_verifier_id_or_dir)

    profiles = {"none": m_none, "pageheap": m_ph, "verifier": m_vf}

    def same(field: str) -> bool | None:
        known = [profile[field] for profile in profiles.values() if profile[field] is not None]
        if len(set(known)) > 1:
            return False
        return True if len(known) == len(profiles) else None

    return {
        "ok": True,
        "profiles": profiles,
        "deltas": {
            "pageheap_vs_none": _profile_delta(m_none, m_ph),
            "verifier_vs_none": _profile_delta(m_none, m_vf),
        },
        "checks": {
            "same_target": same("target"),
            "same_seed": same("seed"),
        },
    }
