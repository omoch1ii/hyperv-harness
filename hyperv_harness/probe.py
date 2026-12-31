"""Ad-hoc single-shot probe workflow and bounded artifact reader for hvlab-mcp.

Wraps BaseBackend.run_probe with:
- strict input & staged-size validation
- deadlock-free locking (lab_lock for checkpoint/recover, never nested with guest_lock)
- pre/post L1 delta collection (collect_fast escalating to full collect on dirty/signal)
- durable evidence bundles under runs/_probes/<probe_id>/
- bounded artifact streaming with optional grep and byte offset
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import config, db, runner
from .backend import (
    PROBE_KINDS,
    PROBE_LANGS,
    PROBE_TARGETS,
    BackendError,
    BaseBackend,
    validate_probe_cflags,
    validate_probe_file_name,
)
from .util import atomic_write_json, compact_json, ensure_dir, file_sha256, iso, now_utc, parse_iso

MAX_STAGED_BYTES = 4 * 1024 * 1024  # 4 MiB total across inline/uploaded files
MAX_ARTIFACT_BYTES = 16384
MIN_ARTIFACT_BYTES = 256

_PROBE_ID_RE = re.compile(r"^probe-[0-9TZ]+-[0-9a-f]{4,16}$")
_DENIED_SEGMENTS = frozenset({".ssh", "l1-credential.xml", "known_hosts", "id_rsa", "id_ed25519"})
_DENIED_SUFFIXES = (".pem", ".key")


def allowed_roots() -> list[Path]:
    roots = [config.harness_home().resolve(), Path("/tmp").resolve()]
    extra = os.environ.get("HVLAB_MCP_ALLOWED_ROOTS") or ""
    for raw in extra.split(":"):
        s = raw.strip()
        if s:
            roots.append(Path(s).expanduser().resolve())
    return roots


def validate_allowed_path(path: str | Path, *, must_exist: bool = False) -> Path:
    """Enforce capability-boundary path checks (resolves symlinks)."""
    p = Path(str(path)).expanduser().resolve()
    parts_low = [part.lower() for part in p.parts]
    for seg in _DENIED_SEGMENTS:
        if seg in parts_low:
            raise ValueError(f"path denied by security policy: {path}")
    if p.name.lower().endswith(_DENIED_SUFFIXES):
        raise ValueError(f"sensitive key/certificate path denied: {path}")
    roots = allowed_roots()
    if not any(p == r or p.is_relative_to(r) for r in roots):
        raise ValueError(
            f"path outside allowed roots ({', '.join(str(r) for r in roots)}): {path}"
        )
    if must_exist and not p.exists():
        raise ValueError(f"path not found: {path}")
    return p


def validate_upload_path(path: str | Path) -> Path:
    """Strict allowlisted-root validation for MCP-supplied upload_paths."""
    if not config.is_under_allowed_root(path, config.upload_allowed_roots()):
        raise ValueError(
            "upload path outside allowed roots (jobs/, campaigns/, assets/, corpus/): "
            f"{path}"
        )
    return validate_allowed_path(path, must_exist=True)


CUSTOM_PROBES_MAX_BYTES = 2 * 1024 * 1024


def custom_probes_root() -> Path:
    return config.harness_home() / "jobs" / "custom_probes"


def load_custom_probe(path: str | Path) -> dict[str, Any]:
    """Validate and read a custom probe confined to jobs/custom_probes/.

    Enforces symlink-free regular file, size cap, and extension allowlist.
    """
    raw_p = Path(str(path)).expanduser()
    try:
        p = raw_p.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"custom probe not found: {path}") from exc
    root = custom_probes_root().resolve()
    if not p.is_relative_to(root):
        raise ValueError(
            f"custom probe must be under {root}: {path}"
        )
    if raw_p.is_symlink() or p.is_symlink():
        raise ValueError(f"custom probe must not be a symlink: {path}")
    st = p.stat()
    if st.st_size > CUSTOM_PROBES_MAX_BYTES:
        raise ValueError(
            f"custom probe exceeds {CUSTOM_PROBES_MAX_BYTES} bytes: {st.st_size}"
        )
    suffix = p.suffix.lower()
    if suffix not in (".c", ".py", ".sh", ".ko"):
        raise ValueError(f"unsupported custom probe extension: {suffix}")
    text = ""
    if suffix != ".ko":
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"custom probe unreadable: {exc}") from exc
    raw = p.read_bytes()
    return {
        "path": str(p),
        "name": p.name,
        "suffix": suffix,
        "size": st.st_size,
        "text": text,
        "raw_b64": base64.b64encode(raw).decode("ascii") if suffix == ".ko" else None,
        "kind": "c_exec" if suffix == ".c" else ("script" if suffix in (".py", ".sh") else "cmd"),
    }


def probes_root() -> Path:
    return config.runs_dir() / "_probes"


def probe_dir_for(probe_id: str) -> Path:
    if not probe_id or "/" in probe_id or "\\" in probe_id or ".." in probe_id:
        raise ValueError(f"invalid probe_id: {probe_id!r}")
    return probes_root() / probe_id


def _new_probe_id() -> str:
    return f"probe-{now_utc().strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _tail(text: str, limit: int = 400) -> str:
    if not text:
        return ""
    if len(text) <= limit:
        return text
    return "...\n" + text[-limit:]


def _stage_inputs(
    files: list[dict[str, Any]] | None,
    upload_paths: list[str] | None,
) -> list[dict[str, Any]]:
    staged: list[dict[str, Any]] = []
    total = 0

    for item in files or []:
        if not isinstance(item, dict):
            raise ValueError("each entry in files must be an object")
        name = validate_probe_file_name(item.get("name"))
        if "content_b64" in item and item["content_b64"] is not None:
            raw = base64.b64decode(str(item["content_b64"]), validate=True)
            total += len(raw)
            if total > MAX_STAGED_BYTES:
                raise ValueError(f"staged payload exceeds {MAX_STAGED_BYTES} bytes")
            staged.append({"name": name, "content_b64": str(item["content_b64"])})
        else:
            content = str(item.get("content") or "")
            raw = content.encode("utf-8")
            total += len(raw)
            if total > MAX_STAGED_BYTES:
                raise ValueError(f"staged payload exceeds {MAX_STAGED_BYTES} bytes")
            staged.append({"name": name, "content": content})

    for up in upload_paths or []:
        p = validate_upload_path(up)
        if not p.is_file():
            raise ValueError(f"upload_path not found or not a file: {up}")
        name = validate_probe_file_name(p.name)
        size = p.stat().st_size
        total += size
        if total > MAX_STAGED_BYTES:
            raise ValueError(f"staged payload exceeds {MAX_STAGED_BYTES} bytes")
        raw = p.read_bytes()
        staged.append({"name": name, "content_b64": base64.b64encode(raw).decode("ascii")})

    return staged


def _recent_events(events: list[Any], started_at: str | None) -> list[dict[str, Any]]:
    cutoff = None
    if started_at:
        try:
            cutoff = parse_iso(started_at) - timedelta(seconds=2)
        except ValueError:
            cutoff = None
    out: list[dict[str, Any]] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if cutoff is not None and ev.get("time"):
            try:
                ev_ts = parse_iso(str(ev["time"]))
                if ev_ts < cutoff:
                    continue
            except ValueError:
                pass
        out.append(ev)
    return out


def _real_dump_files(delta: dict[str, Any] | None) -> list[Any]:
    if not isinstance(delta, dict):
        return []
    from .oracle import is_diagnostic_dump

    return [d for d in (delta.get("new_dump_files") or []) if not is_diagnostic_dump(d)]


def _l1_delta_summary(delta: dict[str, Any] | None, started_at: str | None = None) -> dict[str, Any]:
    if not isinstance(delta, dict):
        return {"checked": False}
    new_ev = _recent_events(list(delta.get("new_events") or []), started_at)
    new_dumps = _real_dump_files(delta)
    return {
        "checked": True,
        "new_event_count": len(new_ev),
        "new_event_ids": [e.get("id") for e in new_ev[:5] if isinstance(e, dict)],
        "vmms_restarted": bool(delta.get("vmms_restarted")),
        "vmwp_crashed": bool(delta.get("vmwp_crashed")),
        "vm_not_running": bool(delta.get("vm_not_running")),
        "vm_state": delta.get("vm_state"),
        "new_dump_count": len(new_dumps),
    }


def _classify_probe_status(
    probe_res: dict[str, Any],
    delta: dict[str, Any] | None,
    started_at: str | None = None,
) -> str:
    base_status = str(probe_res.get("status") or ("ok" if probe_res.get("ok") else "nonzero_exit"))
    hint = str(probe_res.get("host_signal") or "").strip().lower()
    if hint in ("host_bugcheck", "vmwp_crash", "host_wedge"):
        return hint
    if isinstance(delta, dict):
        # Reuse the strict Phase B-2 oracle rules (Rule 1/Rule 2, host_reset,
        # 6008 auxiliary, Compute-Admin 1001 exclusion, diagnostic live-dump
        # filtering) instead of a second divergent classifier.
        from .oracle import l1_delta_signal

        new_ev = _recent_events(list(delta.get("new_events") or []), started_at)
        real_dumps = _real_dump_files(delta)
        verdict, _sig = l1_delta_signal({"new_events": new_ev, "new_dump_files": real_dumps})
        if verdict in ("host_bugcheck", "vmwp_crash", "host_wedge"):
            return verdict
        if delta.get("vmwp_crashed"):
            return "vmwp_crash"
        if probe_res.get("timed_out") and delta.get("vm_not_running"):
            return "host_wedge"
    return base_status


def _delta_is_dirty(delta: dict[str, Any] | None) -> bool:
    if not isinstance(delta, dict):
        return False
    return bool(
        delta.get("new_events")
        or delta.get("vmms_restarted")
        or delta.get("vmwp_crashed")
        or delta.get("vm_not_running")
        or _real_dump_files(delta)
    )


def run_probe_workflow(
    backend: BaseBackend,
    *,
    target: str,
    kind: str,
    argv: list[str] | None = None,
    lang: str | None = None,
    code: str | None = None,
    files: list[dict[str, Any]] | None = None,
    upload_paths: list[str] | None = None,
    cflags: list[str] | None = None,
    settle_ms: int = 0,
    timeout_s: float = 30.0,
    checkpoint: str | None = None,
    collect_l1: bool = True,
    auto_recover: bool = True,
    max_output_bytes: int = 2048,
    self_contained: bool = False,
) -> dict[str, Any]:
    """Run one ad-hoc probe end-to-end and return a bounded structured summary."""
    if target not in PROBE_TARGETS:
        return {
            "ok": False,
            "error_kind": "invalid_input",
            "retryable": False,
            "error": f"unsupported target {target!r}; expected one of: {', '.join(PROBE_TARGETS)}",
            "next_action": "specify a valid target",
        }
    if kind not in PROBE_KINDS:
        return {
            "ok": False,
            "error_kind": "invalid_input",
            "retryable": False,
            "error": f"unsupported kind {kind!r}; expected one of: {', '.join(PROBE_KINDS)}",
            "next_action": "specify kind=cmd|script|c_exec|c_kmod",
        }
    eff_lang = str(lang).strip().lower() if lang else None
    if kind == "script":
        if eff_lang and eff_lang not in PROBE_LANGS:
            return {
                "ok": False,
                "error_kind": "invalid_input",
                "retryable": False,
                "error": f"unsupported lang {eff_lang!r}; expected one of: {', '.join(PROBE_LANGS)}",
                "next_action": "specify a supported script lang",
            }
        if target == "container:nanoserver":
            if eff_lang is None:
                eff_lang = "cmd"
            elif eff_lang == "ps1":
                return {
                    "ok": False,
                    "error_kind": "invalid_input",
                    "retryable": False,
                    "error": "container:nanoserver does not include powershell",
                    "next_action": "use target='container:servercore' for ps1 or lang='cmd' on nanoserver",
                }
        elif target == "l2-win":
            if eff_lang is None:
                eff_lang = "ps1"
            elif eff_lang == "sh":
                return {
                    "ok": False,
                    "error_kind": "invalid_input",
                    "retryable": False,
                    "error": "lang='sh' is not supported on l2-win",
                    "next_action": "use lang='ps1', 'cmd', 'bat', or 'py' on l2-win",
                }
        elif target == "container:servercore":
            if eff_lang is None:
                eff_lang = "ps1"
            elif eff_lang == "sh":
                return {
                    "ok": False,
                    "error_kind": "invalid_input",
                    "retryable": False,
                    "error": "lang='sh' is not supported on container:servercore",
                    "next_action": "use lang='ps1', 'cmd', 'bat', or 'py' on container:servercore",
                }
        elif eff_lang is None:
            eff_lang = "sh"
    try:
        safe_cflags = validate_probe_cflags(cflags)
    except ValueError as exc:
        return {
            "ok": False,
            "error_kind": "invalid_input",
            "retryable": False,
            "error": str(exc),
            "next_action": "use only allowed compiler flags (e.g. -pthread, -lm, -O2, -DNAME=1)",
        }
    eff_settle_ms = max(0, min(int(settle_ms or 0), 10000))
    if kind == "cmd" and not argv:
        return {
            "ok": False,
            "error_kind": "invalid_input",
            "retryable": False,
            "error": "argv is required when kind='cmd'",
            "next_action": "pass argv as a non-empty list of strings",
        }
    if kind in ("script", "c_exec", "c_kmod") and code is None and not files and not upload_paths:
        return {
            "ok": False,
            "error_kind": "invalid_input",
            "retryable": False,
            "error": f"code, files, or upload_paths is required when kind={kind!r}",
            "next_action": "provide inline code or files",
        }

    try:
        staged = _stage_inputs(files, upload_paths)
    except (ValueError, OSError) as exc:
        return {
            "ok": False,
            "error_kind": "invalid_input",
            "retryable": False,
            "error": str(exc),
            "next_action": "fix files or upload_paths and retry",
        }

    anomaly = runner.lab_anomaly()
    if anomaly:
        return {
            "ok": False,
            "error_kind": "lab_anomaly",
            "retryable": False,
            "error": f"lab anomaly active: {anomaly.get('reason')}",
            "next_action": "hv_set_env(action='recover')",
        }

    t_out = max(1.0, min(float(timeout_s), 300.0))
    probe_id = _new_probe_id()
    pdir = ensure_dir(probes_root() / probe_id)
    started_at = iso(now_utc())
    lock_key = "l1-container" if target.startswith("container:") else target

    # Step 1: Optional checkpoint restore under lab_lock (released before guest_lock).
    cp_result: dict[str, Any] | None = None
    if checkpoint:
        if target.startswith("container:"):
            return {
                "ok": False,
                "error_kind": "invalid_input",
                "retryable": False,
                "error": "checkpoint restore is not supported for container targets",
                "next_action": "omit checkpoint for container probes",
            }
        with runner.lab_lock():
            try:
                cp_result = backend.checkpoint("restore", checkpoint)
            except BackendError as exc:
                return {
                    "ok": False,
                    "error_kind": "backend_error",
                    "retryable": False,
                    "error": f"checkpoint restore failed: {exc}",
                    "next_action": "hv_set_env(action='checkpoint_list')",
                }
        if not cp_result.get("ok"):
            return {
                "ok": False,
                "error_kind": "backend_error",
                "retryable": False,
                "error": f"checkpoint restore failed: {cp_result.get('error')}",
                "next_action": "hv_set_env(action='checkpoint_list')",
            }

    before_l1: dict[str, Any] | None = None
    after_l1: dict[str, Any] | None = None
    delta: dict[str, Any] | None = None
    probe_res: dict[str, Any]

    # Step 2: Run probe under per-guest / container lock (never nested with lab_lock).
    with runner.guest_lock(lock_key):
        if collect_l1:
            try:
                before_l1 = backend.collect_fast(since=started_at)
            except BackendError:
                before_l1 = None
        try:
            probe_res = backend.run_probe(
                target=target,
                kind=kind,
                argv=argv,
                lang=eff_lang,
                code=code,
                files=staged,
                cflags=safe_cflags,
                settle_ms=eff_settle_ms,
                timeout_s=t_out,
                probe_id=probe_id,
            )
        except BackendError as exc:
            msg = str(exc)
            err_kind = "timeout" if "timed out" in msg.lower() else "backend_error"
            probe_res = {
                "ok": False,
                "target": target,
                "kind": kind,
                "status": "timeout" if err_kind == "timeout" else "setup_error",
                "exit_code": None,
                "duration_ms": 0,
                "stdout": "",
                "stderr": msg,
                "dmesg_diff": "",
                "timed_out": err_kind == "timeout",
            }
        if collect_l1:
            try:
                need_full = bool(probe_res.get("timed_out") or probe_res.get("host_signal"))
                if need_full:
                    after_l1 = backend.collect(
                        since=started_at,
                        case_dir=pdir,
                        copy_dumps=True,
                        include_l2=False,
                        include_threads=False,
                    )
                else:
                    after_l1 = backend.collect_fast(since=started_at, last_collect=before_l1)
                delta = runner.l1_delta(before_l1, after_l1)
                if not need_full and _delta_is_dirty(delta):
                    after_l1 = backend.collect(
                        since=started_at,
                        case_dir=pdir,
                        copy_dumps=True,
                        include_l2=False,
                        include_threads=False,
                    )
                    delta = runner.l1_delta(before_l1, after_l1)
            except BackendError:
                after_l1 = None
                delta = None

    final_status = _classify_probe_status(probe_res, delta, started_at=started_at)
    is_host_signal = final_status in ("host_wedge", "vmwp_crash", "host_bugcheck")

    # Step 3: Auto-recover under lab_lock AFTER guest_lock is released.
    recovered: bool | None = None
    recovery_detail: dict[str, Any] | None = None
    if is_host_signal and auto_recover and not target.startswith("container:"):
        reason = (
            "bugcheck" if final_status == "host_bugcheck"
            else ("vmwp_crash" if final_status == "vmwp_crash" else "wedge")
        )
        with runner.lab_lock():
            try:
                recovery_detail = backend.recover(reason=reason, checkpoint=checkpoint)
                recovered = bool(recovery_detail.get("ok"))
                if not recovered:
                    runner.set_lab_anomaly(
                        f"probe {probe_id} recovery failed",
                        {"probe_id": probe_id, "reason": reason},
                    )
            except BackendError as exc:
                recovered = False
                recovery_detail = {"ok": False, "error": str(exc)}
                runner.set_lab_anomaly(
                    f"probe {probe_id} recovery error",
                    {"probe_id": probe_id, "error": str(exc)},
                )

    stdout_txt = str(probe_res.get("stdout") or "")
    stderr_txt = str(probe_res.get("stderr") or "")
    dmesg_txt = str(probe_res.get("dmesg_diff") or "")

    # Step 4: Persist durable probe bundle.
    (pdir / "stdout.log").write_text(stdout_txt, encoding="utf-8")
    (pdir / "stderr.log").write_text(stderr_txt, encoding="utf-8")
    (pdir / "dmesg.log").write_text(dmesg_txt, encoding="utf-8")
    atomic_write_json(
        pdir / "l1_events.json",
        {
            "before": before_l1,
            "after": after_l1,
            "delta": delta,
        },
        fsync=False,
    )

    delta_sum = _l1_delta_summary(delta, started_at=started_at)
    record: dict[str, Any] = {
        "ok": final_status == "ok",
        "probe_id": probe_id,
        "artifact_id": probe_id,
        "target": target,
        "kind": kind,
        "status": final_status,
        "exit_code": probe_res.get("exit_code"),
        "duration_ms": probe_res.get("duration_ms", 0),
        "timed_out": bool(probe_res.get("timed_out")),
        "checkpoint_restored": checkpoint if cp_result and cp_result.get("ok") else None,
        "host_signal": is_host_signal,
        "recovered": recovered,
        "l1_delta": delta_sum,
        "stdout_bytes": len(stdout_txt.encode("utf-8")),
        "stderr_bytes": len(stderr_txt.encode("utf-8")),
        "dmesg_bytes": len(dmesg_txt.encode("utf-8")),
        "started_at": started_at,
        "finished_at": iso(now_utc()),
        "artifact_dir": str(pdir),
    }
    if probe_res.get("compiled_on"):
        record["compiled_on"] = probe_res["compiled_on"]
    if recovery_detail is not None:
        record["recovery"] = recovery_detail
    # Phase A-4: unified archive-manifest.json for local audit / ARTEX tool
    # proof. Probe metadata that changes after hashing must be finalised BEFORE
    # the manifest is written, otherwise probe.json's SHA-256 is stale.
    record["archive_manifest"] = "archive-manifest.json"
    if self_contained:
        # Keep the zip beside (not inside) the evidence directory so the
        # directory's archive-manifest.json has no unlisted/circular member.
        record["repro_bundle_zip"] = str(pdir.parent / f"{probe_id}.zip")
    atomic_write_json(pdir / "probe.json", record, fsync=False)

    try:
        from .manifest_export import write_archive_manifest, write_repro_zip

        verdict_label = final_status if is_host_signal else (
            "info_leak"
            if (probe_res.get("info_leak") or probe_res.get("verdict") == "info_leak")
            else final_status
        )
        dump_refs: list[dict[str, Any]] = []
        ddir = pdir / "dumps"
        if ddir.is_dir():
            for dp in sorted(ddir.iterdir()):
                if dp.is_file() and dp.name != "manifest.json":
                    dump_refs.append({
                        "path": f"dumps/{dp.name}",
                        "size": dp.stat().st_size,
                        "sha256": file_sha256(dp),
                    })
        if not dump_refs:
            for item in as_list((after_l1 or {}).get("l1", {}).get("dump_files")):
                if isinstance(item, dict) and item.get("path"):
                    dump_refs.append({
                        "path": str(item.get("path")),
                        "length": item.get("length"),
                        "sha256_head": item.get("sha256_head"),
                        "source": item.get("source"),
                    })
        write_archive_manifest(
            pdir,
            archive_id=probe_id,
            metadata={
                "probe_id": probe_id,
                "verdict": verdict_label,
                "status": final_status,
                "target": target,
                "kind": kind,
                "vm_id": target,
                "target_host": "hvlab-l1",
                "exec_params": {
                    "argv": argv,
                    "lang": eff_lang,
                    "settle_ms": eff_settle_ms,
                    "timeout_s": t_out,
                    "cflags": safe_cflags,
                },
                "started_at": started_at,
                "finished_at": record.get("finished_at"),
                "l1_events": "l1_events.json",
                "dumps": dump_refs,
            },
        )
        if self_contained:
            zip_path = write_repro_zip(pdir, pdir.parent / f"{probe_id}.zip")
            record["repro_bundle_zip"] = str(zip_path)
    except Exception as exc:  # manifest must never break probe completion
        record.setdefault("warnings", []).append(f"manifest write failed: {exc}")
        # Do not rewrite probe.json here when the manifest already exists:
        # that would invalidate its recorded SHA-256 entry.

    try:
        db.add_event(
            "mcp_probe",
            {
                "probe_id": probe_id,
                "target": target,
                "kind": kind,
                "status": final_status,
                "host_signal": is_host_signal,
                "recovered": recovered,
            },
        )
    except Exception:
        pass

    response: dict[str, Any] = {
        "ok": final_status == "ok",
        "probe_id": probe_id,
        "artifact_id": probe_id,
        "target": target,
        "kind": kind,
        "status": final_status,
        "exit_code": probe_res.get("exit_code"),
        "duration_ms": probe_res.get("duration_ms", 0),
        "stdout_tail": _tail(stdout_txt, 320),
        "stderr_tail": _tail(stderr_txt, 240),
        "dmesg_tail": _tail(dmesg_txt, 240),
        "l1_delta_summary": delta_sum,
        "recovered": recovered,
        "artifact_dir": str(pdir),
    }
    if probe_res.get("compiled_on"):
        response["compiled_on"] = probe_res["compiled_on"]
    if record.get("archive_manifest"):
        response["archive_manifest"] = record["archive_manifest"]
    if record.get("repro_bundle_zip"):
        response["repro_bundle_zip"] = record["repro_bundle_zip"]
    # Phase 0-3: surface structured protocol feedback (HV_STATUS / reply bytes).
    for key in (
        "hv_status_name", "reps_completed", "out_hash", "out_nonzero",
        "recv_len", "reply_msg_type", "reply_status", "reply_head_hex",
        "etw_event_ids",
    ):
        if probe_res.get(key) is not None:
            response[key] = probe_res[key]
    if not response["ok"]:
        err_kind_map = {
            "compile_error": "compile_error",
            "toolchain_missing": "toolchain_missing",
            "mok_signature_required": "mok_signature_required",
            "timeout": "timeout",
            "guest_unreachable": "guest_unreachable",
            "setup_error": "backend_error",
        }
        response["error_kind"] = err_kind_map.get(final_status, final_status)
        response["retryable"] = final_status in ("timeout", "guest_unreachable")
        if is_host_signal:
            response["next_action"] = f"hv_triage(artifact_id='{probe_id}')"
        elif final_status == "mok_signature_required":
            response["next_action"] = "run c_kmod on target='l2' (SecureBoot Off) or sign the module with an enrolled MOK key"
        elif final_status == "toolchain_missing":
            response["next_action"] = "install build-essential/make on the guest or stage a prebuilt binary/.ko via kind='cmd'"
        elif final_status == "compile_error":
            response["next_action"] = "fix source code compiler errors and rerun hv_run_probe"
        elif final_status == "nonzero_exit":
            response["next_action"] = f"hv_get_artifact(artifact_id='{probe_id}', stream='stderr')"
        else:
            response["next_action"] = f"hv_get_artifact(artifact_id='{probe_id}', stream='summary')"

    return json.loads(compact_json(response, max(256, max_output_bytes - 1)))


def _slice_text_file(
    path: Path,
    *,
    grep: str | None = None,
    offset: int = 0,
    max_bytes: int = 4096,
) -> dict[str, Any]:
    if not path.is_file():
        return {"ok": False, "error_kind": "not_found", "error": f"stream file not found: {path.name}"}
    raw_bytes = path.read_bytes()
    total_bytes = len(raw_bytes)
    text = raw_bytes.decode("utf-8", errors="replace")
    if grep:
        try:
            pat = re.compile(grep, re.IGNORECASE)
            lines = [ln for ln in text.splitlines() if pat.search(ln)]
        except re.error:
            low = grep.lower()
            lines = [ln for ln in text.splitlines() if low in ln.lower()]
        text = "\n".join(lines)
        data = text.encode("utf-8")
        total_bytes = len(data)
    else:
        data = raw_bytes
    off = max(0, min(int(offset), total_bytes))
    budget = max(128, max_bytes - 280)
    chunk = data[off : off + budget]
    return {
        "ok": True,
        "total_bytes": total_bytes,
        "offset": off,
        "returned_bytes": len(chunk),
        "truncated": (off + len(chunk)) < total_bytes,
        "content": chunk.decode("utf-8", errors="replace"),
    }


def _find_case_dir(job_id: str, case_id: str) -> Path | None:
    insp = runner.inspect_case(job_id, case_id, max_bytes=262144)
    if not insp.get("ok"):
        return None
    bundle = insp.get("triage_bundle") or {}
    raw_path = (bundle.get("evidence") or {}).get("case_dir") or ""
    if not raw_path:
        return None
    p = Path(raw_path)
    if not p.is_absolute():
        p = config.harness_home() / p
    return p if p.is_dir() else None


def read_artifact(
    *,
    artifact_id: str | None = None,
    job_id: str | None = None,
    case_id: str | None = None,
    latest_signal: bool = False,
    stream: str = "summary",
    grep: str | None = None,
    offset: int = 0,
    max_bytes: int = 4096,
) -> dict[str, Any]:
    """Read a probe bundle, job summary, case triage bundle, or log stream with strict size bounds."""
    budget = max(MIN_ARTIFACT_BYTES, min(int(max_bytes), MAX_ARTIFACT_BYTES))
    if latest_signal:
        return runner.inspect_latest_signal(max_bytes=budget - 1)

    if artifact_id:
        try:
            pdir = probe_dir_for(artifact_id)
        except ValueError as exc:
            return {"ok": False, "error_kind": "invalid_input", "retryable": False, "error": str(exc)}
        if not pdir.is_dir():
            return {
                "ok": False,
                "error_kind": "not_found",
                "retryable": False,
                "error": f"probe artifact not found: {artifact_id}",
                "next_action": "check artifact_id returned by hv_run_probe",
            }
        if stream == "summary":
            pjson = pdir / "probe.json"
            if not pjson.is_file():
                return {"ok": False, "error_kind": "not_found", "error": "probe.json missing"}
            try:
                obj = json.loads(pjson.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                return {"ok": False, "error_kind": "internal_error", "error": str(exc)}
            return json.loads(compact_json(obj, budget - 1))
        file_map = {
            "stdout": "stdout.log",
            "stderr": "stderr.log",
            "dmesg": "dmesg.log",
            "l1_events": "l1_events.json",
            "cdb": "cdb.txt",
        }
        fname = file_map.get(stream)
        if not fname:
            return {
                "ok": False,
                "error_kind": "invalid_input",
                "retryable": False,
                "error": f"unsupported probe stream {stream!r}; expected summary|stdout|stderr|dmesg|l1_events|cdb",
            }
        res = _slice_text_file(pdir / fname, grep=grep, offset=offset, max_bytes=budget)
        res["artifact_id"] = artifact_id
        res["stream"] = stream
        return res

    if job_id:
        if not case_id:
            return runner.summary_json(job_id, max_bytes=budget - 1)
        if stream == "summary":
            return runner.inspect_case(job_id, case_id, max_bytes=budget - 1)
        cdir = _find_case_dir(job_id, case_id)
        if cdir is None:
            return {
                "ok": False,
                "error_kind": "not_found",
                "retryable": False,
                "error": f"case directory not found for job={job_id} case={case_id}",
            }
        case_file_map = {
            "l2": "l2.log",
            "stdout": "l2.log",
            "l1_events": "l1_events.json",
            "cdb": "cdb.txt",
            "verdict": "verdict.json",
            "summary_md": "summary.md",
        }
        fname = case_file_map.get(stream)
        if not fname:
            return {
                "ok": False,
                "error_kind": "invalid_input",
                "retryable": False,
                "error": f"unsupported case stream {stream!r}",
            }
        res = _slice_text_file(cdir / fname, grep=grep, offset=offset, max_bytes=budget)
        res["job_id"] = job_id
        res["case_id"] = case_id
        res["stream"] = stream
        return res

    return {
        "ok": False,
        "error_kind": "invalid_input",
        "retryable": False,
        "error": "specify artifact_id, job_id, or latest_signal=true",
        "next_action": "hv_get_jobs(limit=10)",
    }
