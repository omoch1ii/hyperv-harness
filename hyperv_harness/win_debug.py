"""WSL-to-L0 Windows debugger helpers (cdb.exe / kd.exe over win-ps).

Never leaves stdin open (`stdin=subprocess.DEVNULL`) because cached Windows
PowerShell under WSL can hang waiting for interactive input otherwise.
"""
from __future__ import annotations

import base64
import glob
import json
import os
import queue as _queue
import re
import shutil
import subprocess
import threading as _threading
import uuid as _uuid
from pathlib import Path
from typing import Any

from . import config

DEFAULT_WIN_PS = str(Path.home() / ".local" / "bin" / "win-ps")
_CONNECTED_RE = re.compile(
    r"Connected to target\s+(\S+)\s+on port\s+(\d+)\s+on local IP\s+(\S+)"
)


def find_win_ps() -> str | None:
    env = os.environ.get("HVLAB_WIN_PS")
    if env:
        return env if Path(env).exists() else None
    if Path(DEFAULT_WIN_PS).exists():
        return DEFAULT_WIN_PS
    return shutil.which("win-ps")


_TOOL_CACHE: dict[str, str | None] = {}


def find_windbg_tool(exe_name: str) -> str | None:
    env_key = f"HVLAB_{exe_name.removesuffix('.exe').upper()}_PATH"
    env_val = os.environ.get(env_key)
    if env_val:
        return env_val
    if exe_name in _TOOL_CACHE:
        return _TOOL_CACHE[exe_name]
    candidate_patterns = (
        f"/mnt/c/Program Files/WindowsApps/Microsoft.WinDbg_*/amd64/{exe_name}",
        f"/mnt/c/Program Files (x86)/Windows Kits/10/Debuggers/x64/{exe_name}",
        f"/mnt/c/Program Files/Windows Kits/10/Debuggers/x64/{exe_name}",
        f"/mnt/c/Tools/cdb/{exe_name}",
    )
    for pattern in candidate_patterns:
        matches = sorted(glob.glob(pattern))
        if matches:
            res = to_windows_path(Path(matches[-1]))
            _TOOL_CACHE[exe_name] = res
            return res
    win_ps = find_win_ps()
    if win_ps:
        ps_cmd = (
            "$a = Get-AppxPackage *WinDbg* -ErrorAction SilentlyContinue | Select-Object -Last 1; "
            f"if ($a) {{ $p = Join-Path $a.InstallLocation 'amd64\\{exe_name}'; "
            "if (Test-Path -LiteralPath $p) { Write-Output $p; exit 0 } }; "
            f"$c = Get-Command '{exe_name}' -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "if ($c -and $c.Source) { Write-Output $c.Source }"
        )
        try:
            r = subprocess.run(
                encoded_ps_args(win_ps, ps_cmd, extra_flags=["-NonInteractive"]),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            val = (r.stdout or "").strip().splitlines()
            if r.returncode == 0 and val and val[-1].strip():
                res = val[-1].strip()
                _TOOL_CACHE[exe_name] = res
                return res
        except Exception:
            pass
    _TOOL_CACHE[exe_name] = None
    return None


def to_windows_path(path: Path | str) -> str:
    p = str(path)
    if re.match(r"^[A-Za-z]:[\\/]", p):
        return p.replace("/", "\\")
    wslpath = shutil.which("wslpath")
    if wslpath:
        try:
            r = subprocess.run(
                [wslpath, "-w", p],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except Exception:
            pass
    if p.startswith("/mnt/") and len(p) > 6 and p[6] == "/":
        drive = p[5].upper()
        rest = p[7:].replace("/", "\\")
        return f"{drive}:\\{rest}"
    return p


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def encoded_ps_args(win_ps: str, ps_cmd: str, *, extra_flags: list[str] | None = None) -> list[str]:
    """Build win-ps argv using Base64 -EncodedCommand (no shell metacharacter surface)."""
    enc = base64.b64encode(ps_cmd.encode("utf-16-le")).decode("ascii")
    return [win_ps, *(extra_flags or []), "-EncodedCommand", enc]


def _decode_win_bytes(blob: bytes) -> str:
    """Decode Windows PowerShell / console output (UTF-16, UTF-8, or CP932)."""
    if not blob:
        return ""
    if blob.startswith((b"\xff\xfe", b"\xfe\xff")):
        return blob.decode("utf-16", "replace")
    if b"\x00" in blob:
        try:
            return blob.decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8-sig", "utf-8", "cp932"):
        try:
            return blob.decode(enc)
        except UnicodeDecodeError:
            continue
    return blob.decode("utf-8", "replace")


def run_win_ps(ps_cmd: str, *, timeout: float = 30.0, extra_flags: list[str] | None = None) -> subprocess.CompletedProcess:
    win_ps = find_win_ps()
    if not win_ps:
        raise RuntimeError("win-ps unavailable on host")
    argv = encoded_ps_args(win_ps, ps_cmd, extra_flags=extra_flags)
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout
    )


def run_win_ps_admin(ps_cmd: str, *, timeout: float = 240.0) -> tuple[int, str]:
    """Run a PowerShell command elevated via the win-ps-admin UAC helper."""
    win_ps = find_win_ps()
    if not win_ps:
        raise RuntimeError("win-ps unavailable on host")
    admin = Path(win_ps).with_name("win-ps-admin")
    if not admin.is_file():
        raise RuntimeError("win-ps-admin UAC helper unavailable")
    import tempfile

    td = Path(tempfile.mkdtemp(prefix="hvlab-uac-", dir="/tmp"))
    script = td / "elevated.ps1"
    # Wrap so the elevated process returns a machine-readable marker.
    script.write_text(
        "$ErrorActionPreference='Continue'\n"
        "try {\n" + ps_cmd + "\n} catch { Write-Output ('__UAC_ERROR__:' + $_.Exception.Message) }\n",
        encoding="utf-8-sig",
    )
    try:
        r = subprocess.run(
            [str(admin), str(script)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
        text = _decode_win_bytes(r.stdout or b"") + "\n" + _decode_win_bytes(r.stderr or b"")
        return r.returncode, text
    finally:
        try:
            script.unlink()
            td.rmdir()
        except OSError:
            pass


def run_l0_ps(ps_cmd: str, *, timeout: float = 180.0, prefer_elevated: bool | None = None) -> tuple[int, str]:
    """Run on L0; retry elevated via UAC when Hyper-V cmdlets need admin."""
    if prefer_elevated or os.environ.get("HVLAB_L0_ELEVATED", "0") == "1":
        return run_win_ps_admin(ps_cmd, timeout=timeout)
    try:
        r = run_win_ps(ps_cmd, timeout=timeout, extra_flags=["-NoProfile", "-NonInteractive"])
        text = _decode_win_bytes(r.stdout or b"") + "\n" + _decode_win_bytes(r.stderr or b"")
        low = text.lower()
        needs_admin = (
            r.returncode != 0
            or "virtualizationexception" in low
            or "access is denied" in low
            or "0x80041003" in low
            or "__uac_error__" in low
        )
        if not needs_admin:
            return r.returncode, text
    except Exception:
        text = ""
    return run_win_ps_admin(ps_cmd, timeout=timeout)


def run_cdb_analyze(
    dump_path: Path | str,
    *,
    symbol_path: str | None = None,
    commands: str = "!analyze -v; lm; ~*k; q",
    timeout: float = 120.0,
) -> tuple[bool, str]:
    win_ps = find_win_ps()
    cdb = find_windbg_tool("cdb.exe")
    if not win_ps or not cdb:
        return False, "cdb.exe or win-ps unavailable on host"
    win_dump = to_windows_path(dump_path)
    sym = symbol_path or config.symbol_path()
    ps_cmd = (
        f"& {_ps_quote(cdb)} -z {_ps_quote(win_dump)} "
        f"-y {_ps_quote(sym)} -c {_ps_quote(commands)} 2>&1"
    )
    try:
        r = subprocess.run(
            encoded_ps_args(win_ps, ps_cmd, extra_flags=["-NonInteractive"]),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"cdb timed out after {timeout}s"
    except Exception as e:
        return False, f"cdb launch failed: {e}"
    out = (
        (r.stdout or b"").decode("utf-8", "replace")
        + "\n"
        + (r.stderr or b"").decode("utf-8", "replace")
    )[-65536:]
    ok = r.returncode == 0 and ("Call Site" in out or "FAULTING_" in out or "start" in out or "module name" in out)
    return ok or r.returncode == 0, out


def probe_kdnet(
    *,
    port: int | None = None,
    key: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    default_port, default_key = config.kdnet_settings()
    kd_port = int(port if port is not None else default_port)
    kd_key = str(key if key is not None else default_key)
    win_ps = find_win_ps()
    kd = find_windbg_tool("kd.exe")
    connect_cmd = (
        f'& "{kd or "kd.exe"}" -k net:port={kd_port},key={kd_key} '
        f'-y "{config.symbol_path()}"'
    )
    if not win_ps or not kd:
        return {
            "ok": False,
            "connected": False,
            "port": kd_port,
            "error": "kd.exe or win-ps unavailable",
            "connect_cmd": connect_cmd,
        }
    wait_ms = max(3000, int(timeout * 1000))
    ps_cmd = (
        f"$log = [System.IO.Path]::GetTempFileName(); "
        f"try {{ "
        f"$argStr = '-k net:port={kd_port},key={kd_key} -y \"' + {_ps_quote(config.symbol_path())} + '\" -logo \"' + $log + '\"'; "
        f"$p = Start-Process -FilePath {_ps_quote(kd)} -ArgumentList $argStr -NoNewWindow -PassThru; "
        f"Start-Sleep -Milliseconds {wait_ms}; "
        f"if (-not $p.HasExited) {{ $p.Kill() }}; "
        f"if (Test-Path $log) {{ Get-Content $log -Raw }} "
        f"}} finally {{ Remove-Item $log -ErrorAction SilentlyContinue }}"
    )
    try:
        r = subprocess.run(
            encoded_ps_args(win_ps, ps_cmd, extra_flags=["-NonInteractive"]),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout + 20.0,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "connected": False,
            "port": kd_port,
            "error": f"kdnet probe timed out after {timeout}s",
            "connect_cmd": connect_cmd,
        }
    except Exception as e:
        return {
            "ok": False,
            "connected": False,
            "port": kd_port,
            "error": str(e),
            "connect_cmd": connect_cmd,
        }
    text = (r.stdout or b"").decode("utf-8", "replace")
    m = _CONNECTED_RE.search(text)
    if m:
        return {
            "ok": True,
            "connected": True,
            "target_ip": m.group(1),
            "port": int(m.group(2)),
            "local_ip": m.group(3),
            "connect_cmd": connect_cmd,
        }
    err_hint = "target did not connect within probe window"
    if "access is denied" in text.lower() or "0n5" in text.lower():
        err_hint = "access denied opening KDNET socket"
    return {
        "ok": False,
        "connected": False,
        "port": kd_port,
        "error": err_hint,
        "excerpt": text[-400:].strip(),
        "connect_cmd": connect_cmd,
    }


def lab_root_windows() -> str:
    return os.environ.get("HVLAB_LAB_ROOT") or r"C:\HyperV-Lab"


def _win_to_wsl_path(win_path: str) -> Path:
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", win_path)
    if m:
        drive = m.group(1).lower()
        rest = m.group(2).replace("\\", "/")
        return Path(f"/mnt/{drive}/{rest}")
    return Path(win_path)


def capture_lab_screen(
    vm_name: str = "HVLab-L1",
    out_dir: Path | None = None,
    timeout: float = 45.0,
) -> dict[str, Any]:
    """Capture a Hyper-V VM thumbnail screenshot via L0 Get-LabScreen.ps1."""
    from .util import ensure_dir, file_sha256

    if vm_name not in ("HVLab-L1", "HVLab-L2"):
        return {
            "ok": False,
            "vm_name": vm_name,
            "error": f"unsupported vm_name {vm_name!r}; expected HVLab-L1 or HVLab-L2",
        }
    win_ps = find_win_ps()
    if not win_ps:
        return {
            "ok": False,
            "vm_name": vm_name,
            "error": "win-ps unavailable on host",
        }
    lab_root = lab_root_windows().rstrip("\\/")
    script_win = f"{lab_root}\\work\\Get-LabScreen.ps1"
    png_win = f"{lab_root}\\work\\{vm_name}-screen.png"
    ps_cmd = (
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        f"& {_ps_quote(script_win)} -Name {_ps_quote(vm_name)} 2>&1"
    )
    try:
        r = subprocess.run(
            encoded_ps_args(win_ps, ps_cmd, extra_flags=["-NoProfile", "-NonInteractive"]),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "vm_name": vm_name,
            "error": f"Get-LabScreen.ps1 timed out after {timeout}s",
        }
    except Exception as e:
        return {
            "ok": False,
            "vm_name": vm_name,
            "error": f"Get-LabScreen.ps1 launch failed: {e}",
        }
    if r.returncode != 0:
        err = ((r.stderr or b"") + (r.stdout or b"")).decode("utf-8", "replace").strip()
        low = err.lower()
        if "runasadministrator" in low or "administrator" in low or "管理者" in err:
            return {
                "ok": False,
                "vm_name": vm_name,
                "error_kind": "elevation_required",
                "retryable": False,
                "error": f"capturing {vm_name} screen from L0 requires elevated PowerShell",
                "next_action": "use vm_name='HVLab-L2', 'HVLab-L2-vTPM', or 'HVLab-L2-Win' (captured via L1 with no UAC), or run Get-LabScreen.ps1 elevated on L0",
            }
        return {
            "ok": False,
            "vm_name": vm_name,
            "error": err[-400:] or f"Get-LabScreen.ps1 exited with rc={r.returncode}",
        }
    wsl_png = _win_to_wsl_path(png_win)
    res: dict[str, Any] = {
        "ok": True,
        "vm_name": vm_name,
        "remote_path": png_win,
    }
    if wsl_png.exists():
        res["size"] = wsl_png.stat().st_size
        res["sha256"] = file_sha256(wsl_png)
        if out_dir is not None:
            ensure_dir(out_dir)
            dest = Path(out_dir) / wsl_png.name
            shutil.copy2(wsl_png, dest)
            res["local_path"] = str(dest)
        else:
            res["local_path"] = str(wsl_png)
    return res



# ---------------------------------------------------------------------------
# L0 Hyper-V checkpoint helpers (Phase B-3: pre-verifier rollback safety)
# ---------------------------------------------------------------------------
def _parse_last_json(text: str) -> dict[str, Any]:
    for line in reversed((text or "").replace("\ufeff", "").splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    return {}


def l0_vm_checkpoint(
    action: str,
    vm_name: str = "HVLab-L1",
    name: str = "hvlab-pre-verifier",
    *,
    timeout: float = 180.0,
) -> dict[str, Any]:
    """Create/restore a standard Hyper-V checkpoint on L0 via win-ps.

    The L1 VM itself lives on L0 (nested Hyper-V), so when driver verifier
    settings cause an L1 boot loop the only recovery path is this L0
    checkpoint restore.
    """
    if action not in ("save", "restore"):
        return {"ok": False, "error": f"unsupported checkpoint action: {action}"}
    q_vm = _ps_quote(vm_name)
    q_name = _ps_quote(name)
    if action == "save":
        script = (
            "$ErrorActionPreference='Stop'; "
            f"$vm = Get-VM -Name {q_vm}; "
            "if ([string]$vm.CheckpointType -ne 'Standard') { "
            f"Set-VM -Name {q_vm} -CheckpointType Standard }} "
            "$start=Get-Date; $stale=$false; "
            f"$cp = Get-VMCheckpoint -VMName {q_vm} -Name {q_name} -ErrorAction SilentlyContinue; "
            "if ($cp) { "
            f"Remove-VMCheckpoint -VMName {q_vm} -Name {q_name} -Confirm:$false -ErrorAction SilentlyContinue; "
            "$rmDeadline=(Get-Date).AddSeconds(60); do { "
            f"$cp = Get-VMCheckpoint -VMName {q_vm} -Name {q_name} -ErrorAction SilentlyContinue; "
            "if ($cp) { Start-Sleep -Seconds 1 } } while ($cp -and (Get-Date) -lt $rmDeadline) }; "
            "if ($cp) { $stale = $true } else { "
            # Always create a FRESH snapshot; never reuse a stale pre-verifier point.
            f"Checkpoint-VM -Name {q_vm} -SnapshotName {q_name}; "
            "$deadline=(Get-Date).AddSeconds(90); do { "
            f"$cp = Get-VMCheckpoint -VMName {q_vm} -Name {q_name} -ErrorAction SilentlyContinue; "
            "if (-not $cp) { Start-Sleep -Seconds 2 } "
            "} while (-not $cp -and (Get-Date) -lt $deadline) }; "
            f"[pscustomobject]@{{ok=([bool]$cp -and -not $stale -and $cp.CreationTime -ge $start.AddSeconds(-2)); action='save'; vm_name={q_vm}; name={q_name}; stale=$stale; ts=(Get-Date).ToUniversalTime().ToString('o')}} | ConvertTo-Json -Compress"
        )
    else:
        script = (
            "$ErrorActionPreference='Stop'; "
            f"$vm = Get-VM -Name {q_vm} -ErrorAction SilentlyContinue; "
            "if ($vm -and [string]$vm.State -ne 'Off') { "
            f"Stop-VM -Name {q_vm} -TurnOff -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }} "
            f"Restore-VMCheckpoint -VMName {q_vm} -Name {q_name} -Confirm:$false; "
            f"Start-VM -Name {q_vm} -ErrorAction SilentlyContinue; "
            "$deadline=(Get-Date).AddSeconds(120); do { Start-Sleep -Seconds 2; "
            f"$vm = Get-VM -Name {q_vm} -ErrorAction SilentlyContinue "
            "} while ((!$vm -or [string]$vm.State -ne 'Running') -and (Get-Date) -lt $deadline); "
            f"[pscustomobject]@{{ok=([bool]$vm -and [string]$vm.State -eq 'Running'); action='restore'; vm_name={q_vm}; name={q_name}; state=if($vm){{[string]$vm.State}}else{{''}}; ts=(Get-Date).ToUniversalTime().ToString('o')}} | ConvertTo-Json -Compress"
        )
    try:
        rc, text = run_l0_ps(script, timeout=timeout)
    except Exception as exc:
        return {"ok": False, "action": action, "vm_name": vm_name, "name": name, "error": str(exc)}
    if "__UAC_ERROR__" in text:
        return {"ok": False, "action": action, "vm_name": vm_name, "name": name,
                "error": text[text.find("__UAC_ERROR__"):][:400]}
    parsed = _parse_last_json(text)
    if not parsed:
        return {
            "ok": False,
            "action": action,
            "vm_name": vm_name,
            "name": name,
            "error": text.strip()[-400:] or f"win-ps exited rc={rc}",
        }
    return parsed


def l0_create_pre_verifier_checkpoint(
    vm_name: str = "HVLab-L1", name: str = "hvlab-pre-verifier"
) -> dict[str, Any]:
    return l0_vm_checkpoint("save", vm_name, name)


def l0_restore_checkpoint(
    vm_name: str = "HVLab-L1", name: str = "hvlab-pre-verifier"
) -> dict[str, Any]:
    return l0_vm_checkpoint("restore", vm_name, name)


def l0_restart_l1_vm(vm_name: str = "HVLab-L1", *, timeout: float = 180.0) -> dict[str, Any]:
    """Stage 4 escalation: reboot the L1 host VM from L0 (nested Hyper-V)."""
    q = _ps_quote(vm_name)
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$vm = Get-VM -Name {q} -ErrorAction SilentlyContinue; "
        "if ($vm -and [string]$vm.State -ne 'Off') { "
        f"Stop-VM -Name {q} -TurnOff -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }} "
        f"Start-VM -Name {q}; "
        "$deadline=(Get-Date).AddSeconds(150); do { Start-Sleep -Seconds 2; "
        f"$vm = Get-VM -Name {q} -ErrorAction SilentlyContinue "
        "} while ((!$vm -or [string]$vm.State -ne 'Running') -and (Get-Date) -lt $deadline); "
        f"[pscustomobject]@{{ok=([bool]$vm -and [string]$vm.State -eq 'Running'); action='l1_reboot'; vm_name={q}; state=if($vm){{[string]$vm.State}}else{{''}}; ts=(Get-Date).ToUniversalTime().ToString('o')}} | ConvertTo-Json -Compress"
    )
    try:
        rc, text = run_l0_ps(script, timeout=timeout)
    except Exception as exc:
        return {"ok": False, "action": "l1_reboot", "vm_name": vm_name, "error": str(exc)}
    parsed = _parse_last_json(text)
    if not parsed:
        return {"ok": False, "action": "l1_reboot", "vm_name": vm_name,
                "error": text.strip()[-400:] or f"win-ps rc={rc}"}
    return parsed


# ---------------------------------------------------------------------------
# D-3: non-blocking CDB analysis (L0 default; L1 local opt-in)
# ---------------------------------------------------------------------------
_ANALYSIS_QUEUE: "_queue.Queue[tuple[str, Path | str, dict[str, Any]]]" = _queue.Queue()
_ANALYSIS_RESULTS: dict[str, dict[str, Any]] = {}
_ANALYSIS_LOCK = _threading.Lock()
_ANALYSIS_STARTED = False


def _analysis_worker() -> None:
    while True:
        task_id, dump_path, opts = _ANALYSIS_QUEUE.get()
        try:
            res = analyze_dump(dump_path, location=str(opts.get("location") or "l0"),
                               backend=opts.get("backend"), symbol_path=opts.get("symbol_path"))
            res["task_id"] = task_id
        except Exception as exc:
            res = {"ok": False, "task_id": task_id, "error": f"{type(exc).__name__}: {exc}"}
        with _ANALYSIS_LOCK:
            _ANALYSIS_RESULTS[task_id] = res
            # Bound the daemon-lifetime result map to the newest 256 entries.
            while len(_ANALYSIS_RESULTS) > 256:
                oldest = next(iter(_ANALYSIS_RESULTS))
                if oldest == task_id:
                    break
                _ANALYSIS_RESULTS.pop(oldest, None)
        _ANALYSIS_QUEUE.task_done()


def _ensure_analysis_worker() -> None:
    global _ANALYSIS_STARTED
    with _ANALYSIS_LOCK:
        if not _ANALYSIS_STARTED:
            t = _threading.Thread(target=_analysis_worker, name="hvlab-cdb-analysis", daemon=True)
            t.start()
            _ANALYSIS_STARTED = True


def analyze_dump_async(
    dump_path: Path | str,
    *,
    symbol_path: str | None = None,
    location: str = "l0",
    backend: Any = None,
) -> str:
    """Queue a dump analysis without blocking the fuzz loop; returns task_id."""
    _ensure_analysis_worker()
    task_id = "cdb-" + _uuid.uuid4().hex[:12]
    _ANALYSIS_QUEUE.put((task_id, dump_path, {
        "symbol_path": symbol_path, "location": location, "backend": backend,
    }))
    return task_id


def analysis_result(task_id: str) -> dict[str, Any] | None:
    with _ANALYSIS_LOCK:
        return _ANALYSIS_RESULTS.get(task_id)


def wait_analysis(task_id: str, timeout: float = 30.0) -> dict[str, Any] | None:
    import time as _time

    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        res = analysis_result(task_id)
        if res is not None:
            return res
        _time.sleep(0.1)
    return None


def pending_analysis() -> int:
    return int(_ANALYSIS_QUEUE.unfinished_tasks)


def analyze_dump(
    dump_path: Path | str,
    *,
    location: str = "l0",
    backend: Any = None,
    symbol_path: str | None = None,
) -> dict[str, Any]:
    """Analyze on L0 (win-ps cdb.exe) or L1 local cdb (summary-only transfer)."""
    loc = str(location or "l0").strip().lower()
    if loc == "l1":
        if backend is None or not hasattr(backend, "run_cdb_on_l1"):
            return {"ok": False, "location": "l1", "error": "L1 cdb backend unavailable"}
        return backend.run_cdb_on_l1(dump_path, symbol_path=symbol_path)
    ok, out = run_cdb_analyze(dump_path, symbol_path=symbol_path)
    return {"ok": bool(ok), "location": "l0", "text": out, "excerpt": out[-8192:]}
