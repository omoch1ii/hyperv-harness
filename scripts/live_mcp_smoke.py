#!/usr/bin/env python3
"""Thorough live acceptance suite for hvlab-mcp against the configured Hyper-V lab (HVLAB_LAB_ROOT).

Tests stdio & Streamable HTTP transports, all 5 probe targets (l2, l2-vtpm,
l2-win, container:nanoserver, container:servercore), pthread c_exec, benign
c_kmod (l2 load/settle/dmesg/unload + l2-vtpm SecureBoot MOK rejection),
separated stdout/stderr on Windows, concurrent HTTP multi-guest calls sharing
one L1PsSession, L2<->L2 private network reachability, artifact grep/offset,
diagnostics (kd_status, kd_probe, ttd_status, containers_smoke, screen, collect),
env actions (checkpoint_list, mode_status, sensitivity-status, prune dry-run),
short live campaign (vtpm-live-01), and hv_triage.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hyperv_harness import mcp_server  # noqa: E402
from hyperv_harness.util import iso, now_utc  # noqa: E402


BENIGN_KMOD_C = r"""
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("hvlab-mcp benign smoke module");

static int __init hvsmoke_init(void) {
    pr_info("HVLAB_MCP_KMOD_INIT_OK\n");
    return 0;
}

static void __exit hvsmoke_exit(void) {
    pr_info("HVLAB_MCP_KMOD_EXIT_OK\n");
}

module_init(hvsmoke_init);
module_exit(hvsmoke_exit);
"""

PTHREAD_C = r"""
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static void *worker(void *arg) {
    int id = *(int *)arg;
    return (void *)(long)(id * 10 + 7);
}

int main(void) {
    pthread_t th[2];
    int ids[2] = {1, 2};
    void *ret[2] = {0, 0};
    if (pthread_create(&th[0], NULL, worker, &ids[0]) != 0) return 1;
    if (pthread_create(&th[1], NULL, worker, &ids[1]) != 0) return 2;
    pthread_join(th[0], &ret[0]);
    pthread_join(th[1], &ret[1]);
    printf("PTHREAD_SUM=%ld\n", (long)ret[0] + (long)ret[1]);
    return 0;
}
"""


def _http_post(url: str, payload: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=240) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def main() -> int:
    os.environ["HVLAB_BACKEND"] = "ssh"
    results: list[dict[str, Any]] = []
    t_suite = time.monotonic()

    def record(name: str, ok: bool, elapsed_ms: int, detail: Any) -> None:
        item = {"name": name, "ok": bool(ok), "elapsed_ms": elapsed_ms, "detail": detail}
        results.append(item)
        flag = "PASS" if ok else "FAIL"
        summary = json.dumps(detail, ensure_ascii=False)[:220]
        print(f"[{flag}] {name} ({elapsed_ms}ms) -> {summary}", flush=True)

    # 1. Live stdio check
    t0 = time.monotonic()
    stdio_msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hv_get_lab_state", "arguments": {"include_preflight_guest": "l2"}}},
    ]
    proc = subprocess.run(
        [str(ROOT / "bin" / "hvlab-mcp"), "--transport", "stdio"],
        input="\n".join(json.dumps(m) for m in stdio_msgs) + "\n",
        text=True,
        capture_output=True,
        env=os.environ.copy(),
        timeout=90,
    )
    ms = int((time.monotonic() - t0) * 1000)
    try:
        lines = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        lab = json.loads(lines[2]["result"]["content"][0]["text"])
        ok = proc.returncode == 0 and len(lines) == 3 and len(lines[1]["result"]["tools"]) == 10 and lab.get("ok") is True
        record("stdio_init_and_lab_state_l2", ok, ms, {"rc": proc.returncode, "build": (lab.get("host") or {}).get("build"), "pf_ok": (lab.get("preflight") or {}).get("ok")})
    except Exception as exc:
        record("stdio_init_and_lab_state_l2", False, ms, {"error": str(exc), "stderr": proc.stderr[-300:]})

    # 2. Live Streamable HTTP server
    token = secrets.token_hex(16)
    pool = mcp_server.SessionPool(idle_ttl_s=300.0)
    service = mcp_server.ToolService(pool)
    dispatcher = mcp_server.McpDispatcher(service)
    srv = mcp_server.create_http_server(dispatcher, host="127.0.0.1", port=0, mcp_path="/mcp", token=token)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    url = f"{base}/mcp"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    try:
        # Auth & session handshake
        t0 = time.monotonic()
        c401, _, _ = _http_post(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {})
        c200, hdrs, body = _http_post(
            url,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"Authorization": f"Bearer {token}"},
        )
        sid = hdrs.get("Mcp-Session-Id") or ""
        auth_hdr = {"Authorization": f"Bearer {token}", "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
        c202, _, _ = _http_post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, auth_hdr)
        record("http_auth_and_session", c401 == 401 and c200 == 200 and c202 == 202 and bool(sid), int((time.monotonic() - t0) * 1000), {"c401": c401, "c200": c200, "c202": c202})

        def call(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool, int]:
            st = time.monotonic()
            code, _, raw = _http_post(
                url,
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
                auth_hdr,
            )
            elapsed = int((time.monotonic() - st) * 1000)
            if code != 200:
                return {"ok": False, "http_code": code, "raw": raw.decode("utf-8", "replace")[:300]}, True, elapsed
            obj = json.loads(raw)
            res = obj["result"]
            return json.loads(res["content"][0]["text"]), bool(res["isError"]), elapsed

        # Preflight all 3 L2 guests
        for g in ("l2", "l2-vtpm", "l2-win"):
            out, is_err, ms = call("hv_get_lab_state", {"include_preflight_guest": g, "include_jobs": False})
            record(f"lab_state_preflight_{g}", (not is_err) and bool(out.get("ok")), ms, {"pf": out.get("preflight"), "pool": out.get("session_pool")})

        # L2 Ubuntu probes
        out, is_err, ms = call("hv_run_probe", {"target": "l2", "kind": "cmd", "argv": ["uname", "-r"]})
        record("probe_l2_cmd", (not is_err) and bool(out.get("stdout_tail", "").strip()), ms, out)

        out, is_err, ms = call("hv_run_probe", {"target": "l2", "kind": "script", "lang": "py", "code": "import sys; print('PY_OUT'); print('PY_ERR', file=sys.stderr)"})
        record("probe_l2_script_py_streams", (not is_err) and "PY_OUT" in out.get("stdout_tail", "") and "PY_ERR" in out.get("stderr_tail", ""), ms, {"stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        out, is_err, ms = call("hv_run_probe", {"target": "l2", "kind": "c_exec", "code": PTHREAD_C, "cflags": ["-pthread"]})
        pthread_aid = out.get("artifact_id")
        record("probe_l2_c_exec_pthread", (not is_err) and "PTHREAD_SUM=44" in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "compiled_on": out.get("compiled_on"), "stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        out, is_err, ms = call("hv_run_probe", {"target": "l2", "kind": "c_kmod", "code": BENIGN_KMOD_C, "settle_ms": 150})
        kmod_aid = out.get("artifact_id")
        dm_tail = out.get("dmesg_tail", "")
        kmod_ok = (not is_err) and out.get("status") == "ok" and "HVLAB_MCP_KMOD_INIT_OK" in dm_tail and "HVLAB_MCP_KMOD_EXIT_OK" in dm_tail
        record("probe_l2_c_kmod_settle_dmesg", kmod_ok, ms, {"status": out.get("status"), "error_kind": out.get("error_kind"), "dmesg": dm_tail, "stderr": out.get("stderr_tail")})

        # Check artifact grep/offset on real kmod dmesg
        if kmod_aid:
            ga, is_err, ms = call("hv_get_artifact", {"artifact_id": kmod_aid, "stream": "dmesg", "grep": "HVLAB_MCP_KMOD"})
            ga_c = ga.get("content", "")
            record("artifact_grep_dmesg", (not is_err) and "HVLAB_MCP_KMOD_INIT_OK" in ga_c and "HVLAB_MCP_KMOD_EXIT_OK" in ga_c, ms, ga)

        # Check artifact grep/offset on real pthread probe stdout
        if pthread_aid:
            ga, is_err, ms = call("hv_get_artifact", {"artifact_id": pthread_aid, "stream": "stdout", "grep": "PTHREAD_SUM"})
            record("artifact_grep_stdout", (not is_err) and "PTHREAD_SUM=44" in ga.get("content", ""), ms, ga)

        # L2-vTPM probes
        out, is_err, ms = call("hv_run_probe", {"target": "l2-vtpm", "kind": "cmd", "argv": ["ls", "-la", "/dev/tpm0"]})
        record("probe_l2_vtpm_tpm0", (not is_err) and "/dev/tpm0" in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail")})

        vtpm_ip = os.environ.get("HVLAB_VTPM_IP", "198.51.100.11")
        out, is_err, ms = call("hv_run_probe", {"target": "l2-vtpm", "kind": "script", "lang": "py", "code": "import subprocess; print(subprocess.check_output(['ip','-4','addr','show']).decode())"})
        record("probe_l2_vtpm_private_ip", (not is_err) and vtpm_ip in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "has_private_ip": vtpm_ip in out.get("stdout_tail", "")})

        out, is_err, ms = call("hv_run_probe", {"target": "l2-vtpm", "kind": "c_kmod", "code": BENIGN_KMOD_C})
        vtpm_kmod_ok = is_err and out.get("status") in ("mok_signature_required", "toolchain_missing")
        record("probe_l2_vtpm_kmod_status", vtpm_kmod_ok, ms, {"status": out.get("status"), "error_kind": out.get("error_kind"), "stderr": out.get("stderr_tail")})

        # L2-Win probes
        out, is_err, ms = call("hv_run_probe", {"target": "l2-win", "kind": "cmd", "argv": ["hostname.exe"]})
        record("probe_l2_win_cmd", (not is_err) and bool(out.get("stdout_tail", "").strip()), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        out, is_err, ms = call("hv_run_probe", {"target": "l2-win", "kind": "script", "lang": "ps1", "code": "[Console]::Out.WriteLine('WIN_STDOUT_OK'); [Console]::Error.WriteLine('WIN_STDERR_OK')"})
        record("probe_l2_win_ps1_stream_sep", (not is_err) and "WIN_STDOUT_OK" in out.get("stdout_tail", "") and "WIN_STDERR_OK" in out.get("stderr_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        out, is_err, ms = call("hv_run_probe", {"target": "l2-win", "kind": "script", "lang": "cmd", "code": "@echo off\r\nver"})
        record("probe_l2_win_cmd_script", (not is_err) and "Windows" in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail")})

        win_ip = os.environ.get("HVLAB_WIN_IP", "198.51.100.12")
        out, is_err, ms = call("hv_run_probe", {"target": "l2-win", "kind": "script", "lang": "ps1", "code": "(Get-NetIPAddress -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress) -join ','"})
        record("probe_l2_win_private_ip", (not is_err) and win_ip in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail")})

        # L2-vTPM -> L2-Win private network check (ICMP ping; TCP 22 is intentionally firewalled to L0)
        out, is_err, ms = call(
            "hv_run_probe",
            {"target": "l2-vtpm", "kind": "cmd", "argv": ["ping", "-c", "1", "-W", "2", win_ip]},
        )
        record("l2_to_l2_private_net_vtpm_to_win", (not is_err) and "1 received" in out.get("stdout_tail", ""), ms, {"stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        # Containers probes
        out, is_err, ms = call("hv_run_probe", {"target": "container:nanoserver", "kind": "cmd", "argv": ["cmd", "/c", "ver"]})
        record("probe_container_nanoserver_cmd", (not is_err) and "Windows" in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        out, is_err, ms = call("hv_run_probe", {"target": "container:nanoserver", "kind": "script", "code": "@echo off\r\necho NANO_SCRIPT_OK"})
        record("probe_container_nanoserver_default_script", (not is_err) and "NANO_SCRIPT_OK" in out.get("stdout_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail")})

        out, is_err, ms = call("hv_run_probe", {"target": "container:nanoserver", "kind": "script", "lang": "ps1", "code": "Write-Output nope"})
        record("probe_container_nanoserver_reject_ps1", is_err and out.get("error_kind") == "invalid_input", ms, out)

        out, is_err, ms = call("hv_run_probe", {"target": "container:servercore", "kind": "script", "lang": "ps1", "code": "[Console]::Out.WriteLine('SC_OUT:' + [Environment]::OSVersion.VersionString); [Console]::Error.WriteLine('SC_ERR_OK')"})
        record("probe_container_servercore_ps1_streams", (not is_err) and "SC_OUT:" in out.get("stdout_tail", "") and "SC_ERR_OK" in out.get("stderr_tail", ""), ms, {"status": out.get("status"), "stdout": out.get("stdout_tail"), "stderr": out.get("stderr_tail")})

        # Concurrent HTTP stress test sharing one L1PsSession
        t0 = time.monotonic()
        def run_concurrent(item: tuple[str, str, dict[str, Any]]) -> tuple[str, bool, int, dict[str, Any]]:
            label, tname, targs = item
            o, ie, ems = call(tname, targs)
            return label, (not ie) and bool(o.get("ok")), ems, {"status": o.get("status"), "pool": o.get("session_pool")}

        tasks = [
            ("c_l2", "hv_run_probe", {"target": "l2", "kind": "cmd", "argv": ["uname", "-n"]}),
            ("c_vtpm", "hv_run_probe", {"target": "l2-vtpm", "kind": "cmd", "argv": ["uname", "-n"]}),
            ("c_win", "hv_run_probe", {"target": "l2-win", "kind": "cmd", "argv": ["hostname.exe"]}),
            ("c_state", "hv_get_lab_state", {"include_jobs": False}),
        ]
        with ThreadPoolExecutor(max_workers=4) as ex:
            c_res = list(ex.map(run_concurrent, tasks))
        c_ms = int((time.monotonic() - t0) * 1000)
        record("concurrent_4way_shared_l1_session", all(r[1] for r in c_res), c_ms, [{"label": r[0], "ok": r[1], "ms": r[2]} for r in c_res])

        # Diagnostics
        for kind, extra in (
            ("kd_status", {}),
            ("kd_probe", {"timeout_s": 8}),
            ("ttd_status", {}),
            ("containers_smoke", {"image": "nanoserver"}),
            ("collect", {}),
        ):
            out, is_err, ms = call("hv_capture_diag", {"kind": kind, **extra})
            record(f"diag_{kind}", (not is_err) and bool(out.get("ok")), ms, out)

        for vm in ("HVLab-L2", "HVLab-L2-vTPM", "HVLab-L2-Win"):
            out, is_err, ms = call("hv_capture_diag", {"kind": "screen", "vm_name": vm})
            p = Path(out.get("local_path") or "")
            png_ok = (not is_err) and p.is_file() and p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
            record(f"diag_screen_{vm}", png_ok, ms, out)

        out, is_err, ms = call("hv_capture_diag", {"kind": "screen", "vm_name": "HVLab-L1"})
        record("diag_screen_HVLab-L1_or_elev_guard", ((not is_err) and bool(out.get("ok"))) or (is_err and out.get("error_kind") == "elevation_required"), ms, out)

        # Env actions (read-only / dry-run)
        for action, extra in (
            ("checkpoint_list", {"guest": "l2"}),
            ("mode_status", {}),
            ("ensure", {"name": "sensitivity-status"}),
            ("prune", {"keep_probes": 5, "dry_run": True}),
        ):
            out, is_err, ms = call("hv_set_env", {"action": action, **extra})
            record(f"env_{action}", (not is_err) and bool(out.get("ok")), ms, out)

        # Short live campaign + triage
        out, is_err, ms = call(
            "hv_run_campaign",
            {
                "yaml": str(ROOT / "examples" / "vtpm-live-01.yaml"),
                "overrides": {"cases": 5, "batch": 5, "storage": "compact", "guest": "l2-vtpm"},
                "sync_wait_s": 60,
            },
        )
        record("live_campaign_vtpm_5", (not is_err) and out.get("state") in ("done", "budget_stop"), ms, out)

        if kmod_aid:
            out, is_err, ms = call("hv_triage", {"artifact_id": kmod_aid, "run_cdb": False})
            record("triage_probe_artifact", (not is_err) and bool(out.get("ok")), ms, out)

        # Final clean pool stats check
        st = pool.stats()
        record("shared_l1_pool_singleton", st.get("shared_l1_sessions", 0) <= 1, 0, st)

    finally:
        srv.shutdown()
        srv.server_close()
        pool.close_all()

    passed = sum(1 for r in results if r["ok"])
    failed = sum(1 for r in results if not r["ok"])
    report = {
        "ts": iso(now_utc()),
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "wall_ms": int((time.monotonic() - t_suite) * 1000),
        "checks": results,
    }
    out_path = ROOT / "docs" / "mcp-live-acceptance-2026-12-30.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nSUMMARY: {passed}/{len(results)} passed, {failed} failed, wall={report['wall_ms']}ms -> {out_path}", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
