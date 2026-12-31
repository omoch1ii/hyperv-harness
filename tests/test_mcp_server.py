from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hyperv_harness import db, mcp_server, probe, runner  # noqa: E402
from hyperv_harness.backend import PROBE_TARGETS, SSHBackend  # noqa: E402


EXPECTED_TOOLS = {
    "hv_get_lab_state",
    "hv_get_jobs",
    "hv_get_artifact",
    "hv_run_probe",
    "hv_run_campaign",
    "hv_wait_job",
    "hv_triage",
    "hv_capture_diag",
    "hv_set_env",
    "hv_export_repro",
    "hv_session_open",
    "hv_session_step",
    "hv_session_close",
}


class McpBaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hvlab-mcp-test-")
        self.home = Path(self._tmp.name)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HVLAB_HARNESS_HOME": str(self.home),
                "HVLAB_BACKEND": "sim",
                "HVLAB_SIM_SENSITIVITY": "both",
            },
            clear=False,
        )
        self._env_patch.start()
        self.pool = mcp_server.SessionPool(idle_ttl_s=60.0)
        self.service = mcp_server.ToolService(self.pool)
        self.dispatcher = mcp_server.McpDispatcher(self.service)

    def tearDown(self) -> None:
        self.pool.close_all()
        self._env_patch.stop()
        self._tmp.cleanup()

    def _rpc(self, method: str, params: dict | None = None, req_id: int = 1) -> dict:
        msg: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        resp = self.dispatcher.handle(msg)
        self.assertIsNotNone(resp)
        assert resp is not None
        return resp

    def _call_tool(self, name: str, arguments: dict | None = None) -> tuple[dict, bool]:
        resp = self._rpc("tools/call", {"name": name, "arguments": arguments or {}})
        self.assertIn("result", resp)
        res = resp["result"]
        text = res["content"][0]["text"]
        return json.loads(text), bool(res["isError"])


class TestStdioTransport(unittest.TestCase):
    def test_stdio_subprocess_roundtrip_and_stdout_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-mcp-stdio-") as td:
            env = {
                **os.environ,
                "HVLAB_HARNESS_HOME": td,
                "HVLAB_BACKEND": "sim",
                "HVLAB_SIM_SENSITIVITY": "both",
            }
            msgs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "hv_get_lab_state", "arguments": {}}},
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "hv_run_probe",
                        "arguments": {"target": "l2", "kind": "cmd", "argv": ["uname", "-a"]},
                    },
                },
            ]
            stdin_data = "\n".join(json.dumps(m) for m in msgs) + "\n"
            proc = subprocess.run(
                [str(ROOT / "bin" / "hvlab-mcp"), "--transport", "stdio"],
                input=stdin_data,
                text=True,
                capture_output=True,
                env=env,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            # Notification produces no response -> 5 responses expected.
            self.assertEqual(len(lines), 5)
            parsed = [json.loads(ln) for ln in lines]
            self.assertEqual(parsed[0]["result"]["protocolVersion"], "2025-11-25")
            self.assertEqual(parsed[0]["result"]["serverInfo"]["name"], "hvlab-mcp")
            self.assertEqual(parsed[1]["result"], {})
            tool_names = {t["name"] for t in parsed[2]["result"]["tools"]}
            self.assertEqual(tool_names, EXPECTED_TOOLS)
            for t in parsed[2]["result"]["tools"]:
                self.assertIn("inputSchema", t)
                self.assertIn("annotations", t)
            lab = json.loads(parsed[3]["result"]["content"][0]["text"])
            self.assertTrue(lab["ok"])
            pr = json.loads(parsed[4]["result"]["content"][0]["text"])
            self.assertTrue(pr["ok"])
            self.assertEqual(pr["status"], "ok")

    def test_stray_stdout_redirected_to_stderr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-mcp-stray-") as td:
            env = {**os.environ, "HVLAB_HARNESS_HOME": td, "HVLAB_BACKEND": "sim"}
            code = (
                "import io, json, sys; "
                "from hyperv_harness import mcp_server; "
                "old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr; "
                "buf_out, buf_err = io.StringIO(), io.StringIO(); "
                "sys.stdin = io.StringIO(json.dumps({'jsonrpc':'2.0','id':1,'method':'ping'}) + '\\n'); "
                "sys.stdout = buf_out; sys.stderr = buf_err; "
                "pool = mcp_server.SessionPool(); "
                "disp = mcp_server.McpDispatcher(mcp_server.ToolService(pool)); "
                "orig = disp.handle; "
                "disp.handle = lambda m: (print('STRAY_NOISE'), orig(m))[1]; "
                "mcp_server.run_stdio(disp); "
                "sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err; "
                "assert 'STRAY_NOISE' not in buf_out.getvalue(); "
                "assert 'STRAY_NOISE' in buf_err.getvalue(); "
                "print(buf_out.getvalue().strip())"
            )
            r = subprocess.run([sys.executable, "-c", code], text=True, capture_output=True, env=env, timeout=15)
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            self.assertEqual(json.loads(r.stdout)["result"], {})


class TestStreamableHttpTransport(McpBaseTestCase):
    def _http_req(
        self,
        url: str,
        *,
        method: str = "GET",
        data: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        body = json.dumps(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(url, data=body, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), e.read()

    def test_http_session_lifecycle_and_renewal_404(self) -> None:
        srv = mcp_server.create_http_server(
            self.dispatcher, host="127.0.0.1", port=0, mcp_path="/mcp", token=None
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            code, _, body = self._http_req(f"{base}/health")
            self.assertEqual(code, 200)
            self.assertTrue(json.loads(body)["ok"])

            code, hdrs, body = self._http_req(
                f"{base}/mcp",
                method="POST",
                data={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            )
            self.assertEqual(code, 200)
            sid = hdrs.get("Mcp-Session-Id")
            self.assertTrue(sid)
            assert sid is not None

            code, _, body = self._http_req(
                f"{base}/mcp",
                method="POST",
                data={"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers={"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"},
            )
            self.assertEqual(code, 202)
            self.assertEqual(body, b"")

            code, _, body = self._http_req(
                f"{base}/mcp",
                method="POST",
                data={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                headers={"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(json.loads(body)["result"]["tools"]), 13)

            code, _, _ = self._http_req(
                f"{base}/mcp", method="DELETE", headers={"Mcp-Session-Id": sid}
            )
            self.assertEqual(code, 204)

            # Deleted session returns 404 (triggers ARTEX mcphttp renewal).
            code, _, _ = self._http_req(
                f"{base}/mcp",
                method="POST",
                data={"jsonrpc": "2.0", "id": 3, "method": "ping"},
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(code, 404)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_http_bearer_auth(self) -> None:
        srv = mcp_server.create_http_server(
            self.dispatcher, host="127.0.0.1", port=0, mcp_path="/mcp", token="secret-tok"
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/mcp"
            payload = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            code, _, _ = self._http_req(url, method="POST", data=payload)
            self.assertEqual(code, 401)
            code, _, _ = self._http_req(
                url, method="POST", data=payload, headers={"Authorization": "Bearer wrong"}
            )
            self.assertEqual(code, 401)
            code, _, body = self._http_req(
                url, method="POST", data=payload, headers={"Authorization": "Bearer secret-tok"}
            )
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["result"], {})
        finally:
            srv.shutdown()
            srv.server_close()


class TestProbesAndArtifacts(McpBaseTestCase):
    def test_all_targets_and_kinds(self) -> None:
        for target in PROBE_TARGETS:
            out, is_err = self._call_tool(
                "hv_run_probe",
                {"target": target, "kind": "cmd", "argv": ["echo", "hi"]},
            )
            self.assertFalse(is_err, msg=out)
            self.assertTrue(out["ok"])
            self.assertEqual(out["status"], "ok")
            self.assertEqual(out["target"], target)
            pdir = Path(out["artifact_dir"])
            self.assertTrue((pdir / "probe.json").is_file())
            self.assertTrue((pdir / "stdout.log").is_file())
            self.assertTrue((pdir / "l1_events.json").is_file())

        for kind, extra in (
            ("script", {"lang": "py", "code": "print('hello')"}),
            ("c_exec", {"code": "int main(void){return 0;}"}),
            ("c_kmod", {"code": "// kmod sim"}),
        ):
            out, is_err = self._call_tool(
                "hv_run_probe", {"target": "l2", "kind": kind, **extra}
            )
            self.assertFalse(is_err, msg=out)
            self.assertEqual(out["status"], "ok")

    def test_probe_error_and_host_signal_recovery_paths(self) -> None:
        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "c_exec", "code": "__SIM_COMPILE_ERR__"},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["status"], "compile_error")
        self.assertEqual(out["error_kind"], "compile_error")
        self.assertFalse(out["retryable"])

        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "cmd", "argv": ["__SIM_TIMEOUT__"]},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["status"], "timeout")
        self.assertTrue(out["retryable"])

        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "cmd", "argv": ["__SIM_VMWP_CRASH__"], "auto_recover": True},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["status"], "vmwp_crash")
        self.assertTrue(out["recovered"])
        self.assertIn("hv_triage", out["next_action"])

        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "cmd", "argv": ["__SIM_WEDGE__"], "auto_recover": True},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["status"], "host_wedge")
        self.assertTrue(out["recovered"])

    def test_probe_upload_and_artifact_grep_offset_bounds(self) -> None:
        (self.home / "jobs").mkdir(parents=True, exist_ok=True)
        up = self.home / "jobs" / "payload.bin"
        up.write_bytes(b"PAYLOAD123")
        out, is_err = self._call_tool(
            "hv_run_probe",
            {
                "target": "l2",
                "kind": "script",
                "lang": "sh",
                "code": "echo ok",
                "upload_paths": [str(up)],
                "files": [{"name": "extra.bin", "content_b64": base64.b64encode(b"abc").decode("ascii")}],
            },
        )
        self.assertFalse(is_err)
        aid = out["artifact_id"]
        # Overwrite stdout.log with large content to verify slicing + grep + bounds.
        pdir = probe.probe_dir_for(aid)
        big = "\n".join(
            f"line {i:04d} " + ("NEEDLE_MARKER" if i == 50 else "filler_text_aaaa")
            for i in range(400)
        )
        (pdir / "stdout.log").write_text(big, encoding="utf-8")

        sum_out, is_err = self._call_tool("hv_get_artifact", {"artifact_id": aid, "stream": "summary"})
        self.assertFalse(is_err)
        self.assertEqual(sum_out["probe_id"], aid)

        grep_out, is_err = self._call_tool(
            "hv_get_artifact",
            {"artifact_id": aid, "stream": "stdout", "grep": "NEEDLE_MARKER"},
        )
        self.assertFalse(is_err)
        self.assertIn("NEEDLE_MARKER", grep_out["content"])
        self.assertFalse(grep_out["truncated"])

        page1, _ = self._call_tool(
            "hv_get_artifact",
            {"artifact_id": aid, "stream": "stdout", "offset": 0, "max_bytes": 512},
        )
        self.assertTrue(page1["truncated"])
        self.assertLessEqual(len(json.dumps(page1).encode("utf-8")), 512)
        self.assertGreater(page1["returned_bytes"], 0)

    def test_probe_staging_rejects_nonportable_file_names(self) -> None:
        for name in (".", "C:notes.txt", "C:/notes.txt"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "invalid staged file name"):
                    probe._stage_inputs([{"name": name, "content": "notes"}], None)
                with self.assertRaisesRegex(ValueError, "invalid staged file name"):
                    SSHBackend._normalize_probe_files([{"name": name, "content": "notes"}])

        with self.assertRaisesRegex(ValueError, "invalid base64"):
            SSHBackend._normalize_probe_files([{"name": "notes.txt", "content_b64": "!"}])

    def test_probe_output_bounded_to_2048(self) -> None:
        huge = "X" * 10000
        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "script", "lang": "sh", "code": huge},
        )
        self.assertFalse(is_err)
        self.assertLessEqual(len(json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8")), 2048)

    def test_checkpoint_and_lab_anomaly_guards(self) -> None:
        runner.set_lab_anomaly("test anomaly")
        out, is_err = self._call_tool(
            "hv_run_probe", {"target": "l2", "kind": "cmd", "argv": ["true"]}
        )
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "lab_anomaly")

        rec, is_err = self._call_tool("hv_set_env", {"action": "recover", "reason": "wedge"})
        self.assertFalse(is_err)
        self.assertTrue(rec["ok"])
        self.assertIsNone(runner.lab_anomaly())

        ok_out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "cmd", "argv": ["true"], "checkpoint": "ready-fuzz-20261230"},
        )
        self.assertFalse(is_err)
        self.assertTrue(ok_out["ok"])


class TestOtherToolsAndErrors(McpBaseTestCase):
    def test_get_lab_state_and_session_pool_reuse(self) -> None:
        out1, is_err = self._call_tool(
            "hv_get_lab_state", {"include_preflight_guest": "l2"}
        )
        self.assertFalse(is_err)
        self.assertTrue(out1["ok"])
        self.assertEqual(out1["session_pool"]["misses"], 1)
        out2, is_err = self._call_tool("hv_get_lab_state", {})
        self.assertFalse(is_err)
        self.assertGreaterEqual(out2["session_pool"]["hits"], 1)

        be1 = self.pool.get("l2")
        be2 = self.pool.get("l2")
        self.assertIs(be1, be2)
        self.pool.close_all()
        self.assertEqual(self.pool.stats()["cached_backends"], 0)

    def test_capture_diag_all_kinds(self) -> None:
        for kind, extra in (
            ("kd_status", {}),
            ("live_dump", {"process": "vmwp", "out_dir": str(self.home / "dumps")}),
            ("ttd_status", {}),
            ("ttd_capture", {"process": "vmwp", "duration_s": 2, "out_dir": str(self.home / "ttd")}),
            ("screen", {"vm_name": "HVLab-L1", "out_dir": str(self.home / "scr")}),
            ("collect", {"out_dir": str(self.home / "col")}),
            ("containers_smoke", {"image": "nanoserver"}),
        ):
            out, is_err = self._call_tool("hv_capture_diag", {"kind": kind, **extra})
            self.assertFalse(is_err, msg=(kind, out))
            self.assertTrue(out["ok"], msg=(kind, out))

        # Check screen file written.
        self.assertTrue((self.home / "scr" / "HVLab-L1-screen.png").is_file())

    def test_capture_diag_rejects_unknown_container_image_before_ssh(self) -> None:
        backend = SSHBackend()
        with mock.patch.object(self.pool, "get", return_value=backend), mock.patch.object(
            backend, "_ps_json"
        ) as ps:
            out, is_err = self._call_tool(
                "hv_capture_diag", {"kind": "containers_smoke", "image": "unsupported"}
            )

        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")
        ps.assert_not_called()

    def test_set_env_actions(self) -> None:
        cps, is_err = self._call_tool("hv_set_env", {"action": "checkpoint_list"})
        self.assertFalse(is_err)
        self.assertGreaterEqual(len(cps["checkpoints"]), 2)

        for action, extra in (
            ("checkpoint_save", {"name": "cp-test"}),
            ("checkpoint_restore", {"name": "cp-test"}),
            ("ensure", {"name": "sensitivity-status"}),
            ("mode_status", {}),
        ):
            out, is_err = self._call_tool("hv_set_env", {"action": action, **extra})
            self.assertFalse(is_err, msg=(action, out))
            self.assertTrue(out["ok"], msg=(action, out))

        # mode_clean without allow_reboot should fail closed.
        out, is_err = self._call_tool("hv_set_env", {"action": "mode_clean"})
        self.assertTrue(is_err)
        self.assertTrue(out["reboot_required"])

        out, is_err = self._call_tool(
            "hv_set_env", {"action": "mode_clean", "allow_reboot": True}
        )
        self.assertFalse(is_err)
        self.assertEqual(out["sensitivity"]["profile"], "none")

        out, is_err = self._call_tool(
            "hv_set_env", {"action": "mode_fuzz", "allow_reboot": True}
        )
        self.assertFalse(is_err)
        self.assertEqual(out["sensitivity"]["profile"], "both")

    def test_campaign_wait_jobs_triage_and_export_repro(self) -> None:
        children = []
        popen = subprocess.Popen

        def start_child(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            return child

        # The test owns its simulated child through process exit, even when the RPC fails.
        try:
            with mock.patch.object(runner.subprocess, "Popen", new=start_child):
                camp_out, is_err = self._call_tool(
                    "hv_run_campaign",
                    {
                        "yaml": str(ROOT / "examples" / "synthvid-valid-size-01.yaml"),
                        "overrides": {"cases": 5, "batch": 5, "sensitivity": "both", "storage": "full"},
                        "sync_wait_s": 30,
                    },
                )
        finally:
            for child in children:
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise
        self.assertFalse(is_err, msg=camp_out)
        job_id = camp_out["job_id"]
        self.assertIn(camp_out["state"], ("done", "budget_stop"))

        wait_out, is_err = self._call_tool("hv_wait_job", {"job_id": job_id, "timeout_s": 5})
        self.assertFalse(is_err)
        self.assertEqual(wait_out["job_id"], job_id)

        jobs_out, is_err = self._call_tool("hv_get_jobs", {"all": True, "limit": 10})
        self.assertFalse(is_err)
        self.assertTrue(any(j["job_id"] == job_id for j in jobs_out["jobs"]))

        # Triage a probe dir as well as exporting repro for case 1.
        pr, _ = self._call_tool("hv_run_probe", {"target": "l2", "kind": "cmd", "argv": ["uname"]})
        tri, is_err = self._call_tool(
            "hv_triage", {"artifact_id": pr["artifact_id"], "run_cdb": False}
        )
        self.assertFalse(is_err)
        self.assertTrue(Path(tri["triage_written"]).is_file())

        # Verify case 1 summary & repro export.
        rep, is_err = self._call_tool(
            "hv_export_repro",
            {"job_id": job_id, "case_id": "1", "out_dir": str(self.home / "repro-out")},
        )
        self.assertFalse(is_err, msg=rep)
        self.assertTrue(rep["ok"])

    def test_error_taxonomy_and_rpc_errors(self) -> None:
        out, is_err = self._call_tool("no_such_tool", {})
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "unknown_tool")
        self.assertIn("next_action", out)

        out, is_err = self._call_tool("hv_run_probe", {"target": "bogus", "kind": "cmd"})
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")

        resp = self._rpc("nonexistent/method")
        self.assertEqual(resp["error"]["code"], -32601)

        resp = self._rpc("tools/call", {"name": "hv_get_jobs", "arguments": "not-an-object"})
        self.assertEqual(resp["error"]["code"], -32602)

    def test_cancel_job_via_set_env(self) -> None:
        job_id = "job-cancel-test"
        db.init_db()
        db.create_job(job_id, "camp-x", str(self.home / "c.yaml"), "0" * 64, 10, str(self.home / "runs"))
        out, is_err = self._call_tool("hv_set_env", {"action": "cancel_job", "job_id": job_id})
        self.assertFalse(is_err, msg=out)
        self.assertTrue(out["ok"])


class TestHardeningFixes(McpBaseTestCase):
    def test_l1_ps_session_lock_and_shared_pool(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from hyperv_harness.backend import L1PsSession, SSHBackend

        # Verify L1PsSession has RLock and SessionPool shares one L1PsSession across guests.
        sess = L1PsSession(["ssh"], host="hvlab-l1")
        self.assertIsNotNone(sess._lock)
        with mock.patch.dict(os.environ, {"HVLAB_BACKEND": "ssh", "HVLAB_L1_PERSISTENT_PS": "1"}):
            pool = mcp_server.SessionPool()
            try:
                be_l2 = pool.get("l2")
                be_vtpm = pool.get("l2-vtpm")
                be_win = pool.get("l2-win")
                self.assertIsInstance(be_l2, SSHBackend)
                self.assertIs(be_l2._l1_ps_session, be_vtpm._l1_ps_session)
                self.assertIs(be_l2._l1_ps_session, be_win._l1_ps_session)
                self.assertEqual(pool.stats()["shared_l1_sessions"], 1)
                pool.close_all()
                self.assertEqual(pool.stats()["shared_l1_sessions"], 0)
            finally:
                pool.close_all()

        # Concurrent HTTP calls against sim backend should never race or fail.
        srv = mcp_server.create_http_server(self.dispatcher, host="127.0.0.1", port=0, mcp_path="/mcp")
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/mcp"

            def do_call(target: str) -> bool:
                payload = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "hv_run_probe",
                        "arguments": {"target": target, "kind": "cmd", "argv": ["echo", target]},
                    },
                }
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    obj = json.loads(resp.read())
                inner = json.loads(obj["result"]["content"][0]["text"])
                return bool(inner["ok"])

            with ThreadPoolExecutor(max_workers=4) as ex:
                results = list(ex.map(do_call, ["l2", "l2-vtpm", "l2-win", "container:nanoserver"]))
            self.assertEqual(results, [True, True, True, True])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_nanoserver_and_win_script_lang_guards(self) -> None:
        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "container:nanoserver", "kind": "script", "lang": "ps1", "code": "Write-Output hi"},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")
        self.assertIn("servercore", out["next_action"])

        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "container:nanoserver", "kind": "script", "code": "echo ok"},
        )
        self.assertFalse(is_err, msg=out)
        self.assertIn("lang=cmd", out["stdout_tail"])

        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2-win", "kind": "script", "lang": "sh", "code": "echo no"},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")

        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2-win", "kind": "script", "lang": "cmd", "code": "ver"},
        )
        self.assertFalse(is_err, msg=out)
        self.assertIn("lang=cmd", out["stdout_tail"])

    def test_path_capability_boundaries(self) -> None:
        # Outside allowed roots
        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "script", "lang": "sh", "code": "echo hi", "upload_paths": ["/etc/passwd"]},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")

        # Sensitive segment inside allowed root
        ssh_dir = self.home / ".ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        fake_key = ssh_dir / "id_ed25519"
        fake_key.write_text("SECRET", encoding="utf-8")
        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2", "kind": "script", "lang": "sh", "code": "echo hi", "upload_paths": [str(fake_key)]},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")

        # Sensitive suffix (.pem) inside allowed root
        pem = self.home / "priv.pem"
        pem.write_text("KEY", encoding="utf-8")
        out, is_err = self._call_tool(
            "hv_capture_diag",
            {"kind": "collect", "out_dir": str(self.home / "sub.key")},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")

        out, is_err = self._call_tool("hv_triage", {"case_dir": "/etc"})
        self.assertTrue(is_err)
        self.assertEqual(out["error_kind"], "invalid_input")

    def test_cflags_and_kmod_mok_classification(self) -> None:
        out, is_err = self._call_tool(
            "hv_run_probe",
            {
                "target": "l2",
                "kind": "c_exec",
                "code": "int main(void){return 0;}",
                "cflags": ["-pthread", "-lm", "-DFOO=1"],
            },
        )
        self.assertFalse(is_err, msg=out)
        self.assertIn("-pthread", out["stdout_tail"])

        for bad in ("-I/etc", "@args", "-o/tmp/x"):
            out, is_err = self._call_tool(
                "hv_run_probe",
                {"target": "l2", "kind": "c_exec", "code": "int main(void){return 0;}", "cflags": [bad]},
            )
            self.assertTrue(is_err, msg=bad)
            self.assertEqual(out["error_kind"], "invalid_input")

        # l2-vtpm SecureBoot On -> mok_signature_required
        out, is_err = self._call_tool(
            "hv_run_probe",
            {"target": "l2-vtpm", "kind": "c_kmod", "code": "// kmod", "settle_ms": 150},
        )
        self.assertTrue(is_err)
        self.assertEqual(out["status"], "mok_signature_required")
        self.assertEqual(out["error_kind"], "mok_signature_required")
        self.assertIn("target='l2'", out["next_action"])

    def test_probes_pruning_isolated_from_jobs(self) -> None:
        for _ in range(4):
            out, is_err = self._call_tool(
                "hv_run_probe", {"target": "l2", "kind": "cmd", "argv": ["true"]}
            )
            self.assertFalse(is_err)
        self.assertEqual(len(list(probe.probes_root().iterdir())), 4)

        dry, is_err = self._call_tool(
            "hv_set_env", {"action": "prune", "keep_probes": 2, "dry_run": True}
        )
        self.assertFalse(is_err, msg=dry)
        self.assertEqual(dry["roots"]["probes"]["removed_count"], 2)
        self.assertEqual(dry["roots"]["runs"]["scanned"], 0)
        self.assertEqual(dry["pruned_count"], 0)
        self.assertEqual(len(list(probe.probes_root().iterdir())), 4)

        real, is_err = self._call_tool(
            "hv_set_env", {"action": "prune", "keep_probes": 2, "dry_run": False}
        )
        self.assertFalse(is_err, msg=real)
        self.assertEqual(real["roots"]["probes"]["removed_count"], 2)
        self.assertEqual(len(list(probe.probes_root().iterdir())), 2)

    def test_http_8mib_limit_constant(self) -> None:
        self.assertEqual(mcp_server.MAX_HTTP_BODY_BYTES, 8 * 1024 * 1024)

    def test_false_bugcheck_events_filtered(self) -> None:
        # Hyper-V Compute ID 1001 is "HCS started successfully", NOT a bugcheck.
        st1 = probe._classify_probe_status(
            {"ok": True, "status": "ok"},
            {
                "new_events": [
                    {
                        "id": 1001,
                        "log": "Microsoft-Windows-Hyper-V-Compute-Admin",
                        "provider": "Microsoft-Windows-Hyper-V-Compute",
                        "time": "2026-12-30T10:00:00.000Z",
                        "message": "Host Compute Service started successfully",
                    }
                ],
                "new_dump_files": [],
                "vmwp_crashed": False,
                "vm_not_running": False,
            },
            started_at="2026-12-30T09:59:59.000Z",
        )
        self.assertEqual(st1, "ok")

        # Historical WER 1001 older than started_at must be ignored.
        st2 = probe._classify_probe_status(
            {"ok": True, "status": "ok"},
            {
                "new_events": [
                    {
                        "id": 1001,
                        "log": "System",
                        "provider": "Microsoft-Windows-WER-SystemErrorReporting",
                        "time": "2026-12-30T08:00:00.000Z",
                        "message": "The computer has rebooted from a bugcheck",
                    }
                ],
                "new_dump_files": [],
                "vmwp_crashed": False,
                "vm_not_running": False,
            },
            started_at="2026-12-30T09:59:59.000Z",
        )
        self.assertEqual(st2, "ok")

        # Fresh WER 1001 after started_at MUST trigger host_bugcheck.
        st3 = probe._classify_probe_status(
            {"ok": True, "status": "ok"},
            {
                "new_events": [
                    {
                        "id": 1001,
                        "log": "System",
                        "provider": "Microsoft-Windows-WER-SystemErrorReporting",
                        "time": "2026-12-30T10:00:01.000Z",
                        "message": "The computer has rebooted from a bugcheck",
                    }
                ],
                "new_dump_files": [],
                "vmwp_crashed": False,
                "vm_not_running": False,
            },
            started_at="2026-12-30T09:59:59.000Z",
        )
        self.assertEqual(st3, "host_bugcheck")


if __name__ == "__main__":
    unittest.main()
