from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hyperv_harness import (
    adaptive,
    archive,
    backend,
    campaign,
    config,
    db,
    maintenance,
    mcp_server,
    minimize,
    mutator,
    oracle,
    probe,
    runner,
    sensitivity,
    session,
    util,
    win_debug,
)
from hyperv_harness.campaign import CampaignError, load_campaign

ROOT = Path(__file__).resolve().parent.parent


class PhaseABTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-v3-")
        self.home = Path(self.tmp.name)
        self.env = os.environ.copy()
        self.env["HVLAB_HARNESS_HOME"] = str(self.home)
        self._old_home = os.environ.get("HVLAB_HARNESS_HOME")
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("HVLAB_HARNESS_HOME", None)
        else:
            os.environ["HVLAB_HARNESS_HOME"] = self._old_home
        self.tmp.cleanup()

    def test_compact_json_tail_and_full_artifact(self) -> None:
        obj = {"ok": True, "probe_id": "p1", "dmesg_tail": "HEAD" + "x" * 900 + "ENDMARK"}
        raw = util.compact_json(obj, 600)
        self.assertLessEqual(len(raw.encode()), 600)
        got = json.loads(raw)
        self.assertIn("ENDMARK", got["dmesg_tail"])
        self.assertTrue(got.get("truncated"))
        self.assertTrue(Path(got["full_artifact_path"]).is_file())

    def test_hvlabctl_mcp_config_never_contains_plaintext_token(self) -> None:
        import subprocess
        env = dict(self.env)
        env["HVLAB_MCP_TOKEN"] = "plain-secret-token"
        r = subprocess.run([str(ROOT / "bin" / "hvlabctl"), "mcp-config", "--format", "artex"],
                           capture_output=True, text=True, env=env, cwd=str(ROOT))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("${HVLAB_MCP_TOKEN}", r.stdout)
        self.assertIn("ARTEX_MCP_ALLOW_LOCAL", r.stdout)
        self.assertNotIn("plain-secret-token", r.stdout)

    def test_token_resolution_fail_closed_and_allow_insecure_local(self) -> None:
        old_env = os.environ.pop("HVLAB_MCP_TOKEN", None)
        old_file = os.environ.get("HVLAB_MCP_TOKEN_FILE")
        os.environ["HVLAB_MCP_TOKEN_FILE"] = str(self.home / "missing_token")
        try:
            tok, err = mcp_server.resolve_http_token("0.0.0.0")
            self.assertIsNone(tok)
            self.assertIn("refusing", err or "")
            tok, err = mcp_server.resolve_http_token("127.0.0.1")
            self.assertIsNone(tok)
            self.assertIsNotNone(err)
            tok, err = mcp_server.resolve_http_token("127.0.0.1", allow_insecure_local=True)
            self.assertIsNone(tok)
            self.assertIsNone(err)
            tf = self.home / "tok"
            tf.write_text("secret\n")
            os.chmod(tf, 0o644)
            os.environ["HVLAB_MCP_TOKEN_FILE"] = str(tf)
            tok, err = mcp_server.resolve_http_token("127.0.0.1")
            self.assertIsNone(tok)
            self.assertIn("0600", err or "")
            os.chmod(tf, 0o600)
            tok, err = mcp_server.resolve_http_token("127.0.0.1")
            self.assertEqual(tok, "secret")
        finally:
            os.environ.pop("HVLAB_MCP_TOKEN_FILE", None)
            if old_file is not None:
                os.environ["HVLAB_MCP_TOKEN_FILE"] = old_file
            if old_env is not None:
                os.environ["HVLAB_MCP_TOKEN"] = old_env

    def test_overrides_nested_and_invalid(self) -> None:
        raw = {"cases": 200, "budget": {"wall_min": 60}}
        out = mcp_server.apply_campaign_overrides(raw, {
            "cases": 777, "wall_s": 7, "collect_dumps": True,
            "adaptive": False, "max_recoveries": 0, "checkpoint": None,
        })
        self.assertEqual(out["budget"]["cases"], 777)
        self.assertEqual(out["budget"]["wall_s"], 7)
        self.assertTrue(out["oracle"]["collect_dumps"])
        self.assertFalse(out["mutation"]["adaptive"])
        self.assertEqual(out["recovery"]["max_recoveries"], 0)
        self.assertIsNone(out["checkpoint"])
        with self.assertRaises(CampaignError) as ctx:
            mcp_server.apply_campaign_overrides({}, {"timeout_s": 1})
        self.assertIn("invalid_override", str(ctx.exception))

    def test_probe_manifest_audits_complete_with_zip(self) -> None:
        os.environ["HVLAB_BACKEND"] = "sim"
        res = probe.run_probe_workflow(
            backend.get_backend(), target="l2", kind="cmd", argv=["echo", "hi"],
            self_contained=True,
        )
        self.assertTrue(res["ok"], res)
        pdir = Path(res["artifact_dir"])
        self.assertTrue((pdir / "archive-manifest.json").is_file())
        self.assertTrue(Path(res["repro_bundle_zip"]).is_file())
        from hyperv_harness import evidence
        out = evidence.audit(pdir)
        self.assertEqual(out["completeness"], "complete", out)
        self.assertEqual(out["integrity"], "verified")
        self.assertEqual(out["counts"]["unlisted_files"], 0)

    def test_oracle_rule2_and_japanese_named_fields(self) -> None:
        ev41_zero = {"log": "System", "id": 41, "provider": "Microsoft-Windows-Kernel-Power",
                     "event_data_map": {"BugcheckCode": "0"}}
        self.assertEqual(oracle.l1_delta_signal({"new_events": [ev41_zero]})[0], "host_reset")
        ev41_bad = {"log": "System", "id": 41, "provider": "Microsoft-Windows-Kernel-Power",
                    "event_data_map": {"BugcheckCode": "10"}}
        self.assertEqual(oracle.l1_delta_signal({"new_events": [ev41_bad]})[0], "host_bugcheck")
        ev6008 = {"log": "System", "id": 6008, "provider": "EventLog"}
        self.assertEqual(oracle.l1_delta_signal({"new_events": [ev6008]}), (None, None))
        self.assertEqual(oracle.auxiliary_event_signals({"new_events": [ev6008]}), ["event6008"])
        ev_wer = {"log": "Application", "id": 1000, "provider": "Application Error",
                  "message": "日本語メッセージ",
                  "event_data_map": {"AppName": "vmwp.exe", "ModuleName": "vmcompute.dll",
                                     "ExceptionCode": "0xc0000005"}}
        self.assertEqual(oracle.l1_delta_signal({"new_events": [ev_wer]})[0], "vmwp_crash")
        ev_compute = {"log": "Microsoft-Windows-Hyper-V-Compute-Admin", "id": 1001,
                      "provider": "Microsoft-Windows-Hyper-V-Compute", "message": "started"}
        self.assertEqual(oracle.l1_delta_signal({"new_events": [ev_compute]}), (None, None))

    def test_sensitivity_empty_plugin_lists_and_target_match(self) -> None:
        self.assertEqual(sensitivity.resolve_verifier_drivers("vsmb_plan9"), [])
        self.assertEqual(sensitivity.resolve_pageheap_exes("vsmb_plan9"), ["vmwp.exe"])
        actual = {"profile": "verifier", "pageheap": {"on": False},
                  "verifier": {"on": True, "drivers": ["vmbus.sys"]}}
        out = sensitivity.assess("verifier", actual, plugin="storvsp")
        self.assertFalse(out["match"])
        self.assertFalse(out["drivers_match"])


class PhaseCTests(unittest.TestCase):
    def test_novelty_key_discrete_and_fail_rate(self) -> None:
        case = {"target": "vmbus_core"}
        v = {"verdict": "negative", "signature": None}
        k1 = archive.novelty_key(case, {"rc": 0, "duration_ms": 1, "status": {"recv_len": "10"}}, v)
        k2 = archive.novelty_key(case, {"rc": 0, "duration_ms": 9999, "status": {"recv_len": "10"}}, v)
        self.assertEqual(k1, k2)
        k3 = archive.novelty_key(case, {"rc": 0, "status": {"recv_len": "10"},
                                        "etw_event_ids": {"42": 1}}, v)
        self.assertNotEqual(k1, k3)
        exp = adaptive.AdaptiveExplorer(load_campaign(
            ROOT / "examples" / "synthvid-valid-size-01.yaml")["_schema"],
            [{"msg_type": 5, "declared_size": 0, "wire_len": 0}],
            ops=["int_edge"],
        )
        base = exp.op_weights()["int_edge"]
        for i in range(4):
            exp.observe({"params": {"msg_type": 5, "_strategy": "int_edge"}},
                        {"rc": 0}, {"verdict": "inconclusive", "is_signal": False})
        self.assertLess(exp.op_weights()["int_edge"], base)
        snap = exp.snapshot()
        self.assertIn("fail_rate", snap["op_stats"]["int_edge"])

    def test_minimize_schema_validation_and_signature_pair(self) -> None:
        schema = campaign.load_schema(ROOT / "schemas" / "synthvid.yaml")
        cands = minimize.shrink_candidates({"sv_version": 0x00050003, "msg_type": 5}, schema=schema)
        self.assertTrue(all(minimize.validate_candidate(c, schema) for c in cands))
        self.assertFalse(minimize.validate_candidate({"sv_version": 0}, schema))
        seen = []

        def probe_fn(p):
            seen.append(p)
            return ("host_wedge", "sigv1-match" if p.get("msg_type") == 5 else "sigv1-other")

        out = minimize.minimize(
            {"msg_type": 5}, probe_fn, max_trials=4, wall_s=600,
            schema=schema, expected=("host_wedge", "sigv1-match"),
        )
        self.assertGreaterEqual(out["accepted"], 0)
        self.assertTrue(seen)


class PhaseDTests(unittest.TestCase):
    def test_maintenance_stale_running_and_anomaly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-maint-") as td:
            old = os.environ.get("HVLAB_HARNESS_HOME")
            os.environ["HVLAB_HARNESS_HOME"] = td
            try:
                db.init_db()
                db.create_job("job-dead", "c", str(Path(td) / "c.yaml"), "0" * 64, 10,
                              str(Path(td) / "runs"))
                db.update_job("job-dead", state="running", runner_pid=99999999,
                              updated_at="2020-01-01T00:00:00.000Z")
                res = maintenance.recover_stale_running(heartbeat_ttl_s=1)
                self.assertEqual([f["job_id"] for f in res["fixed"]], ["job-dead"])
                self.assertEqual((db.get_job("job-dead") or {}).get("state"), "failed")
                self.assertEqual((db.get_job("job-dead") or {}).get("error"), "runner_died")
                ap = Path(td) / ".state" / "lab_anomaly.json"
                ap.write_text(json.dumps({"reason": "x", "ts": "2020-01-01T00:00:00.000Z"}))
                cleared = maintenance.recover_stale_lab_anomaly(
                    check_health=lambda: {"ok": True}, stale_after_s=1
                )
                self.assertTrue(cleared["cleared"])
                self.assertFalse(ap.exists())
            finally:
                if old is None:
                    os.environ.pop("HVLAB_HARNESS_HOME", None)
                else:
                    os.environ["HVLAB_HARNESS_HOME"] = old

    def test_recover_ps1_stage_content(self) -> None:
        ps = (ROOT / "hyperv_harness" / "ps" / "recover.ps1").read_text()
        for token in ("stage1_vm_only", "stage2_vmwp_kill", "insufficient_privilege",
                      "stage3_vmms_restart", "recovery_blocked_by_peer_guest",
                      "stage4_zombie_escalation", "l1_reboot_required",
                      "AllowHostWideRecovery"):
            self.assertIn(token, ps)
        idx_kill = ps.index("stage2_vmwp_kill")
        idx_vmms = ps.index("stage3_vmms_restart")
        self.assertLess(idx_kill, idx_vmms)


class Phase0Tests(unittest.TestCase):
    def test_session_lifecycle_and_ttl_cleanup(self) -> None:
        mgr = session.SessionManager()
        try:
            opened = mgr.open("synthvid", "l2", idle_ttl_s=5.0)
            sid = opened["session_id"]
            r = mgr.step(sid, "open_channel", {})
            self.assertTrue(r["opened"])
            r = mgr.step(sid, "handshake", {"version": 0x00050003})
            self.assertTrue(r["handshake_done"])
            r = mgr.step(sid, "alloc_gpadl", {"size": 4096})
            self.assertIsNotNone(r["gpadl_id"])
            r = mgr.step(sid, "write_shared_mem", {"offset": 0, "data_hex": "41424344"})
            self.assertEqual(r["shared_mem_len"], 4096)
            r = mgr.step(sid, "send_packet", {"msg_type": 1, "payload_len": 16})
            self.assertIn("reply_head_hex", r["last_reply"])
            r = mgr.step(sid, "inspect_reply", {})
            self.assertIsNotNone(r["reply"])
            r = mgr.step(sid, "teardown", {})
            self.assertIsNone(r["gpadl_id"])
            closed = mgr.close(sid)
            self.assertTrue(closed["closed"])
        finally:
            mgr.close_all()

    def test_feedback_fields_and_custom_probe_limits(self) -> None:
        fields = probe.load_custom_probe if hasattr(probe, "load_custom_probe") else None
        self.assertIsNotNone(fields)
        with tempfile.TemporaryDirectory(prefix="hvlab-probe-") as td:
            old = os.environ.get("HVLAB_HARNESS_HOME")
            os.environ["HVLAB_HARNESS_HOME"] = td
            try:
                with self.assertRaises(ValueError):
                    probe.load_custom_probe("/etc/passwd")
                d = Path(td) / "jobs" / "custom_probes"
                d.mkdir(parents=True)
                p = d / "p.c"
                p.write_text("int main(void){return 0;}\n")
                info = probe.load_custom_probe(p)
                self.assertEqual(info["kind"], "c_exec")
            finally:
                if old is None:
                    os.environ.pop("HVLAB_HARNESS_HOME", None)
                else:
                    os.environ["HVLAB_HARNESS_HOME"] = old
        # l2run feedback_fields
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("hvlab_l2run_mod", str(ROOT / "bin" / "hvlab-l2run"))
        spec = importlib.util.spec_from_loader("hvlab_l2run_mod", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        fb = mod.feedback_fields("synthvid", {"recv_len": "12", "reply_msg_type": "2",
                                              "reply_status": "1", "reply_head_hex": "aabb"})
        for k in ("recv_len", "reply_msg_type", "reply_status", "reply_head_hex"):
            self.assertIn(k, fb)
        hfb = mod.feedback_fields("hvcall", {"last_status_name": "HV_STATUS_SUCCESS",
                                             "reps_completed": "3", "last_out_hash": "5"})
        self.assertEqual(hfb["hv_status_name"], "HV_STATUS_SUCCESS")
        self.assertEqual(hfb["reps_completed"], 3)

    def test_win_debug_l0_non_json_error_no_nameerror(self) -> None:
        with mock.patch.object(win_debug, "run_l0_ps", return_value=(1, "")):
            cp = win_debug.l0_vm_checkpoint("save", vm_name="HVLab-L1")
            self.assertFalse(cp.get("ok"))
            self.assertIn("rc=1", str(cp.get("error", "")))

            rs = win_debug.l0_restart_l1_vm(vm_name="HVLab-L1")
            self.assertFalse(rs.get("ok"))
            self.assertIn("rc=1", str(rs.get("error", "")))

    def test_sim_backend_run_cdb_on_l1(self) -> None:
        sim = backend.SimBackend()
        res = sim.run_cdb_on_l1("/tmp/fake.dmp")
        self.assertIsInstance(res, dict)
        self.assertTrue(res.get("ok"))
        self.assertEqual(res.get("location"), "l1")

    def test_custom_probe_kmod_filename_shell_quoted(self) -> None:
        """Regression: a .ko custom probe name with shell metacharacters must not execute."""
        from unittest import mock as _mock
        with tempfile.TemporaryDirectory(prefix="hvlab-probe-inj-") as td:
            old = os.environ.get("HVLAB_HARNESS_HOME")
            os.environ["HVLAB_HARNESS_HOME"] = td
            pool = mcp_server.SessionPool(idle_ttl_s=5.0)
            try:
                d = Path(td) / "jobs" / "custom_probes"
                d.mkdir(parents=True)
                bad_name = "evil$(id).ko"
                (d / bad_name).write_bytes(b"\x7fELFfake")
                svc = mcp_server.ToolService(pool)
                captured: dict = {}

                def fake_workflow(backend, **kw):
                    captured.update(kw)
                    return {"ok": True}

                with _mock.patch.object(probe, "run_probe_workflow", side_effect=fake_workflow):
                    res = svc.hv_run_probe({"target": "l2", "custom_probe": str(d / bad_name)})
                self.assertTrue(res.get("ok"), res)
                code = str(captured.get("code") or "")
                self.assertIn("'evil$(id).ko'", code)
            finally:
                pool.close_all()
                if old is None:
                    os.environ.pop("HVLAB_HARNESS_HOME", None)
                else:
                    os.environ["HVLAB_HARNESS_HOME"] = old

    def test_wall_s_budget_converts_seconds_to_wall_min(self) -> None:
        """Regression: budget.wall_s (seconds) must not be stored as wall_min (minutes)."""
        src = (ROOT / "examples" / "vmbus-core-01.yaml").read_text()
        src = src.replace(
            "budget: {cases: 2000, wall_min: 60, recoveries: 5}",
            "budget: {cases: 2000, wall_min: 60, wall_s: 600, recoveries: 5}",
        )
        with tempfile.TemporaryDirectory(prefix="hvlab-wall-") as td:
            p = Path(td) / "c.yaml"
            p.write_text(src)
            cfg = load_campaign(p)
        self.assertEqual(cfg["budget"]["wall_min"], 10.0)
        self.assertEqual(cfg["budget"]["wall_s"], 600)


_WIN_PS = str(Path.home() / ".local" / "bin" / "win-ps")


class PowerShellScriptTests(unittest.TestCase):
    @unittest.skipUnless(
        os.path.exists(_WIN_PS) and os.path.isdir("/mnt/c/Windows/Temp"),
        "Windows PowerShell helper + /mnt/c unavailable",
    )
    def test_ps1_parse_and_collect_fast_reset_behavior(self) -> None:
        import shutil
        import subprocess
        import uuid

        ps_dir = ROOT / "hyperv_harness" / "ps"
        cdir = Path("/mnt/c/Windows/Temp") / f"hvlab-ps-test-{uuid.uuid4().hex[:8]}"
        cdir.mkdir(parents=True)
        try:
            for f in ps_dir.glob("*.ps1"):
                shutil.copy2(f, cdir / f.name)
            (cdir / "parse.ps1").write_text(
                "$ErrorActionPreference='Stop'\n"
                "$files = Get-ChildItem \"$PSScriptRoot\\*.ps1\" | "
                "Where-Object { $_.Name -ne 'parse.ps1' } | Sort-Object Name\n"
                "$bad = 0\n"
                "foreach ($f in $files) {\n"
                "  $tokens = $null; $errors = $null\n"
                "  [void][System.Management.Automation.Language.Parser]::ParseFile("
                "$f.FullName, [ref]$tokens, [ref]$errors)\n"
                "  if ($errors -and $errors.Count -gt 0) { $bad++ }\n"
                "  else { Write-Output ('OK ' + $f.Name) }\n"
                "}\n"
                "exit $bad\n",
                encoding="utf-8-sig",
            )
            win_dir = "C:\\Windows\\Temp\\" + cdir.name
            parse_res = subprocess.run(
                [_WIN_PS, "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-File", win_dir + "\\parse.ps1"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(parse_res.returncode, 0, parse_res.stdout + parse_res.stderr)
            expected = len(list(ps_dir.glob("*.ps1")))
            self.assertEqual(
                sum(1 for line in parse_res.stdout.splitlines() if line.startswith("OK ")),
                expected,
            )
            run_res = subprocess.run(
                [_WIN_PS, "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-File", win_dir + "\\collect_fast.ps1", "-VmName", "HVLab-L2",
                 "-CursorsJson", '{"System":999999999999}', "-ProcCacheJson", "{}"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            data = json.loads(run_res.stdout.strip().splitlines()[-1])
            self.assertIn("System", data.get("reset_logs", []))
            self.assertIn("System", data.get("dirty_logs", []))
            self.assertEqual(data.get("latest_record_ids", {}).get("System"), 0)
            self.assertEqual(data.get("vm_name"), "HVLab-L2")
        finally:
            shutil.rmtree(cdir, ignore_errors=True)


class AssetProbeTests(unittest.TestCase):
    @staticmethod
    def _load_probe(name: str):
        import importlib.machinery
        import importlib.util

        path = ROOT / "assets" / "l2" / name
        loader = importlib.machinery.SourceFileLoader(f"hvlab_probe_{name.replace('.', '_')}", str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_netvsc_tcp_ip_total_length(self) -> None:
        mod = self._load_probe("netvsc_rndis.py")
        params = {
            "frame_kind": "ipv4_tcp", "payload_len": 10, "ethertype": 0,
            "vlan_id": 0, "vlan_prio": 0, "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.1", "ip_ttl": 64, "ip_proto": 6,
            "total_len_override": 0, "src_port": 12345, "dst_port": 33434,
            "tcp_flags": 2, "arp_op": 1, "frame_seed": 1337,
        }
        frame = mod.build_frame(params, b"\x02" * 6, b"\xff" * 6, b"A" * 10)
        ip_total = int.from_bytes(frame[16:18], "big")
        self.assertEqual(ip_total, len(frame) - 14)

    def test_hvsocket_buf_size_uses_vsock_level(self) -> None:
        import contextlib
        import io

        mod = self._load_probe("hvsocket.py")
        calls = []

        class FakeSock:
            def setsockopt(self, level, optname, value):
                calls.append(("setsockopt", level, optname, value))

            def bind(self, addr):
                calls.append(("bind", addr))

            def listen(self, backlog):
                pass

            def getsockname(self):
                return (2, 0x12345678)

            def close(self):
                pass

        orig_make = mod.make_socket
        orig_stdin = mod.sys.stdin
        mod.make_socket = lambda family, stype: FakeSock()
        mod.sys.stdin = io.StringIO(json.dumps({
            "op": "socket_create", "sock_type": "stream", "family": 40,
            "cid": 2, "port": 0x12345678, "buf_size": 4096, "repeat": 1,
        }))
        buf = io.StringIO()
        try:
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(buf):
                mod.main()
        finally:
            mod.make_socket = orig_make
            mod.sys.stdin = orig_stdin
        setopts = [c for c in calls if c[0] == "setsockopt"]
        self.assertTrue(setopts, calls)
        self.assertEqual(setopts[0][1], 40)
        self.assertEqual(setopts[0][2], 0)
        self.assertEqual(setopts[0][3], 4096)


class AuditRegressionTests(unittest.TestCase):
    def test_state_worker_write_offset_and_mutate(self) -> None:
        import contextlib
        import importlib.machinery
        import importlib.util
        import io
        from types import SimpleNamespace

        loader = importlib.machinery.SourceFileLoader(
            "hvlab_l2run_worker_mod", str(ROOT / "bin" / "hvlab-l2run")
        )
        spec = importlib.util.spec_from_loader("hvlab_l2run_worker_mod", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        class FakeDev:
            def __init__(self):
                self.calls = []

            def submit(self, **kw):
                self.calls.append(kw)
                return {"ok": True}

        fake = FakeDev()
        orig = {name: getattr(mod, name) for name in (
            "setup_module", "teardown_module", "fuzz_device", "write_param",
            "read_status", "feedback_fields", "module_for",
        )}
        try:
            mod.setup_module = lambda target, module_dir, timeout_ms: (True, fake, "")
            mod.teardown_module = lambda target, dev: None
            mod.fuzz_device = lambda: fake
            mod.write_param = lambda module, key, value: None
            mod.read_status = lambda target: {}
            mod.feedback_fields = lambda target, status: {"recv_len": 0}
            mod.module_for = lambda target: "vmbus_core_fuzz"
            reqs = [
                {"action": "alloc_gpadl", "params": {"size": 64}},
                {"action": "write_shared_mem",
                 "params": {"offset": 8, "data_hex": "aabbccdd"}},
                {"action": "mutate_and_resend",
                 "params": {"offset": 8, "width": 4, "value": 0x11223344}},
                {"action": "shutdown"},
            ]
            stdin = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n")
            old_stdin = mod.sys.stdin
            mod.sys.stdin = stdin
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    mod.state_worker_loop(SimpleNamespace(
                        target="vmbus_core", module_dir="l2",
                        setup_timeout_ms=1000, idle_ttl_s=5,
                    ))
            finally:
                mod.sys.stdin = old_stdin
        finally:
            for name, fn in orig.items():
                setattr(mod, name, fn)
        writes = [c for c in fake.calls if c.get("op") == 2 and c.get("hdr") == [8]]
        self.assertTrue(any(c.get("payload") == b"\xaa\xbb\xcc\xdd" for c in writes), fake.calls)
        mut = any(c.get("op") == 2 and c.get("hdr") == [8]
                  and c.get("payload") == (0x11223344).to_bytes(4, "little")
                  for c in fake.calls)
        self.assertTrue(mut, fake.calls)
        sends = [c for c in fake.calls if c.get("op") == 1]
        self.assertTrue(sends)
        sent_payload = sends[-1].get("payload") or b""
        self.assertEqual(sent_payload[8:12], (0x11223344).to_bytes(4, "little"))

    def test_vmbus_core_race_len_and_gpadl_restore_cleanup(self) -> None:
        src = (ROOT / "assets" / "l2" / "vmbus_core_fuzz.c").read_text(encoding="utf-8")
        self.assertIn("len != 2 && len != 4 && len != 8", src)
        idx = src.index('!strcmp(o, "gpadl_restore")')
        segment = src[idx:idx + 2500]
        self.assertIn("kfree(d->gpadl_buf)", segment)

    def test_vmbus_core_write_shared_mem_uses_hdr_offset(self) -> None:
        src = (ROOT / "assets" / "l2" / "vmbus_core_fuzz.c").read_text(encoding="utf-8")
        self.assertIn("cmd->hdr_words >= 1 ? cmd->hdr[0] : 0", src)
        self.assertIn("d->gpadl_buf + off", src)

    def test_hvcall_ioctl_hdr_64bit_word_order(self) -> None:
        src = (ROOT / "assets" / "l2" / "hvcall_fuzz.c").read_text(encoding="utf-8")
        # l2run packs 64-bit fast_inN as low word first, high word second.
        self.assertIn("((u64)cmd->hdr[3] << 32) | cmd->hdr[2]", src)
        self.assertIn("((u64)cmd->hdr[5] << 32) | cmd->hdr[4]", src)
        self.assertNotIn("((u64)cmd->hdr[2] << 32) | cmd->hdr[3]", src)
        self.assertNotIn("((u64)cmd->hdr[4] << 32) | cmd->hdr[5]", src)

    def test_bisect_single_case_reproduces(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-bisect-") as td:
            old = os.environ.get("HVLAB_HARNESS_HOME")
            os.environ["HVLAB_HARNESS_HOME"] = td
            try:
                db.init_db()
                be = backend.SimBackend()
                jid = "job-bisect-test"
                Path(config.job_dir(jid)).mkdir(parents=True, exist_ok=True)
                cases = [
                    {"index": i, "case_id": f"c{i}", "case_sha256": f"sha{i}",
                     "target": "synthvid",
                     "params": {"msg_type": 5,
                                "_sim_verdict": "negative" if i < 2 else "host_wedge"}}
                    for i in range(3)
                ]
                cfg = {"id": "camp", "target": "synthvid",
                       "recovery": {"on_wedge": "vmms_restart_resume"},
                       "oracle": {}, "checkpoint": None}
                res = next(iter(be.iter_execute_batch(jid, cfg, [cases[2]], 0)))
                v = oracle.classify_case(cases[2], res, None, cfg)
                rec = runner._bisect_batch_signal(
                    jid, cfg, be, {"next_batch": 0}, cases, cases[-1], res, v
                )
                self.assertIsNotNone(rec)
                assert rec is not None
                self.assertEqual(rec["status"], "single_reproduced")
                self.assertEqual(rec["prefix_length"], 1)
            finally:
                if old is None:
                    os.environ.pop("HVLAB_HARNESS_HOME", None)
                else:
                    os.environ["HVLAB_HARNESS_HOME"] = old

    def test_run_cdb_on_l1_escapes_single_quotes(self) -> None:
        be = backend.SSHBackend()
        captured: dict = {}

        def fake_ps_json(ps, timeout=0):
            captured["ps"] = ps
            return {"ok": True, "text": "ok"}

        be._ps_json = fake_ps_json  # type: ignore[method-assign]
        res = be.run_cdb_on_l1("/tmp/it's.dmp", symbol_path="sym'path", commands="q")
        self.assertTrue(res.get("ok"))
        ps = captured["ps"]
        self.assertIn("it''s.dmp", ps)
        self.assertIn("sym''path", ps)

    def test_sim_backend_handles_non_numeric_params(self) -> None:
        sim = backend.SimBackend()
        cases = [{
            "index": 0, "case_id": "c", "case_sha256": "x",
            "target": "synthvid",
            "params": {"msg_type": None, "declared_size": "abc", "wire_len": None},
        }]
        res = list(sim.iter_execute_batch("j", {"target": "synthvid"}, cases, 0))
        self.assertEqual(len(res), 1)

    def test_repro_bundle_environment_tolerates_non_dict_json(self) -> None:
        from hyperv_harness import repro_bundle

        with tempfile.TemporaryDirectory(prefix="hvlab-repro-") as td:
            jd = Path(td)
            for name in ("preflight.json", "manifest.json", "sensitivity.json"):
                (jd / name).write_text("[1,2,3]", encoding="utf-8")
            env = repro_bundle._build_environment(
                "j1", {"campaign_id": "c"}, jd, {"target": "synthvid"}, {}
            )
            self.assertIsInstance(env, dict)

    def test_registry_non_dict_yaml_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-reg-") as td:
            p = Path(td) / "sig.yaml"
            p.write_text("- a\n- b\n", encoding="utf-8")
            self.assertEqual(oracle.load_registry(p), {})

    def test_wer_string_event_id_classified(self) -> None:
        ev = {
            "log": "Application",
            "id": "1000",
            "provider": "Application Error",
            "message": "Faulting application name: vmwp.exe, version 1",
            "event_data_map": {"AppName": "vmwp.exe"},
        }
        verdict, sig = oracle.l1_delta_signal({"new_events": [ev]})
        self.assertEqual(verdict, "vmwp_crash")
        self.assertTrue(str(sig or "").startswith("vmwp-crash:"))

    def test_classify_case_non_numeric_params_no_crash(self) -> None:
        out = oracle.classify_case(
            {"target": "synthvid", "params": {"msg_type": None}},
            {"host_signal": "host_wedge"},
            None,
            {"target": "synthvid"},
        )
        self.assertEqual(out["verdict"], "host_wedge")

    def test_check_l1_storage_non_dict_status(self) -> None:
        class B:
            def l1_storage_status(self):
                return []

        res = maintenance.check_l1_storage(B())
        self.assertFalse(res.get("ok", True))

    def test_validate_ops_invalid_sleep_threads_raise_valueerror(self) -> None:
        schema = {"target": "x", "resources": ["channel"]}
        for op in ({"op": "sleep", "ms": None}, {"op": "sleep", "ms": "abc"},
                   {"op": "thread", "threads": None}, {"op": "thread", "threads": "abc"}):
            with self.assertRaises(ValueError):
                mutator.validate_ops([op], schema)

    def test_assess_non_dict_actual_blocks(self) -> None:
        out = sensitivity.assess(
            "none", {"profile": "none", "pageheap": [], "verifier": []}
        )
        self.assertTrue(out["match"])

    def test_parse_sensitivity_query_tolerates_bad_shapes(self) -> None:
        out = sensitivity.parse_sensitivity_query({"ifeo": [], "verify_drivers": None})
        self.assertEqual(out["profile"], "none")
        out2 = sensitivity.parse_sensitivity_query(["bad"])  # type: ignore[arg-type]
        self.assertEqual(out2["profile"], "none")

    def test_session_close_action_removes_from_manager(self) -> None:
        mgr = session.SessionManager()
        try:
            sid = mgr.open("synthvid", "l2", idle_ttl_s=5.0)["session_id"]
            closed = mgr.step(sid, "close", {})
            self.assertTrue(closed.get("closed"))
            self.assertEqual(mgr.stats()["active_sessions"], 0)
            with self.assertRaises(session.SessionError):
                mgr.get(sid)
        finally:
            mgr.close_all()


if __name__ == "__main__":
    unittest.main()
