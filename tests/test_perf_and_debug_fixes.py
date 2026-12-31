from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"
sys.path.insert(0, str(ROOT))


def _load_l2run():
    spec = importlib.util.spec_from_loader("hvlab_l2run_perf_test", loader=None)
    mod = importlib.util.module_from_spec(spec)
    code = (ROOT / "bin" / "hvlab-l2run").read_text(encoding="utf-8")
    exec(compile(code, "hvlab-l2run", "exec"), mod.__dict__)
    return mod


class PerfAndDebugFixesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("HVLAB_HARNESS_HOME", "HVLAB_BACKEND", "PYTHONPATH", "HVLAB_SSH_MULTIPLEX")
        }
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-perf-debug-")
        self.home = Path(self.tmp.name)
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)
        os.environ["HVLAB_BACKEND"] = "sim"
        os.environ["PYTHONPATH"] = str(ROOT)
        self.env = os.environ.copy()

    def tearDown(self) -> None:
        self.tmp.cleanup()
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def cli(self, *args: str) -> tuple[int, str, str]:
        r = subprocess.run(
            [str(HVLABCTL), *args],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
            cwd=str(ROOT),
        )
        return r.returncode, r.stdout, r.stderr

    def test_compact_json_strict_utf8_and_truncated_flag(self) -> None:
        from hyperv_harness.util import compact_json

        big_jp = {
            "ok": True,
            "job_id": "job-日本語-テスト-0123456789",
            "campaign": "camp-" + "あ" * 200,
            "state": "done",
            "error": "エラー:" + "詳細" * 400,
            "signals": [{"signature": "sig-" + "い" * 300, "path": "runs/" + "う" * 200}],
            "counts": {"negative": 100, "host_wedge": 2},
        }
        for limit in (2048, 512, 128, 64, 32):
            out = compact_json(big_jp, limit)
            self.assertLessEqual(len(out.encode("utf-8")), limit, f"limit={limit} got={len(out.encode())}")
            obj = json.loads(out)
            self.assertTrue(obj.get("truncated"), f"limit={limit} missing truncated: {out}")

        tiny = compact_json(big_jp, 16)
        self.assertLessEqual(len(tiny.encode("utf-8")), 16)

    def test_summary_json_corrupted_returns_error(self) -> None:
        from hyperv_harness import config, db, runner

        db.init_db()
        db.create_job("job-corrupt", "camp-c", "/tmp/c.yaml", "0" * 64, 1, str(self.home / "runs"))
        jdir = config.job_dir("job-corrupt")
        jdir.mkdir(parents=True, exist_ok=True)
        (jdir / "summary.json").write_text("{broken json", encoding="utf-8")
        out = runner.summary_json("job-corrupt")
        self.assertFalse(out["ok"])
        self.assertIn("corrupt", out["error"])

        rc, stdout, _ = self.cli("batch-summary", "job-corrupt")
        self.assertEqual(rc, 2)
        self.assertFalse(json.loads(stdout)["ok"])

    def test_inspect_case_rejects_legacy_ownership_conflict(self) -> None:
        from hyperv_harness import config, db, runner

        db.init_db()
        sha = "a" * 64
        db.create_job("job-new", "camp-own", "/tmp/c.yaml", "0" * 64, 1, str(self.home / "runs"))
        jdir = config.job_dir("job-new")
        jdir.mkdir(parents=True, exist_ok=True)
        case = {"index": 0, "case_id": sha[:16], "case_sha256": sha, "target": "synthvid", "params": {"msg_type": 1}}
        (jdir / "cases.jsonl").write_text(json.dumps(case) + "\n", encoding="utf-8")

        # Write a legacy verdict owned by a different job.
        legacy = config.runs_dir() / "camp-own" / sha
        legacy.mkdir(parents=True, exist_ok=True)
        (legacy / "verdict.json").write_text(
            json.dumps({"job_id": "job-old", "verdict": "negative", "case_sha256": sha}),
            encoding="utf-8",
        )
        res = runner.inspect_case("job-new", "0")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "ownership_conflict")
        self.assertEqual(res["owner_job_id"], "job-old")

    def test_inspect_latest_signal_max_bytes_and_cli_calls_recorded(self) -> None:
        (self.home / "campaigns").mkdir(parents=True, exist_ok=True)
        cases = self.home / "campaigns" / "sig.jsonl"
        cases.write_text(
            json.dumps({"target": "synthvid", "params": {"msg_type": 9, "declared_size": 0, "wire_len": 0, "_sim_verdict": "host_wedge"}})
            + "\n",
            encoding="utf-8",
        )
        camp = self.home / "campaigns" / "sig.yaml"
        camp.write_text(
            f"""
id: sig-bytes-test
target: synthvid
cases_from: {cases}
cases: 1
batch: 1
per_case_timeout_s: 1
sensitivity: none
oracle: {{known_signatures: [], collect_dumps: false}}
""",
            encoding="utf-8",
        )
        rc, out, err = self.cli("go", str(camp), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        job_id = json.loads(out)["job_id"]

        rc, out, err = self.cli("inspect", "--latest-signal", "--max-bytes", "1024")
        self.assertEqual(rc, 0, out + err)
        self.assertLessEqual(len(out.encode("utf-8")), 1024)
        self.assertTrue(json.loads(out)["ok"])

        cdir = next(p for p in (self.home / "runs" / "sig-bytes-test" / job_id).iterdir() if p.is_dir())
        rc, out, err = self.cli("triage", str(cdir), "--max-bytes", "1024")
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(json.loads(out)["ok"])

        conn = sqlite3.connect(self.home / ".state" / "state.db")
        rows = conn.execute("SELECT command, output_bytes FROM cli_calls").fetchall()
        conn.close()
        by_cmd = {r[0]: r[1] for r in rows}
        self.assertGreater(by_cmd.get("inspect", 0), 0)
        self.assertGreater(by_cmd.get("triage", 0), 0)

    def test_l1_refined_verdict_populates_signal_repro(self) -> None:
        from hyperv_harness import db, runner

        db.init_db()
        cfg = {"id": "refine-repro", "target": "synthvid", "sensitivity": "none"}
        state: dict = {"summary_signals": []}
        case = {"index": 0, "case_id": "c0", "case_sha256": "r" * 64, "target": "synthvid", "params": {"msg_type": 2}}
        result = {"rc": 0, "error": "", "status": {}}
        neg = {"verdict": "negative", "signature": None, "known": False, "new_signal": False, "is_signal": False, "reason": ""}
        wedge = {
            "verdict": "host_wedge",
            "signature": "synthvid-wedge-msg2-decl0-wire0",
            "signature_v1": "sigv1-aaa",
            "known": False,
            "new_signal": True,
            "is_signal": True,
            "reason": "l1 delta",
        }
        bug = {
            "verdict": "host_bugcheck",
            "signature": "host-bugcheck:0x0000000a",
            "signature_v1": "sigv1-bbb",
            "known": False,
            "new_signal": True,
            "is_signal": True,
            "reason": "bugcheck",
        }
        runner.record_case("job-ref", cfg, case, result, neg, state)
        runner.record_case("job-ref", cfg, case, result, wedge, state)
        runner.record_case("job-ref", cfg, case, result, bug, state)

        # Internal underscore caches must not be persisted into state.json.
        db.create_job("job-ref", "refine-repro", "/tmp/r.yaml", "0" * 64, 1, str(self.home / "runs"))
        runner.save_job_state("job-ref", state)
        disk_state = json.loads((self.home / ".state" / ".." / "jobs" / "job-ref" / "state.json").resolve().read_text())
        self.assertFalse(any(k.startswith("_") for k in disk_state))

        self.assertEqual(state["signal_repro"]["synthvid-wedge-msg2-decl0-wire0"]["attempts"], 1)
        self.assertEqual(state["signal_repro"]["synthvid-wedge-msg2-decl0-wire0"]["successes"], 1)
        self.assertEqual(state["signal_repro"]["host-bugcheck:0x0000000a"]["attempts"], 1)
        self.assertEqual(state["signal_repro"]["host-bugcheck:0x0000000a"]["successes"], 1)

        runner._append_final_summary("job-ref", cfg, state, "done")
        summary = json.loads((self.home / "jobs" / "job-ref" / "summary.json").read_text())
        detail_sigs = {d["signature"] for d in summary["new_signature_detail"]}
        self.assertIn("synthvid-wedge-msg2-decl0-wire0", detail_sigs)
        self.assertIn("host-bugcheck:0x0000000a", detail_sigs)

    def test_cancelled_job_exception_writes_summary_cleanly(self) -> None:
        from hyperv_harness import db, runner

        db.init_db()
        camp = self.home / "cancel-exc.yaml"
        camp.write_text(
            """
id: cancel-exc
target: synthvid
cases: 2
batch: 2
per_case_timeout_s: 1
sensitivity: none
""",
            encoding="utf-8",
        )
        job = runner.create_job(camp, detach=False, run_inline=True)
        jid = job["job_id"]
        # Simulate cancellation occurring right as load_campaign/preflight raises.
        def _fail_and_cancel(*a, **kw):
            db.update_job(jid, state="cancelled")
            raise RuntimeError("boom after cancel")

        with mock.patch.object(runner, "get_backend", side_effect=_fail_and_cancel):
            rc = runner.run_job(jid)
        self.assertEqual(rc, 0)
        summary = json.loads((self.home / "jobs" / jid / "summary.json").read_text())
        self.assertEqual(summary["state"], "cancelled")
        self.assertEqual(summary["campaign"], "cancel-exc")

    def test_run_controls_batched_and_aborts_on_wedge(self) -> None:
        from hyperv_harness.runner import run_controls

        pos = self.home / "pos.json"
        neg = self.home / "neg.json"
        pos.write_text(json.dumps({"msg_type": 1, "declared_size": 4}))
        neg.write_text(json.dumps({"msg_type": 1, "declared_size": -1}))
        cfg = {
            "target": "synthvid",
            "_schema": {"defaults": {"msg_type": 5, "declared_size": 0}},
            "controls": {"positive": str(pos), "negative": str(neg), "probe_field": "declared_size"},
        }

        class BatchBackend:
            def __init__(self, results):
                self.calls = 0
                self.batch_sizes: list[int] = []
                self._results = results

            def iter_execute_batch(self, job_id, cfg, cases, batch_idx):
                self.calls += 1
                self.batch_sizes.append(len(cases))
                for c, r in zip(cases, self._results):
                    yield {**r, "case_sha256": c["case_sha256"]}

        b = BatchBackend([
            {"rc": 0, "error": "", "status": {"declared_size": 4}},
            {"rc": 22, "error": "rejected", "status": {}},
            {"rc": 0, "error": "", "status": {"declared_size": 5}},
        ])
        out = run_controls("job-b", cfg, b)
        self.assertTrue(out["ok"])
        self.assertEqual(b.calls, 1)
        self.assertEqual(b.batch_sizes, [3])

        # Abort on wedge: remaining controls must not execute.
        b2 = BatchBackend([
            {"rc": 124, "timed_out": True, "host_signal": "host_wedge"},
            {"rc": 22, "error": "should not run"},
            {"rc": 0, "error": ""},
        ])
        out2 = run_controls("job-b2", cfg, b2)
        self.assertFalse(out2["ok"])
        self.assertEqual(out2["positive"], "fail")
        self.assertEqual(out2["negative"], "fail")
        self.assertEqual(out2["probe"], "fail")

    def test_db_cache_handles_home_switch_and_recreation(self) -> None:
        from hyperv_harness import db

        db.init_db()
        db.create_job("job-1", "c1", "/tmp/1.yaml", "0" * 64, 1, str(self.home))
        self.assertIsNotNone(db.get_job("job-1"))

        # Delete DB file and verify _connect detects inode change/recreation.
        db_file = self.home / ".state" / "state.db"
        db_file.unlink()
        db.init_db()
        self.assertIsNone(db.get_job("job-1"))
        db.create_job("job-2", "c2", "/tmp/2.yaml", "0" * 64, 1, str(self.home))
        self.assertIsNotNone(db.get_job("job-2"))

        # Switch HVLAB_HARNESS_HOME.
        with tempfile.TemporaryDirectory() as other:
            os.environ["HVLAB_HARNESS_HOME"] = other
            db.init_db()
            self.assertIsNone(db.get_job("job-2"))
            db.create_job("job-3", "c3", "/tmp/3.yaml", "0" * 64, 1, other)
            self.assertIsNotNone(db.get_job("job-3"))

    def test_oracle_registry_cache_invalidation(self) -> None:
        from hyperv_harness import oracle

        reg = self.home / "signatures.yaml"
        reg.write_text("signatures:\n  - signature: sig-a\n", encoding="utf-8")
        r1 = oracle.load_registry(reg)
        self.assertIn("sig-a", r1)
        # Mutate return value must not pollute cache.
        r1["polluted"] = {}
        r2 = oracle.load_registry(reg)
        self.assertNotIn("polluted", r2)
        # Update file -> cache invalidates (size changes).
        reg.write_text("signatures:\n  - signature: sig-a\n  - signature: sig-b\n", encoding="utf-8")
        r3 = oracle.load_registry(reg)
        self.assertIn("sig-b", r3)

    def test_l2run_find_drm_device_checks_exists(self) -> None:
        src = (ROOT / "bin" / "hvlab-l2run").read_text(encoding="utf-8")
        self.assertIn('(Path("/sys/bus/vmbus/devices") / SYNTHVID_DEV).exists()', src)
        self.assertIn("def find_vmbus_device_for_driver(", src)
        self.assertIn('unbind_driver == "hyperv_drm"', src)

    def test_l2run_case_worker_reuses_child_and_times_out(self) -> None:
        mod = _load_l2run()
        # Use a tiny fake worker script that records PID + received keys.
        fake_worker = self.home / "fake_worker.py"
        fake_worker.write_text(
            """
import json, os, sys, time
last = {}
for line in sys.stdin:
    req = json.loads(line)
    if req.get("sleep"):
        time.sleep(req["sleep"])
    written = []
    for k, v in req.items():
        if k.startswith("_") or k == "sleep":
            continue
        if last.get(k) != str(v):
            last[k] = str(v)
            written.append(k)
    print(json.dumps({"ok": True, "pid": os.getpid(), "written": written}), flush=True)
""",
            encoding="utf-8",
        )
        w = mod.CaseWorker(script_path=str(fake_worker))
        try:
            rc1, _, to1 = w.apply("synthvid", {"a": 1, "b": 2}, 2000)
            self.assertEqual((rc1, to1), (0, False))
            pid1 = w._proc.pid
            rc2, _, to2 = w.apply("synthvid", {"a": 1, "b": 3}, 2000)
            self.assertEqual((rc2, to2), (0, False))
            self.assertEqual(w._proc.pid, pid1)  # reused same worker process
            # Timeout kills worker cleanly.
            rc3, err3, to3 = w.apply("synthvid", {"sleep": 5}, 150)
            self.assertEqual((rc3, to3), (124, True))
            self.assertIn("timeout", err3)
            self.assertIsNone(w._proc)
        finally:
            w.close()

    def test_l2run_worker_skips_unchanged_params_and_resets(self) -> None:
        fake_sys = self.home / "sys_module"
        param_dir = fake_sys / "hvcall_fuzz" / "parameters"
        param_dir.mkdir(parents=True)
        for p in ("code", "fast", "trigger"):
            (param_dir / p).write_text("0", encoding="utf-8")

        # Run real hvlab-l2run --worker with module_param_dir redirected via wrapper.
        wrapper = self.home / "wrap_worker.py"
        wrapper.write_text(
            f"""
import importlib.util, sys
spec = importlib.util.spec_from_loader("l2r", loader=None)
mod = importlib.util.module_from_spec(spec)
exec(compile(open({str(ROOT / 'bin' / 'hvlab-l2run')!r}).read(), "hvlab-l2run", "exec"), mod.__dict__)
from pathlib import Path
writes = []
orig_wp = mod.write_param
def track_wp(module, key, value):
    writes.append((key, value))
    return orig_wp(module, key, value)
mod.module_param_dir = lambda m: Path({str(fake_sys)!r}) / m / "parameters"
mod.write_param = track_wp
# Wrap stdout to also report writes in test isn't needed; test file log.
orig_orig = track_wp
def log_wp(module, key, value):
    with open({str(self.home / 'writes.log')!r}, "a") as lf:
        lf.write(f"{{key}}={{value}}\\n")
    return orig_orig(module, key, value)
mod.write_param = log_wp
raise SystemExit(mod.worker_loop())
""",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(wrapper)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            for req in (
                {"_cmd": "apply", "_target": "hvcall", "code": 1, "fast": 0},
                {"_cmd": "apply", "_target": "hvcall", "code": 1, "fast": 0},
                {"_cmd": "apply", "_target": "hvcall", "code": 2, "fast": 0},
                {"_cmd": "cleanup", "_target": "hvcall", "defaults": {"code": 1, "fast": 0}},
            ):
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                resp = json.loads(proc.stdout.readline())
                self.assertTrue(resp["ok"], resp)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            proc.wait(timeout=5)
        logged = (self.home / "writes.log").read_text().splitlines()
        self.assertEqual(
            logged,
            [
                "code=1", "fast=0", "trigger=1",
                "trigger=1",  # code and fast skipped
                "code=2", "trigger=1",  # only code rewritten
                "code=1",  # cleanup rewrote only code
            ],
        )

    def test_ssh_preflight_uses_embedded_sensitivity_and_no_fd_leak(self) -> None:
        from hyperv_harness.backend import SSHBackend

        fake = self.home / "fake-ssh"
        log_file = self.home / "ssh_calls.log"
        fake.write_text(
            f"""#!/bin/sh
host=""
for a in "$@"; do
  case "$a" in hvlab-l1|hvlab-l2) host="$a";; esac
done
echo "$host" >> {log_file}
if [ "$host" = "hvlab-l1" ]; then
  epoch=$(date -u +%s)
  printf '{{"ts":"2026-12-29T00:00:00Z","epoch":%s,"vm_state":"Running","vm_status":"OK","secureboot":"Off","vmms":[{{"id":1}}],"vmwp":[{{"id":2}}],"build":"26100.34034","disk_free_gb":100,"checkpoints":[],"sensitivity_raw":{{"ifeo":{{"vmwp.exe":null,"vmms.exe":null}},"verify_drivers":"","verify_driver_level":"0"}}}}\\n' "$epoch"
else
  cat >/dev/null
  echo "TS=$(date -u +%s)"
  echo "KERNEL=6.8.0-139-generic"
  echo "UPTIME=10.0"
  echo "SUDO=ok"
  echo "SB=SecureBoot disabled"
  echo "MODULES=ok"
  echo "DISK_GB=50.0"
fi
""",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        os.environ["HVLAB_SSH_BIN"] = str(fake)
        os.environ["HVLAB_SSH_MULTIPLEX"] = "0"
        b = SSHBackend()
        res = b.preflight()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["details"]["sensitivity"]["profile"], "none")
        calls = log_file.read_text().splitlines()
        self.assertEqual(calls.count("hvlab-l1"), 1)
        self.assertEqual(calls.count("hvlab-l2"), 1)

        # Verify iter_execute_batch cleans up staging tar and dir.
        fake_l2 = self.home / "fake_l2.py"
        fake_l2.write_text(
            'import json, sys\nsys.stdin.buffer.read()\n'
            'print(json.dumps({"_setup_done": True}), flush=True)\n'
            'print(json.dumps({"index": 0, "case_id": "a", "case_sha256": "' + "a" * 64 + '", "rc": 0, "timed_out": False}), flush=True)\n',
            encoding="utf-8",
        )
        b2 = SSHBackend.__new__(SSHBackend)
        b2._base = [sys.executable, str(fake_l2)]
        b2._mux_enabled = False
        cases = [{"index": 0, "case_id": "a", "case_sha256": "a" * 64, "target": "synthvid", "params": {}}]
        out = list(b2.iter_execute_batch("job-stage-clean", {"target": "synthvid", "per_case_timeout_s": 3}, cases, 0))
        self.assertEqual(len(out), 1)
        staging = self.home / "jobs" / "job-stage-clean" / "staging"
        self.assertFalse((staging / "batch_0.tar.gz").exists())
        self.assertFalse((staging / "batch_0").exists())


if __name__ == "__main__":
    unittest.main()
