from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from hyperv_harness import config, db, runner
from hyperv_harness.adaptive import AdaptiveExplorer
from hyperv_harness.archive import Archive, novelty_key
from hyperv_harness.backend import L2Session, SSHBackend
from hyperv_harness.mutator import _apply_op, effective_param_sig, load_schema, load_seeds, mutate_batch

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"


def _load_l2run():
    spec = importlib.util.spec_from_loader("hvlab_l2run_v2", loader=None)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    code = (ROOT / "bin" / "hvlab-l2run").read_text(encoding="utf-8")
    exec(compile(code, "hvlab-l2run", "exec"), mod.__dict__)
    return mod


class TestHarnessV2Perf(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="hvlab-v2-")
        self.home = Path(self._td.name)
        self._env = os.environ.copy()
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)
        os.environ["HVLAB_BACKEND"] = "sim"
        db.init_db()

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._env)
        self._td.cleanup()

    def test_python_case_worker_reuses_process_and_captures_exit(self) -> None:
        mod = _load_l2run()
        script = self.home / "surf.py"
        script.write_text(
            """
import json, os, sys, time
def main():
    p = json.loads(sys.stdin.read() or "{}")
    if p.get("sleep"):
        time.sleep(p["sleep"])
    rc = int(p.get("rc", 0))
    ok = (rc == 0)
    sys.stdout.write(json.dumps({"ok": ok, "error": "" if ok else "bad", "status": {"pid": os.getpid(), "val": p.get("val")}}) + "\\n")
    sys.stdout.flush()
    raise SystemExit(rc)
""",
            encoding="utf-8",
        )
        w = mod.PythonCaseWorker(str(script), runner_script=str(ROOT / "bin" / "hvlab-l2run"))
        try:
            r1 = w.run({"val": 10}, 2000)
            self.assertEqual(r1["rc"], 0)
            pid1 = r1["status"]["pid"]
            r2 = w.run({"val": 20, "rc": 22}, 2000)
            self.assertEqual(r2["rc"], 22)
            self.assertEqual(r2["status"]["pid"], pid1)
            r3 = w.run({"sleep": 5}, 150)
            self.assertTrue(r3["timed_out"])
            self.assertEqual(r3["rc"], 124)
            r4 = w.run({"val": 30}, 2000)
            self.assertEqual(r4["rc"], 0)
            self.assertNotEqual(r4["status"]["pid"], pid1)
        finally:
            w.close()

    def test_l2run_serve_mode_reuses_setup_across_batches(self) -> None:
        setup_count_file = self.home / "setup_count.txt"
        wrapper = self.home / "serve_wrap.py"
        surf = self.home / "dummy_surf.py"
        surf.write_text(
            """
import json, sys
def main():
    p = json.loads(sys.stdin.read() or "{}")
    sys.stdout.write(json.dumps({"ok": True, "status": {"opened": "1", "op": p.get("op", "x")}}) + "\\n")
    raise SystemExit(0)
""",
            encoding="utf-8",
        )
        wrapper.write_text(
            f"""
import argparse, importlib.util, json, sys
from pathlib import Path
spec = importlib.util.spec_from_loader("l2r", loader=None)
mod = importlib.util.module_from_spec(spec)
exec(compile(open({str(ROOT / 'bin' / 'hvlab-l2run')!r}).read(), "hvlab-l2run", "exec"), mod.__dict__)
mod.__dict__["__file__"] = {str(ROOT / 'bin' / 'hvlab-l2run')!r}
mod.SPEC.update({{"name": "dummy", "module_name": "dummy_surf", "module_file": "dummy_surf.py", "l2": {{"runner": "python", "opened_param": "opened"}}}})
mod.dmesg_clear = lambda: None
mod.dmesg_lines = lambda: []
def fake_setup(target, mdir, timeout_ms=30000):
    p = Path({str(setup_count_file)!r})
    n = int(p.read_text()) if p.exists() else 0
    p.write_text(str(n + 1))
    return True, "", ""
mod.setup_module = fake_setup
mod.teardown_module = lambda t, d: None
args = argparse.Namespace(
    target="dummy",
    module_dir={str(self.home)!r},
    progress={str(self.home / 'prog.jsonl')!r},
    results={str(self.home / 'res.jsonl')!r},
    artifact_dir={str(self.home / 'art')!r},
    job="j1",
    per_case_timeout_ms=2000,
    setup_timeout_ms=5000,
    fast_io=True,
)
raise SystemExit(mod.serve_loop(args))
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
            setup_msg = json.loads(proc.stdout.readline())
            self.assertTrue(setup_msg.get("_setup_done"))
            for b in (0, 1):
                req = {
                    "_cmd": "run_batch",
                    "batch": str(b),
                    "cases": [
                        {"index": b * 2, "case_id": f"c{b}0", "case_sha256": f"{b}0" * 32, "target": "dummy", "params": {"op": "a"}},
                        {"index": b * 2 + 1, "case_id": f"c{b}1", "case_sha256": f"{b}1" * 32, "target": "dummy", "params": {"op": "b"}},
                    ],
                    "fast_io": True,
                }
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                got = []
                while True:
                    msg = json.loads(proc.stdout.readline())
                    if msg.get("_batch_done"):
                        break
                    got.append(msg)
                self.assertEqual(len(got), 2)
                self.assertTrue(all(r["rc"] == 0 for r in got))
            proc.stdin.write('{"_cmd":"shutdown"}\n')
            proc.stdin.flush()
            self.assertTrue(json.loads(proc.stdout.readline()).get("_shutdown_ok"))
        finally:
            for st in (proc.stdin, proc.stdout, proc.stderr):
                if st and not st.closed:
                    st.close()
            proc.wait(timeout=5)
        self.assertEqual(setup_count_file.read_text(), "1")
        # Fast-io skipped creating artifact subdirs for clean rc=0 cases.
        self.assertFalse((self.home / "art").exists())

    def test_ssh_collect_fast_clean_vs_dirty(self) -> None:
        b = SSHBackend.__new__(SSHBackend)
        b.vm_name = "HVLab-L2"
        b.guest = {"id": "l2"}
        b._l1_cursors = None
        b._l1_ps_session = None
        b._session_stats = {"l1_fast_collect_hits": 0, "l1_full_collect_calls": 0}
        prev = {"l1": {"vmms_pids": [100], "vmwp_pids": [200]}}
        full_calls = []

        def fake_full(**kw):
            full_calls.append(kw)
            return {"l1": {"vm_state": "Running", "vmms_pids": [100], "vmwp_pids": [200], "events": [{"id": 123}], "dump_files": []}}

        b.collect = fake_full  # type: ignore[method-assign]
        # First call initializes cursors (clean hit).
        b._ps_json = lambda *a, **kw: {  # type: ignore[method-assign]
            "vm_name": "HVLab-L2", "vm_state": "Running",
            "vmms": [{"id": 100}], "vmwp": [{"id": 200}], "vmcompute": [],
            "latest_record_ids": {"System": 10}, "dirty_logs": [], "new_dump_count": 0,
        }
        r1 = b.collect_fast(last_collect=prev)
        self.assertTrue(r1.get("fast_collect"))
        self.assertEqual(len(full_calls), 0)
        # Second call dirty log -> escalates to full collect.
        b._ps_json = lambda *a, **kw: {  # type: ignore[method-assign]
            "vm_name": "HVLab-L2", "vm_state": "Running",
            "vmms": [{"id": 100}], "vmwp": [{"id": 200}], "vmcompute": [],
            "latest_record_ids": {"System": 11}, "dirty_logs": ["System"], "new_dump_count": 0,
        }
        r2 = b.collect_fast(last_collect=r1)
        self.assertFalse(r2.get("fast_collect", False))
        self.assertEqual(len(full_calls), 1)
        self.assertEqual(b._session_stats["l1_fast_collect_hits"], 1)
        self.assertEqual(b._session_stats["l1_full_collect_calls"], 1)

    def test_db_guest_migration_and_batch_verdicts(self) -> None:
        legacy_dir = self.home / "legacy"
        legacy_dir.mkdir()
        with mock.patch.dict(os.environ, {"HVLAB_HARNESS_HOME": str(legacy_dir)}):
            old_db = legacy_dir / ".state" / "state.db"
            old_db.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(old_db))
            conn.executescript(
                """
                CREATE TABLE jobs (
                    job_id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL, yaml_path TEXT NOT NULL,
                    yaml_sha256 TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, runner_pid INTEGER,
                    resume_cursor INTEGER NOT NULL DEFAULT 0, cases_total INTEGER NOT NULL DEFAULT 0,
                    cases_done INTEGER NOT NULL DEFAULT 0, run_dir TEXT, error TEXT,
                    recoveries INTEGER NOT NULL DEFAULT 0, state_json TEXT
                );
                INSERT INTO jobs (job_id, campaign_id, yaml_path, yaml_sha256, state, created_at, updated_at)
                VALUES ('old-1', 'c', '/tmp/x.yaml', 'abc', 'done', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                """
            )
            conn.commit()
            conn.close()
            db.init_db()
            j = db.get_job("old-1")
            self.assertIsNotNone(j)
            self.assertEqual(j["guest"], "l2")
            db.create_job("new-2", "c2", "/tmp/y.yaml", "def", 5, str(legacy_dir), guest="l2-vtpm")
            db.record_verdicts_batch(
                "new-2",
                [
                    {"case_index": i, "case_sha256": f"{i:064x}", "case_id": f"c{i}", "verdict": "negative"}
                    for i in range(5)
                ],
            )
            j2 = db.get_job("new-2")
            self.assertEqual(j2["guest"], "l2-vtpm")
            self.assertEqual(j2["cases_done"], 5)

    def test_compact_storage_writes_negatives_jsonl_and_inspect_reads_it(self) -> None:
        camp = self.home / "compact-sim.yaml"
        camp.write_text(
            """
id: compact-sim
engine: unattended
target: synthvid
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {mode: structured, seed: 42}
storage: compact
cases: 12
batch: 6
per_case_timeout_s: 1
sensitivity: none
oracle: {known_signatures: [], collect_dumps: false}
""",
            encoding="utf-8",
        )
        job = runner.create_job(camp, detach=False, run_inline=True)
        jid = job["job_id"]
        rc = runner.run_job(jid)
        self.assertEqual(rc, 0)
        run_dir = self.home / "runs" / "compact-sim" / jid
        neg_file = run_dir / "negatives.jsonl"
        # At least one non-novel negative should be in negatives.jsonl or all novel got dirs.
        verdicts = db.job_verdicts(jid)
        self.assertEqual(len(verdicts), 12)
        if neg_file.exists():
            first_neg = json.loads(neg_file.read_text(encoding="utf-8").splitlines()[0])
            idx = str(first_neg["case"]["index"])
            insp = runner.inspect_case(jid, idx)
            self.assertTrue(insp["ok"], insp)
            self.assertEqual(insp["verdict"]["verdict"], "negative")

    def test_novelty_key_expanded_fields_and_timing_free(self) -> None:
        case = {"target": "uefi_vtpm"}
        v = {"verdict": "negative", "signature": None}
        k1 = novelty_key(case, {"rc": 0, "duration_ms": 5, "status": {"efi_status_name": "SUCCESS", "data_len": 4}}, v)
        k2 = novelty_key(case, {"rc": 0, "duration_ms": 9999, "status": {"efi_status_name": "SUCCESS", "data_len": 4}}, v)
        k3 = novelty_key(case, {"rc": 0, "duration_ms": 5, "status": {"efi_status_name": "NOT_FOUND", "data_len": 4}}, v)
        k4 = novelty_key(case, {"rc": 0, "duration_ms": 5, "status": {"efi_status_name": "SUCCESS", "data_len": 500}}, v)
        k5 = novelty_key(case, {"rc": 0, "status": {"efi_status_name": "SUCCESS", "data_len": 4}, "l2_dmesg": ["[12.345] vmbus: WARNING: ring full 0xffff"]}, v)
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotEqual(k1, k4)
        self.assertNotEqual(k1, k5)
        self.assertIn("dmesg=warning:vmbus", k5)

    def test_mutator_new_ops_and_adaptive_v2_features(self) -> None:
        schema = load_schema(ROOT / "schemas/synthvid.yaml")
        seeds = load_seeds(ROOT / "corpus/synthvid/valid-size", schema)
        import random
        rng = random.Random(7)
        for op in ("bitflip", "interesting_const", "havoc"):
            p = dict(seeds[0])
            self.assertTrue(_apply_op(p, schema, op, rng, pool=seeds))

        known_params = dict(seeds[0])
        known_params["msg_type"] = 0
        known_params["declared_size"] = 8
        known_params["wire_len"] = 16
        known_sig = effective_param_sig(known_params, schema)

        arch_seed = {"params": dict(seeds[0], msg_type=7), "is_signal": False, "key": "rare-key-1", "case_sha256": "x" * 64}
        exp = AdaptiveExplorer(
            schema, seeds, base_seed=99, archive_seeds=[arch_seed], known_wedge_sigs={known_sig}
        )
        self.assertEqual(exp.archive_seeds_loaded, 1)
        # Observe known wedge -> stays suppressed.
        exp.observe(
            {"params": dict(known_params, _strategy="int_edge")},
            {"rc": 124, "timed_out": True},
            {"verdict": "host_wedge", "signature": "synthvid-wedge-msg0-size8", "is_signal": True, "known": True},
            is_new_key=False,
            novelty_key="wedge-key",
        )
        self.assertIn(known_sig, exp.suppressed_sigs)
        # Simulate plateau for 2 batches -> havoc activates.
        exp.generate_next_batch([10, 11], 0)
        exp.observe({"params": dict(seeds[0], _strategy="int_edge")}, {"rc": 0}, {"verdict": "negative", "is_signal": False}, is_new_key=False, novelty_key="common")
        exp.generate_next_batch([12, 13], 1)
        exp.observe({"params": dict(seeds[0], _strategy="int_edge")}, {"rc": 0}, {"verdict": "negative", "is_signal": False}, is_new_key=False, novelty_key="common")
        exp.generate_next_batch([14, 15], 2)
        snap = exp.snapshot()
        self.assertTrue(snap["havoc_active"])
        self.assertGreaterEqual(snap["stagnant_batches"], 2)

        # Ensure exclude_sigs blocks known wedge in mutate_batch.
        batch = mutate_batch(schema, [known_params], 10, seed=1, exclude_sigs={known_sig})
        for c in batch:
            self.assertNotEqual(effective_param_sig(c["params"], schema), known_sig)

    def test_multi_guest_locking_concurrency_and_host_exclusion(self) -> None:
        barrier = threading.Barrier(2, timeout=2.0)
        both_inside = []

        def hold(gid: str) -> None:
            with runner.guest_lock(gid):
                barrier.wait()
                both_inside.append(gid)

        t1 = threading.Thread(target=hold, args=("l2",))
        t2 = threading.Thread(target=hold, args=("l2-vtpm",))
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        self.assertEqual(sorted(both_inside), ["l2", "l2-vtpm"])

        # Same-guest locks serialize; lab_lock blocks guest_lock.
        events: list[str] = []
        entered = threading.Event()

        def host_holder() -> None:
            with runner.lab_lock():
                events.append("host_in")
                entered.set()
                time.sleep(0.2)
                events.append("host_out")

        def guest_waiter() -> None:
            entered.wait()
            with runner.guest_lock("l2"):
                events.append("guest_in")

        th = threading.Thread(target=host_holder)
        tg = threading.Thread(target=guest_waiter)
        th.start()
        tg.start()
        th.join(timeout=3.0)
        tg.join(timeout=3.0)
        self.assertEqual(events, ["host_in", "host_out", "guest_in"])

    def test_hvlabctl_bench_sim(self) -> None:
        camp = self.home / "bench-src.yaml"
        camp.write_text(
            """
id: bench-src
engine: unattended
target: synthvid
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {mode: structured, seed: 7}
cases: 20
batch: 10
per_case_timeout_s: 1
sensitivity: none
oracle: {known_signatures: [], collect_dumps: false}
""",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT)
        r = subprocess.run(
            [str(HVLABCTL), "bench", str(camp), "--cases", "16", "--batch", "8", "--storage", "compact", "--guest", "l2-vtpm"],
            capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = json.loads(r.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["guest"], "l2-vtpm")
        self.assertEqual(out["cases_done"], 16)
        self.assertEqual(out["metrics"]["storage_mode"], "compact")
        self.assertIn("exec_cases_per_min", out["metrics"])
        self.assertIn("batch", out["phases"])


if __name__ == "__main__":
    unittest.main()
