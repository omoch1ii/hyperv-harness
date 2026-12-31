from __future__ import annotations

import errno
import importlib.util
import json
import os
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
    spec = importlib.util.spec_from_loader("hvlab_l2run_harden", loader=None)
    mod = importlib.util.module_from_spec(spec)
    code = (ROOT / "bin" / "hvlab-l2run").read_text(encoding="utf-8")
    exec(compile(code, "hvlab-l2run", "exec"), mod.__dict__)
    return mod


class EngineeringHardeningTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("HVLAB_HARNESS_HOME", "HVLAB_BACKEND", "PYTHONPATH")
        }
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-harden-")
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

    def cli(self, *args: str, timeout: float = 60.0) -> tuple[int, str, str]:
        r = subprocess.run(
            [str(HVLABCTL), *args],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=timeout,
            cwd=str(ROOT),
        )
        return r.returncode, r.stdout, r.stderr

    def _write_camp(self, name: str, cases: int = 4, batch: int = 2) -> Path:
        p = self.home / f"{name}.yaml"
        p.write_text(
            f"""
id: {name}
target: synthvid
cases: {cases}
batch: {batch}
per_case_timeout_s: 1
sensitivity: none
oracle: {{known_signatures: [], collect_dumps: false}}
""",
            encoding="utf-8",
        )
        return p

    def test_go_exports_valid_audit_manifest_and_timings_and_time_sync(self) -> None:
        from hyperv_harness.evidence import audit

        camp = self._write_camp("audit-e2e", cases=3, batch=3)
        rc, out, err = self.cli("go", str(camp), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        jid = data["job_id"]
        run_dir = self.home / "runs" / "audit-e2e" / jid
        mpath = run_dir / "archive-manifest.json"
        self.assertTrue(mpath.exists(), f"missing {mpath}")

        report = audit(run_dir)
        self.assertTrue(report["ok"], report["diagnostics"])
        self.assertEqual(report["completeness"], "complete")
        self.assertEqual(report["integrity"], "verified")
        self.assertEqual(report["counts"]["attribution"].get("linked"), 3)

        # timings.jsonl contains phase entries.
        timings_path = self.home / "jobs" / jid / "timings.jsonl"
        self.assertTrue(timings_path.exists())
        phases = {json.loads(line)["phase"] for line in timings_path.read_text().splitlines() if line.strip()}
        for expected in ("preflight", "sensitivity", "controls", "baseline", "batch", "audit_manifest"):
            self.assertIn(expected, phases)

        # manifest.json includes time_sync from preflight.
        manifest = json.loads((self.home / "jobs" / jid / "manifest.json").read_text())
        self.assertIn("time_sync", manifest)
        self.assertTrue(manifest["time_sync"]["ok"])

    def test_timing_records_are_best_effort_and_use_their_own_timestamp(self) -> None:
        from hyperv_harness import config
        from hyperv_harness.telemetry import record_phase

        job = config.job_dir("telemetry")
        job.parent.mkdir()
        job.write_text("blocks directory creation", encoding="utf-8")
        record_phase("telemetry", "write", 1.0)
        job.unlink()

        record_phase("telemetry", "invalid_duration", float("nan"))
        record_phase("telemetry", "invalid_metadata", 1.0, count=float("inf"))
        record_phase("telemetry", "invalid_metadata", 1.0, count=object())
        with mock.patch("hyperv_harness.telemetry.iso", return_value="2026-12-30T00:00:00Z"):
            record_phase("telemetry", "write", 1.23456, ts="invalid", ok=True)

        lines = (job / "timings.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0]), {
            "ts": "2026-12-30T00:00:00Z",
            "phase": "write",
            "duration_s": 1.2346,
            "ok": True,
        })

    def test_corrupted_jsonl_detection_and_progress_warning(self) -> None:
        from hyperv_harness.util import last_progress_by_index, read_jsonl_checked

        p = self.home / "progress.jsonl"
        p.write_text(
            json.dumps({"phase": "done", "index": 0}) + "\n"
            + "{not valid json\n"
            + "[1, 2, 3]\n"
            + json.dumps({"phase": "done", "index": 1}) + "\n",
            encoding="utf-8",
        )
        recs, errs = read_jsonl_checked(p)
        self.assertEqual(len(recs), 2)
        self.assertEqual([e["line"] for e in errs], [2, 3])
        warnings: list[str] = []
        by_idx = last_progress_by_index(p, warnings_out=warnings)
        self.assertEqual(set(by_idx.keys()), {0, 1})
        self.assertEqual(len(warnings), 1)
        self.assertIn("2 line(s)", warnings[0])

    def test_validate_command(self) -> None:
        valid = self._write_camp("val-ok", cases=5, batch=5)
        rc, out, err = self.cli("validate", str(valid))
        self.assertEqual(rc, 0, out + err)
        d = json.loads(out)
        self.assertTrue(d["ok"])
        self.assertEqual(d["cases_total"], 5)
        self.assertEqual(d["target"], "synthvid")

        bad = self.home / "val-bad.yaml"
        bad.write_text("id: bad\ntarget: synthvid\nengine: nope\n", encoding="utf-8")
        rc, out, err = self.cli("validate", str(bad))
        self.assertEqual(rc, 4, out + err)
        self.assertFalse(json.loads(out)["ok"])

    def test_prune_dry_run_and_real_and_jobs_filter(self) -> None:
        from hyperv_harness import config, db

        db.init_db()
        for i, (cid, st) in enumerate([
            ("alpha-camp", "done"),
            ("beta-camp", "done"),
            ("alpha-camp", "failed"),
        ]):
            jid = f"job-20261229T00000{i}Z-00000{i}"
            rdir = config.runs_dir() / cid / jid
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / "data.bin").write_bytes(b"x" * 1024)
            sdir = config.job_dir(jid) / "staging"
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "batch_0.tar.gz").write_bytes(b"y" * 512)
            db.create_job(jid, cid, "/tmp/c.yaml", "0" * 64, 1, str(rdir))
            db.update_job(jid, state=st, finished_at=f"2026-12-29T00:00:0{i}Z")
            time.sleep(0.01)

        # Create an active job that must NEVER be pruned.
        active_id = "job-20261229T000099Z-active"
        active_rdir = config.runs_dir() / "alpha-camp" / active_id
        active_rdir.mkdir(parents=True, exist_ok=True)
        (active_rdir / "keep.bin").write_bytes(b"z" * 128)
        db.create_job(active_id, "alpha-camp", "/tmp/c.yaml", "0" * 64, 1, str(active_rdir))

        # Filtered jobs query.
        rc, out, err = self.cli("jobs", "--campaign", "alpha", "--state", "done")
        self.assertEqual(rc, 0, out + err)
        jd = json.loads(out)
        self.assertEqual(jd["count"], 1)
        self.assertEqual(jd["jobs"][0]["campaign"], "alpha-camp")

        # Dry run reports candidates without deleting.
        rc, out, err = self.cli("prune", "--keep", "1", "--dry-run")
        self.assertEqual(rc, 0, out + err)
        dry = json.loads(out)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["pruned_count"], 2)
        self.assertEqual(dry["freed_bytes"], 2 * (1024 + 512))
        self.assertTrue((config.runs_dir() / "alpha-camp" / "job-20261229T000000Z-000000").exists())

        # Real prune deletes old terminal runs/staging, preserves active job.
        rc, out, err = self.cli("prune", "--keep", "1")
        self.assertEqual(rc, 0, out + err)
        real = json.loads(out)
        self.assertFalse(real["dry_run"])
        self.assertEqual(real["pruned_count"], 2)
        self.assertFalse((config.runs_dir() / "alpha-camp" / "job-20261229T000000Z-000000").exists())
        self.assertTrue(active_rdir.exists())

    def test_external_ps1_files_match_backend_constants(self) -> None:
        from hyperv_harness import backend

        ps_dir = ROOT / "hyperv_harness" / "ps"
        mapping = {
            "preflight.ps1": backend.PS_PREFLIGHT,
            "collect.ps1": backend.PS_COLLECT,
            "ensure_sb.ps1": backend.PS_ENSURE_SB,
            "ensure_checkpoint.ps1": backend.PS_ENSURE_CHECKPOINT,
            "checkpoint_restore.ps1": backend.PS_CHECKPOINT_RESTORE,
            "recover.ps1": backend.PS_RECOVER,
        }
        for fname, const in mapping.items():
            p = ps_dir / fname
            self.assertTrue(p.exists(), f"missing {p}")
            self.assertEqual(const, p.read_text(encoding="utf-8"))

    def test_queue_chaining_three_jobs(self) -> None:
        self.env["HVLAB_SIM_CASE_DELAY_MS"] = "30"
        jids = []
        for i in range(3):
            camp = self._write_camp(f"chain-{i}", cases=3, batch=1)
            rc, out, err = self.cli("submit", str(camp))
            self.assertEqual(rc, 0, out + err)
            jids.append(json.loads(out)["job_id"])
        for jid in jids:
            rc, out, err = self.cli("wait", jid, "--timeout", "60")
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(json.loads(out)["state"], "done", out)

    def test_mid_batch_cancel_stops_early(self) -> None:
        from hyperv_harness import db, runner

        camp = self._write_camp("mid-cancel", cases=50, batch=50)
        job = runner.create_job(camp, detach=False, run_inline=True)
        jid = job["job_id"]

        orig_record = runner.record_case
        calls = {"n": 0}

        def _cancel_after_12(*a, **kw):
            calls["n"] += 1
            res = orig_record(*a, **kw)
            if calls["n"] == 12:
                db.update_job(jid, state="cancelled")
            return res

        with mock.patch.object(runner, "record_case", side_effect=_cancel_after_12):
            runner.run_job(jid)
        jrow = db.get_job(jid)
        self.assertEqual(jrow["state"], "cancelled")
        self.assertLess(jrow["cases_done"], 50)

    def test_kmsg_reader_epipe_invalid_utf8_and_lseek_fallback(self) -> None:
        mod = _load_l2run()
        chunks = [
            OSError(errno.EPIPE, "overrun"),
            b"6,1,2500000,-;hello \xff\xfe world\n",
            BlockingIOError(errno.EAGAIN, "empty"),
        ]
        clear_chunks = [b"6,0,100,-;old\n", BlockingIOError(errno.EAGAIN, "empty")]

        def _fake_read(fd, n):
            src = clear_chunks if mode["clearing"] else chunks
            item = src.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

        mode = {"clearing": True}
        with mock.patch.object(mod.os, "open", return_value=99), \
             mock.patch.object(mod.os, "lseek", side_effect=OSError(errno.ESPIPE, "illegal seek")), \
             mock.patch.object(mod.os, "read", side_effect=_fake_read), \
             mock.patch.object(mod.os, "close"):
            kr = mod.KmsgReader("/dev/kmsg")
            kr.clear()
            mode["clearing"] = False
            lines = kr.read_lines()
            kr.close()
        self.assertEqual(len(lines), 1)
        self.assertIn("[    2.500000] hello", lines[0])

    def test_case_worker_restarts_after_unexpected_exit(self) -> None:
        mod = _load_l2run()
        flaky = self.home / "flaky_worker.py"
        flaky.write_text(
            """
import json, os, sys
count = 0
for line in sys.stdin:
    req = json.loads(line)
    if req.get("crash"):
        os._exit(1)
    print(json.dumps({"ok": True, "pid": os.getpid()}), flush=True)
""",
            encoding="utf-8",
        )
        w = mod.CaseWorker(script_path=str(flaky))
        try:
            rc1, _, _ = w.apply("synthvid", {"a": 1}, 2000)
            self.assertEqual(rc1, 0)
            rc2, err2, to2 = w.apply("synthvid", {"crash": True}, 2000)
            self.assertEqual((rc2, to2), (1, False))
            self.assertIn("exited", err2)
            # Next call must auto-restart the worker cleanly.
            rc3, _, to3 = w.apply("synthvid", {"a": 2}, 2000)
            self.assertEqual((rc3, to3), (0, False))
        finally:
            w.close()

    def test_bench_sim_script_runs_fast(self) -> None:
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "bench_sim.py")],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(ROOT),
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        d = json.loads(r.stdout)
        self.assertTrue(d["ok"])
        self.assertEqual(d["cases"], 200)
        self.assertGreater(d["cases_per_sec"], 100.0)

    def test_run_case_marks_cleanup_failed_when_opened_param_not_one(self) -> None:
        mod = _load_l2run()
        mod.SPEC = {
            "name": "balloon",
            "module_name": "hv_balloon_fuzz",
            "l2": {
                "runner": "kmod",
                "opened_param": "opened",
                "status_keys": ["opened"],
            },
        }
        case = {"index": 0, "case_id": "abc123", "case_sha256": "a" * 64, "params": {"msg_type": 1}}
        art_dir = self.home / "art"
        with (
            mock.patch.object(mod, "dmesg_clear"),
            mock.patch.object(mod, "dmesg_lines", return_value=[]),
            mock.patch.object(mod, "apply_params_child", return_value=(1, "[Errno 19] No such device", False)),
            mock.patch.object(mod, "read_status", return_value={"opened": "0"}),
        ):
            res = mod.run_case(case, "balloon", 1000, art_dir, fast_io=True)
        self.assertIs(res.get("cleanup_ok"), False)

        with (
            mock.patch.object(mod, "dmesg_clear"),
            mock.patch.object(mod, "dmesg_lines", return_value=[]),
            mock.patch.object(mod, "apply_params_child", return_value=(0, "", False)),
            mock.patch.object(mod, "read_status", return_value={"opened": "1"}),
        ):
            res_ok = mod.run_case(case, "balloon", 1000, art_dir, fast_io=True)
        self.assertNotIn("cleanup_ok", res_ok)

    def test_runner_recovers_on_channel_reinit_failure(self) -> None:
        from hyperv_harness import config, runner
        from hyperv_harness.backend import BackendError, SimBackend

        camp = self.home / "reinit_camp.yaml"
        camp.write_text(
            f"""id: reinit-recover-test
target: synthvid
grammar: {ROOT / "schemas" / "synthvid.yaml"}
seeds: {ROOT / "corpus" / "synthvid" / "valid-size"}
mutation: {{mode: structured, seed: 42}}
cases: 4
batch: 4
per_case_timeout_s: 3
sensitivity: none
controls:
  positive: {ROOT / "corpus" / "synthvid" / "valid-size" / "0001_init.json"}
  negative: {ROOT / "corpus" / "synthvid" / "controls" / "negative.json"}
  probe_field: msg_type
recovery:
  on_wedge: vmms_restart_resume
""",
            encoding="utf-8",
        )
        # Ensure we use a real existing seed file for positive control
        pos = next((ROOT / "corpus" / "synthvid" / "valid-size").glob("*.json"))
        camp.write_text(camp.read_text(encoding="utf-8").replace("0001_init.json", pos.name), encoding="utf-8")

        class _ReinitFailBackend(SimBackend):
            def __init__(self) -> None:
                super().__init__()
                self.failed_once = False
                self.recover_calls: list[str] = []

            def iter_execute_batch(self, job_id, campaign, cases, batch_idx):
                if batch_idx >= 0 and not self.failed_once:
                    self.failed_once = True
                    # Yield first case then simulate unrecoverable in-place channel rescind
                    first = list(super().iter_execute_batch(job_id, campaign, cases[:1], batch_idx))
                    yield first[0]
                    raise BackendError(
                        "L2 session batch error: reinit after cleanup failure: balloon channel not opened"
                    )
                yield from super().iter_execute_batch(job_id, campaign, cases, batch_idx)

            def recover(self, reason: str = "wedge", checkpoint: str | None = None):
                self.recover_calls.append(reason)
                return super().recover(reason=reason, checkpoint=checkpoint)

        fake_b = _ReinitFailBackend()
        with mock.patch("hyperv_harness.runner.get_backend", return_value=fake_b):
            job = runner.create_job(camp, detach=False, run_inline=True)
            rc = runner.run_job(job["job_id"])
        self.assertEqual(rc, 0)
        summary = json.loads((config.job_dir(job["job_id"]) / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["state"], "done")
        self.assertEqual(summary["cases_done"], 4)
        self.assertEqual(summary["recoveries"], 1)
        self.assertEqual(fake_b.recover_calls, ["wedge"])


if __name__ == "__main__":
    unittest.main()
