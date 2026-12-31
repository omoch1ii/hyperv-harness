from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"
HVLABMUT = ROOT / "bin" / "hvlabmut"
sys.path.insert(0, str(ROOT))

from hyperv_harness.mutator import generate_cases  # noqa: E402
from hyperv_harness import config, db  # noqa: E402


class HarnessTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {k: os.environ.get(k) for k in ("HVLAB_HARNESS_HOME", "HVLAB_BACKEND", "PYTHONPATH")}
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-test-")
        self.home = Path(self.tmp.name)
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)
        os.environ["HVLAB_BACKEND"] = "sim"
        os.environ["PYTHONPATH"] = str(ROOT)
        self.env = os.environ.copy()
        self.env.update(
            {
                "HVLAB_HARNESS_HOME": str(self.home),
                "HVLAB_BACKEND": "sim",
                "PYTHONPATH": str(ROOT),
            }
        )
        self.env.pop("HVLAB_SIM_PREFLIGHT_FAIL", None)
        self.env.pop("HVLAB_SIM_CASE_DELAY_MS", None)
        self.env.pop("HVLAB_SIM_BATCH_DELAY_MS", None)

    def tearDown(self) -> None:
        # Make sure no test runner outlives its temp state.
        for p in self.home.rglob("state.json"):
            try:
                st = json.loads(p.read_text())
                pid = st.get("runner_pid")
                if pid:
                    try:
                        os.kill(int(pid), 0)
                        os.kill(int(pid), signal.SIGKILL)
                    except OSError:
                        pass
            except Exception:
                pass
        self.tmp.cleanup()
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def cli(self, *args: str, env: dict | None = None, timeout: float = 30.0) -> tuple[int, str, str]:
        e = self.env.copy()
        if env:
            e.update(env)
        r = subprocess.run(
            [str(HVLABCTL), *args],
            capture_output=True,
            text=True,
            env=e,
            timeout=timeout,
            cwd=str(ROOT),
        )
        return r.returncode, r.stdout, r.stderr

    def json_cli(self, *args: str, env: dict | None = None, expect_rc: int | None = None) -> dict:
        rc, out, err = self.cli(*args, env=env)
        if expect_rc is not None:
            self.assertEqual(rc, expect_rc, f"rc={rc} out={out} err={err}")
        try:
            return json.loads(out)
        except json.JSONDecodeError as e:
            self.fail(f"non-JSON output rc={rc}: {out!r} stderr={err!r}: {e}")

    def write_campaign(
        self,
        name: str = "test-synthvid",
        *,
        target: str = "synthvid",
        cases: int = 10,
        batch: int = 10,
        seed: int = 1337,
        cases_from: str | None = None,
        checkpoint: str | None = None,
    ) -> Path:
        cdir = self.home / "campaigns"
        cdir.mkdir(parents=True, exist_ok=True)
        p = cdir / f"{name}.yaml"
        lines = [
            f"id: {name}",
            'hypothesis: "test hypothesis"',
            f"target: {target}",
            f"harness: {{name: {target}}}",
            f"grammar: schemas/{target}.yaml",
        ]
        if cases_from:
            lines.append(f"cases_from: {cases_from}")
        else:
            seeds = "corpus/synthvid/valid-size" if target == "synthvid" else "corpus/hvcall/baseline"
            lines.append(f"seeds: {seeds}")
            lines.append(f"mutation: {{mode: structured, seed: {seed}}}")
            lines.append(f"cases: {cases}")
        lines += [
            f"batch: {batch}",
            "per_case_timeout_s: 1",
            f"checkpoint: {checkpoint or 'null'}",
            "sensitivity: none",
            "oracle: {known_signatures: [synthvid-wedge-msg0-size8], collect_dumps: false}",
            "job: {detach: true, resume: true, summary_max_bytes: 2048}",
            "recovery: {on_wedge: vmms_restart_resume, on_known_signature: classify_and_continue, on_bugcheck: collect_then_restore}",
        ]
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    def wait_done(self, job_id: str, timeout: float = 30.0, env: dict | None = None) -> dict:
        rc, out, err = self.cli("wait", job_id, "--timeout", str(min(timeout, 60)), env=env, timeout=timeout + 5)
        self.assertEqual(rc, 0, f"wait failed: {out} {err}")
        self.assertLessEqual(len(out.encode()), 2048, f"wait output >2KB: {len(out.encode())}")
        return json.loads(out)

    def test_mutator_deterministic_and_hvcall(self) -> None:
        a = generate_cases(
            ROOT / "schemas/synthvid.yaml",
            ROOT / "corpus/synthvid/valid-size",
            100,
            seed=1337,
        )
        b = generate_cases(
            ROOT / "schemas/synthvid.yaml",
            ROOT / "corpus/synthvid/valid-size",
            100,
            seed=1337,
        )
        c = generate_cases(
            ROOT / "schemas/synthvid.yaml",
            ROOT / "corpus/synthvid/valid-size",
            100,
            seed=1338,
        )
        self.assertEqual(len(a), 100)
        self.assertEqual([x["case_sha256"] for x in a], [x["case_sha256"] for x in b])
        self.assertNotEqual([x["case_sha256"] for x in a], [x["case_sha256"] for x in c])
        self.assertTrue(all(len(x["case_sha256"]) == 64 for x in a))
        h = generate_cases(ROOT / "schemas/hvcall.yaml", ROOT / "corpus/hvcall/baseline", 20, seed=7)
        self.assertEqual(len(h), 20)
        self.assertEqual(h[0]["target"], "hvcall")
        # CLI generator works and writes valid JSONL.
        out = self.home / "mut.jsonl"
        r = subprocess.run(
            [
                str(HVLABMUT),
                "generate",
                "--schema",
                str(ROOT / "schemas/synthvid.yaml"),
                "--seeds",
                str(ROOT / "corpus/synthvid/valid-size"),
                "--count",
                "25",
                "--seed",
                "42",
                "--out",
                str(out),
            ],
            capture_output=True,
            text=True,
            env=self.env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(out.read_text().splitlines()), 25)
        self.assertLessEqual(len(r.stdout.encode()), 2048)

    def test_preflight_fail_closed(self) -> None:
        res = self.json_cli("preflight", env={"HVLAB_SIM_PREFLIGHT_FAIL": "1"})
        self.assertFalse(res["ok"])
        rc, out, err = self.cli("preflight", env={"HVLAB_SIM_PREFLIGHT_FAIL": "1"})
        self.assertNotEqual(rc, 0)
        self.assertLessEqual(len(out.encode()), 2048)
        res2 = self.json_cli("preflight", expect_rc=0)
        self.assertTrue(res2["ok"])

    def test_ssh_preflight_detects_stopped_vmms(self) -> None:
        fake = self.home / "fake-ssh"
        fake.write_text(
            """#!/bin/sh
host=""
for a in "$@"; do
  case "$a" in hvlab-l1|hvlab-l2) host="$a";; esac
done
if [ "$host" = "hvlab-l1" ]; then
  epoch=$(date -u +%s)
  printf '{"ts":"2026-12-29T00:00:00Z","epoch":%s,"vm_state":"Off","vm_status":"","secureboot":"On","vmms":[],"vmwp":[],"build":"26100.34034","disk_free_gb":100,"checkpoints":[]}\\n' "$epoch"
else
  cat >/dev/null
  echo "TS=$(date -u +%s)"
  echo "KERNEL=6.8.0-139-generic"
  echo "UPTIME=10.0"
  echo "SUDO=ok"
  echo "SB=SecureBoot enabled"
  echo "MODULES=ok"
  echo "DISK_GB=50.0"
fi
""",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        env = {
            "HVLAB_BACKEND": "ssh",
            "HVLAB_SSH_BIN": str(fake),
            "HVLAB_SSH_CONFIG": str(self.home / "no-such-ssh-config"),
        }
        rc, out, err = self.cli("preflight", env=env)
        self.assertNotEqual(rc, 0, f"preflight should fail: {out} {err}")
        res = json.loads(out)
        self.assertFalse(res["ok"])
        checks = {c["name"]: c["ok"] for c in res["checks"]}
        self.assertFalse(checks["vmms_running"])
        self.assertFalse(checks["vm_running"])
        self.assertFalse(checks["secureboot_off"])
        self.assertTrue(checks["ssh_l1"])
        self.assertTrue(checks["ssh_l2"])
        self.assertLessEqual(len(out.encode()), 2048)

    def test_submit_100_cases_artifacts_and_compact_output(self) -> None:
        yaml = self.write_campaign(
            "synthvid-100",
            cases=100,
            batch=50,
            seed=1337,
        )
        sub = self.json_cli("submit", str(yaml), expect_rc=0)
        self.assertLessEqual(len(json.dumps(sub).encode()), 2048)
        job_id = sub["job_id"]
        done = self.wait_done(job_id)
        self.assertEqual(done["state"], "done", done)
        self.assertEqual(done["cases_done"], 100)
        self.assertEqual(done["cases_total"], 100)
        # Every case has deterministic artifacts and a verdict.
        cases = [json.loads(x) for x in (self.home / "jobs" / job_id / "cases.jsonl").read_text().splitlines()]
        self.assertEqual(len(cases), 100)
        for c in cases[:10]:
            cdir = (self.home / "runs" / "synthvid-100" / job_id
                    / f"{c['index']:05d}-{c['case_sha256']}")
            for name in ("input.bin", "case.json", "verdict.json", "l2.log", "summary.md"):
                self.assertTrue((cdir / name).exists(), f"missing {name} in {cdir}")
            v = json.loads((cdir / "verdict.json").read_text())
            self.assertEqual(v["case_sha256"], c["case_sha256"])
            self.assertTrue(v["timestamp"].endswith("Z"))
            self.assertIn("input.bin", v["artifact_hashes"])
        summary = (self.home / "jobs" / job_id / "batch-summary.jsonl").read_text().splitlines()
        self.assertTrue(any(json.loads(x).get("type") == "summary" for x in summary))
        # status / batch-summary contract <= 2KB and no raw dmesg.
        rc, out, _ = self.cli("status", job_id)
        self.assertEqual(rc, 0)
        self.assertLessEqual(len(out.encode()), 2048)
        st = json.loads(out)
        self.assertEqual(st["cases_done"], 100)
        rc, out, _ = self.cli("batch-summary", job_id)
        self.assertEqual(rc, 0)
        self.assertLessEqual(len(out.encode()), 2048)
        self.assertNotIn("hvlab-sim: case completed", out)

    def test_known_wedge_recovery_continues(self) -> None:
        cases = [
            {"params": {"msg_type": 5}, "sim_verdict": "negative"},
            {"params": {"msg_type": 0, "declared_size": 8, "wire_len": 16}},
            {"params": {"msg_type": 5}, "sim_verdict": "negative"},
        ]
        (self.home / "campaigns").mkdir(parents=True, exist_ok=True)
        cf = self.home / "campaigns" / "explicit.json"
        cf.write_text(json.dumps(cases), encoding="utf-8")
        yaml = self.write_campaign("wedge-rec", cases_from=str(cf), batch=10)
        sub = self.json_cli("submit", str(yaml), expect_rc=0)
        job_id = sub["job_id"]
        done = self.wait_done(job_id)
        self.assertEqual(done["state"], "done", done)
        self.assertEqual(done["cases_done"], 3)
        self.assertEqual(done["counts"].get("host_wedge"), 1)
        self.assertEqual(done["counts"].get("negative"), 2)
        self.assertEqual(done["new_signals"], 0)  # known wedge is not a new signal
        self.assertEqual(done["recoveries"], 1)
        rec_files = list((self.home / "jobs" / job_id / "recoveries").glob("*.json"))
        self.assertEqual(len(rec_files), 1)
        rec = json.loads(rec_files[0].read_text())
        self.assertEqual(rec["result"]["ok"], True)
        # Evidence exists for the wedge case, and the third case still ran.
        cases = [json.loads(x) for x in (self.home / "jobs" / job_id / "cases.jsonl").read_text().splitlines()]
        wedge_case = cases[1]
        cdir = (self.home / "runs" / "wedge-rec" / job_id
                / f"{wedge_case['index']:05d}-{wedge_case['case_sha256']}")
        self.assertTrue((cdir / "l1_events.json").exists())
        verdicts = [
            json.loads((self.home / "runs" / "wedge-rec" / job_id
                        / f"{c['index']:05d}-{c['case_sha256']}" / "verdict.json").read_text())
            for c in cases
        ]
        self.assertEqual([v["verdict"] for v in verdicts], ["negative", "host_wedge", "negative"])
        self.assertEqual(verdicts[1]["signature"], "synthvid-wedge-msg0-size8")

    def test_detached_runner_survives_and_resume_after_kill(self) -> None:
        yaml = self.write_campaign(
            "resume-test",
            cases=12,
            batch=1,
        )
        env = {"HVLAB_SIM_CASE_DELAY_MS": "150"}
        sub = self.json_cli("submit", str(yaml), env=env, expect_rc=0)
        job_id = sub["job_id"]
        # Wait for the runner to make progress.
        pid = None
        deadline = time.time() + 10
        while time.time() < deadline:
            st = self.json_cli("status", job_id, env=env)
            job = db.get_job(job_id)
            pid = job.get("runner_pid") if job else None
            if st.get("cases_done", 0) >= 2:
                break
            time.sleep(0.1)
        self.assertIsNotNone(pid)
        self.assertTrue(db.runner_alive_for(pid, job_id), f"runner {pid} not alive")
        # Detached session (not the test process's session).
        self.assertNotEqual(os.getsid(int(pid)), os.getsid(0))
        os.kill(int(pid), signal.SIGKILL)
        # Wait until process is actually gone.
        deadline = time.time() + 5
        while time.time() < deadline and db.pid_alive(int(pid)):
            time.sleep(0.05)
        self.assertFalse(db.pid_alive(int(pid)))
        resumed = self.json_cli("jobs", "--resume", env=env, expect_rc=0)
        res_list = (resumed.get("resume") or {}).get("resumed", [])
        self.assertTrue(any(x["job_id"] == job_id for x in res_list), resumed)
        done = self.wait_done(job_id, timeout=30, env=env)
        self.assertEqual(done["state"], "done", done)
        self.assertEqual(done["cases_done"], 12)
        # Progress file has all cases done (possibly with duplicate lines after resume).
        lines = [json.loads(x) for x in (self.home / "jobs" / job_id / "progress.jsonl").read_text().splitlines()]
        done_idx = {int(x["index"]) for x in lines if x.get("phase") == "done"}
        self.assertEqual(done_idx, set(range(12)))

    def test_queue_serializes_lab_mutating_jobs(self) -> None:
        y1 = self.write_campaign("queue-a", cases=4, batch=1)
        y2 = self.write_campaign("queue-b", cases=4, batch=1)
        env = {"HVLAB_SIM_CASE_DELAY_MS": "120"}
        j1 = self.json_cli("submit", str(y1), env=env, expect_rc=0)["job_id"]
        j2 = self.json_cli("submit", str(y2), env=env, expect_rc=0)["job_id"]
        d1 = self.wait_done(j1, timeout=30, env=env)
        d2 = self.wait_done(j2, timeout=30, env=env)
        self.assertEqual(d1["state"], "done")
        self.assertEqual(d2["state"], "done")
        # Check event order: first job_started ... job_done before second job_started.
        db.init_db()
        conn = sqlite3.connect(str(config.db_path()))
        rows = conn.execute(
            "SELECT id, job_id, kind FROM events WHERE kind IN ('job_started','job_done') ORDER BY id"
        ).fetchall()
        conn.close()
        seq = [(r[1], r[2]) for r in rows]
        self.assertIn((j1, "job_started"), seq)
        self.assertIn((j2, "job_started"), seq)
        i1s = seq.index((j1, "job_started"))
        i1d = seq.index((j1, "job_done"))
        i2s = seq.index((j2, "job_started"))
        # Either job can acquire the lock first, but one must finish before the other starts.
        if i1s < i2s:
            self.assertLess(i1d, i2s, seq)
        else:
            i2d = seq.index((j2, "job_done"))
            self.assertLess(i2d, i1s, seq)

    def test_inspect_respects_max_bytes(self) -> None:
        cases = [{"params": {"msg_type": 5}, "sim_verdict": "negative"}]
        (self.home / "campaigns").mkdir(parents=True, exist_ok=True)
        cf = self.home / "campaigns" / "one.json"
        cf.write_text(json.dumps(cases))
        yaml = self.write_campaign("inspect-test", cases_from=str(cf), batch=1)
        job_id = self.json_cli("submit", str(yaml), expect_rc=0)["job_id"]
        self.wait_done(job_id)
        rc, out, err = self.cli("inspect", job_id, "0", "--max-bytes", "1024")
        self.assertEqual(rc, 0, err)
        self.assertLessEqual(len(out.encode()), 1024)
        obj = json.loads(out)
        self.assertTrue(obj["ok"])
        self.assertEqual(obj["verdict"]["verdict"], "negative")

    def test_cancel_job(self) -> None:
        yaml = self.write_campaign("cancel-test", cases=10, batch=1)
        env = {"HVLAB_SIM_CASE_DELAY_MS": "200"}
        job_id = self.json_cli("submit", str(yaml), env=env, expect_rc=0)["job_id"]
        time.sleep(0.3)
        res = self.json_cli("cancel", job_id, env=env, expect_rc=0)
        self.assertEqual(res["state"], "cancelled")
        st = self.wait_done(job_id, timeout=10, env=env)
        self.assertEqual(st["state"], "cancelled")
        self.assertLess(st["cases_done"], 10)


if __name__ == "__main__":
    unittest.main()
