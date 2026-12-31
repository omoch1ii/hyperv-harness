from __future__ import annotations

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
sys.path.insert(0, str(ROOT))

from hyperv_harness import config, db, plugin as plugin_mod  # noqa: E402
from hyperv_harness.maintenance import prune_artifacts  # noqa: E402
from hyperv_harness.sensitivity import (  # noqa: E402
    VERIFIER_DRIVERS,
    assess,
    compare_sensitivity_jobs,
    parse_sensitivity_query,
    ps_sensitivity_apply,
    resolve_verifier_drivers,
)


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(json.dumps(r) for r in rows) + "\n"
    path.write_text(text, encoding="utf-8")


def _set_age_days(path: Path, days: float) -> None:
    ts = time.time() - days * 86400.0
    os.utime(path, (ts, ts))


class VerifierDriversResolutionTest(unittest.TestCase):
    def test_resolve_from_manifest_dict_and_fallback(self) -> None:
        custom = resolve_verifier_drivers(
            {"name": "netvsc_rndis", "verifier_drivers": ["vmswitch.sys", "vmbus.sys", "vmswitch.sys"]}
        )
        self.assertEqual(custom, ["vmswitch.sys", "vmbus.sys"])

        fallback = resolve_verifier_drivers({"name": "synthvid"})
        self.assertEqual(fallback, list(VERIFIER_DRIVERS))

    def test_resolve_from_plugin_yaml_and_explicit_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "plugins"
            pdir.mkdir()
            (pdir / "storvsp.yaml").write_text(
                "name: storvsp\nverifier_drivers:\n  - storvsp.sys\n  - vmbus.sys\n",
                encoding="utf-8",
            )
            (pdir / "no_drivers.yaml").write_text("name: no_drivers\n", encoding="utf-8")

            with mock.patch.object(plugin_mod, "plugins_dir", return_value=pdir):
                self.assertEqual(
                    resolve_verifier_drivers("storvsp"),
                    ["storvsp.sys", "vmbus.sys"],
                )
                self.assertEqual(
                    resolve_verifier_drivers("no_drivers"),
                    list(VERIFIER_DRIVERS),
                )
                self.assertEqual(
                    resolve_verifier_drivers("missing_plugin"),
                    list(VERIFIER_DRIVERS),
                )
                self.assertEqual(
                    resolve_verifier_drivers("storvsp", drivers=["HyperVideo.sys"]),
                    ["HyperVideo.sys"],
                )

    def test_rejects_invalid_verifier_settings(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown sensitivity profile"):
            ps_sensitivity_apply("verify")
        with self.assertRaisesRegex(ValueError, "invalid Verifier driver name"):
            ps_sensitivity_apply("verifier", verifier_drivers=["drivers/other.sys"])

    def test_assess_and_ps_apply_backward_compat_and_dynamic(self) -> None:
        actual_none = parse_sensitivity_query({
            "ifeo": {"vmwp.exe": None},
            "verify_drivers": "",
            "verify_driver_level": "",
        })
        # Backward-compatible signature without plugin/drivers.
        res_default = assess("verifier", actual_none)
        self.assertEqual(res_default["verifier_drivers"], list(VERIFIER_DRIVERS))
        ps_default = ps_sensitivity_apply("verifier")
        self.assertIn(" ".join(VERIFIER_DRIVERS), ps_default)

        # Dynamic manifest dict resolution.
        manifest = {"name": "netvsc_rndis", "verifier_drivers": ["vmswitch.sys", "vmbus.sys"]}
        res_custom = assess("verifier", actual_none, plugin=manifest)
        self.assertEqual(res_custom["verifier_drivers"], ["vmswitch.sys", "vmbus.sys"])
        self.assertTrue(
            any("verifier /flags 0x1 /driver vmswitch.sys vmbus.sys" in s for s in res_custom["steps"])
        )
        ps_custom = ps_sensitivity_apply("verifier", plugin=manifest)
        self.assertIn("verifier /flags 0x1 /driver vmswitch.sys vmbus.sys", ps_custom)
        self.assertNotIn("HyperVideo.sys", ps_custom)


class CompareSensitivityJobsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.home = Path(self._td.name)
        self._orig_home = os.environ.get("HVLAB_HARNESS_HOME")
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)

    def tearDown(self) -> None:
        if self._orig_home is None:
            os.environ.pop("HVLAB_HARNESS_HOME", None)
        else:
            os.environ["HVLAB_HARNESS_HOME"] = self._orig_home
        self._td.cleanup()

    def test_compare_by_job_id_and_direct_path(self) -> None:
        # 1. none profile (via job_id in config.job_dir)
        none_dir = config.job_dir("job-none")
        _write_json(none_dir / "manifest.json", {
            "job_id": "job-none",
            "campaign_id": "ab-none",
            "target": "synthvid",
            "seed": 42,
        })
        _write_json(none_dir / "summary.json", {
            "job_id": "job-none",
            "campaign": "ab-none",
            "state": "done",
            "cases_done": 100,
            "counts": {"pass": 95, "inconclusive": 4, "signal": 1},
            "new_signals": 1,
            "metrics": {"cases_per_min": 60.0},
            "sensitivity": {"requested": "none", "actual": "none"},
        })

        # 2. pageheap profile (via job_id in config.job_dir)
        ph_dir = config.job_dir("job-ph")
        _write_json(ph_dir / "manifest.json", {
            "job_id": "job-ph",
            "campaign_id": "ab-ph",
            "target": "synthvid",
            "seed": 42,
        })
        _write_json(ph_dir / "summary.json", {
            "job_id": "job-ph",
            "campaign": "ab-ph",
            "state": "done",
            "cases_done": 100,
            "counts": {"pass": 88, "inconclusive": 10, "signal": 2},
            "new_signals": 2,
            "metrics": {"cases_per_min": 45.0},
            "sensitivity": {"requested": "pageheap", "actual": "pageheap"},
            "repro_results": [
                {"signature": "sig1", "reproduced_sensitivity_off": True},
                {"signature": "sig2", "reproduced_sensitivity_off": False},
            ],
        })

        # 3. verifier profile (direct Path outside jobs/, using state/progress/verdicts fallback)
        vf_dir = self.home / "custom_exports" / "job-vf"
        _write_json(vf_dir / "manifest.json", {
            "job_id": "job-vf",
            "campaign_id": "ab-vf",
            "target": "synthvid",
            "seed": 42,
        })
        _write_json(vf_dir / "state.json", {
            "job_id": "job-vf",
            "state": "done",
            "started_at": "2026-12-30T10:00:00.000Z",
            "finished_at": "2026-12-30T10:04:00.000Z",
            "sensitivity": {"requested": "verifier", "actual": "verifier"},
            "repro_results": [
                {"signature": "sig1", "reproduced_sensitivity_off": True},
                {"signature": "sig2", "reproduced_sensitivity_off": True},
                {"signature": "sig3", "reproduced_sensitivity_off": False},
                {"signature": "sig4", "reproduced_sensitivity_off": True},
            ],
        })
        rows = (
            [{"verdict": "pass", "new_signal": False} for _ in range(90)]
            + [{"verdict": "inconclusive", "new_signal": False} for _ in range(6)]
            + [{"verdict": "signal", "new_signal": True} for _ in range(4)]
        )
        _write_jsonl(vf_dir / "progress.jsonl", rows)

        cmp_res = compare_sensitivity_jobs("job-none", "job-ph", vf_dir)
        # Must be JSON-serializable.
        serialized = json.dumps(cmp_res)
        self.assertTrue(json.loads(serialized)["ok"])

        p_none = cmp_res["profiles"]["none"]
        p_ph = cmp_res["profiles"]["pageheap"]
        p_vf = cmp_res["profiles"]["verifier"]

        self.assertEqual(p_none["cases_done"], 100)
        self.assertEqual(p_none["cases_per_min"], 60.0)
        self.assertEqual(p_none["new_signals"], 1)
        self.assertAlmostEqual(p_none["inconclusive_ratio"], 0.04)
        self.assertEqual(p_none["none_repro_rate"], 1.0)

        self.assertEqual(p_ph["cases_per_min"], 45.0)
        self.assertEqual(p_ph["new_signals"], 2)
        self.assertAlmostEqual(p_ph["inconclusive_ratio"], 0.10)
        self.assertAlmostEqual(p_ph["none_repro_rate"], 0.5)

        self.assertEqual(p_vf["cases_done"], 100)
        self.assertEqual(p_vf["cases_per_min"], 25.0)  # 100 cases / 4 min
        self.assertEqual(p_vf["new_signals"], 4)
        self.assertAlmostEqual(p_vf["inconclusive_ratio"], 0.06)
        self.assertAlmostEqual(p_vf["none_repro_rate"], 0.75)

        d_ph = cmp_res["deltas"]["pageheap_vs_none"]
        self.assertEqual(d_ph["cases_per_min_delta"], -15.0)
        self.assertAlmostEqual(d_ph["overhead_pct"], 25.0)
        self.assertEqual(d_ph["new_signals_delta"], 1)
        self.assertAlmostEqual(d_ph["inconclusive_ratio_delta"], 0.06)

        d_vf = cmp_res["deltas"]["verifier_vs_none"]
        self.assertEqual(d_vf["cases_per_min_delta"], -35.0)
        self.assertEqual(d_vf["new_signals_delta"], 3)

        self.assertTrue(cmp_res["checks"]["same_target"])
        self.assertTrue(cmp_res["checks"]["same_seed"])

    def test_compare_does_not_treat_missing_metadata_as_equal(self) -> None:
        for job, manifest in (
            ("job-a", {"target": "a", "seed": 0}),
            ("job-b", {"target": "b", "seed": 0}),
            ("job-c", {}),
        ):
            folder = config.job_dir(job)
            _write_json(folder / "manifest.json", manifest)
            _write_json(folder / "summary.json", {"counts": {"pass": 1}})

        report = compare_sensitivity_jobs("job-a", "job-b", "job-c")
        self.assertIs(report["checks"]["same_target"], False)
        self.assertIsNone(report["checks"]["same_seed"])

    def test_compare_missing_job_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            compare_sensitivity_jobs("no-such-a", "no-such-b", "no-such-c")


class PruneArtifactsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.home = Path(self._td.name)
        self._orig_home = os.environ.get("HVLAB_HARNESS_HOME")
        os.environ["HVLAB_HARNESS_HOME"] = str(self.home)
        db.init_db()

    def tearDown(self) -> None:
        conn_info = getattr(db._LOCAL, "conn_info", None)
        if conn_info is not None:
            conn_info[2].close()
            db._LOCAL.conn_info = None
        if self._orig_home is None:
            os.environ.pop("HVLAB_HARNESS_HOME", None)
        else:
            os.environ["HVLAB_HARNESS_HOME"] = self._orig_home
        self._td.cleanup()

    def _make_job_and_run(
        self,
        job_id: str,
        state: str,
        age_days: float,
        *,
        in_db: bool = True,
        with_staging: bool = True,
    ) -> tuple[Path, Path]:
        jdir = config.job_dir(job_id)
        jdir.mkdir(parents=True, exist_ok=True)
        _write_json(jdir / "summary.json", {"job_id": job_id, "state": state})
        _write_json(jdir / "state.json", {"job_id": job_id, "state": state})
        if with_staging:
            st_dir = jdir / "staging"
            st_dir.mkdir(parents=True, exist_ok=True)
            (st_dir / "payload.bin").write_bytes(b"x" * 2048)

        rdir = config.runs_dir() / "camp1" / job_id
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "evidence.bin").write_bytes(b"y" * 4096)

        if in_db:
            db.create_job(job_id, "camp1", "camp1.yaml", "sha", 10, str(rdir))
            ts_iso = time.strftime(
                "%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - age_days * 86400.0)
            )
            db.update_job(job_id, state=state)
            # Backdate finished_at/updated_at directly for deterministic age testing.
            conn = db._connect()
            conn.execute(
                "UPDATE jobs SET finished_at=?, updated_at=? WHERE job_id=?",
                (ts_iso if state == "done" else None, ts_iso, job_id),
            )
            conn.commit()
        else:
            _set_age_days(jdir, age_days)
            _set_age_days(rdir, age_days)
        return jdir, rdir

    def test_prune_dry_run_and_apply_across_all_roots(self) -> None:
        # Active job in DB (old timestamp, must NEVER be deleted).
        active_db_jdir, active_db_rdir = self._make_job_and_run("job-active-db", "running", age_days=30)
        # Active job on disk only via state.json (must NEVER be deleted).
        active_disk_jdir, active_disk_rdir = self._make_job_and_run(
            "job-active-disk", "queued", age_days=30, in_db=False
        )
        # Recent terminal job (kept by keep=1 and age).
        recent_jdir, recent_rdir = self._make_job_and_run("job-recent", "done", age_days=0.5)
        # Old terminal job (staging in jobs/ and run dir in runs/ should be pruned).
        old_jdir, old_rdir = self._make_job_and_run("job-old", "done", age_days=15)

        # Orphan non-metadata dir in jobs/ (old -> removed completely).
        orphan_jdir = config.jobs_dir() / "orphan-scratch"
        orphan_jdir.mkdir(parents=True, exist_ok=True)
        (orphan_jdir / "junk.tmp").write_bytes(b"z" * 1024)
        _set_age_days(orphan_jdir, 15)

        # .state/collect/ entries: one recent, one old file, one old dir.
        collect_root = config.state_dir() / "collect"
        collect_root.mkdir(parents=True, exist_ok=True)
        c_recent = collect_root / "collect-recent.json"
        c_recent.write_text("{}", encoding="utf-8")
        c_old_file = collect_root / "collect-old.json"
        c_old_file.write_bytes(b"a" * 512)
        _set_age_days(c_old_file, 15)
        c_old_dir = collect_root / "collect-old-dir"
        c_old_dir.mkdir()
        (c_old_dir / "dump.log").write_bytes(b"b" * 1024)
        _set_age_days(c_old_dir, 15)

        # 1. dry_run=True: reports removals, deletes nothing.
        dry = prune_artifacts(keep_jobs=1, max_age_days=7, dry_run=True)
        self.assertTrue(json.loads(json.dumps(dry))["ok"])
        self.assertTrue(dry["dry_run"])
        self.assertGreater(dry["freed_bytes"], 0)
        self.assertIn("job-old/staging", dry["roots"]["jobs"]["removed"])
        self.assertIn("orphan-scratch", dry["roots"]["jobs"]["removed"])
        self.assertIn("job-active-db", dry["roots"]["jobs"]["skipped_active"])
        self.assertIn("job-active-disk", dry["roots"]["jobs"]["skipped_active"])
        self.assertIn("camp1/job-old", dry["roots"]["runs"]["removed"])
        self.assertIn("camp1/job-active-db", dry["roots"]["runs"]["skipped_active"])
        self.assertIn("camp1/job-active-disk", dry["roots"]["runs"]["skipped_active"])
        self.assertIn("collect-old.json", dry["roots"]["collect"]["removed"])
        self.assertIn("collect-old-dir", dry["roots"]["collect"]["removed"])
        self.assertIn("collect-recent.json", dry["roots"]["collect"]["kept"])

        # Nothing removed on disk during dry_run.
        self.assertTrue((old_jdir / "staging").exists())
        self.assertTrue(orphan_jdir.exists())
        self.assertTrue(old_rdir.exists())
        self.assertTrue(c_old_file.exists())
        self.assertTrue(c_old_dir.exists())

        # 2. dry_run=False: removes old/excess items, preserves active/recent/metadata.
        real = prune_artifacts(keep_jobs=1, max_age_days=7, dry_run=False)
        self.assertTrue(real["ok"])
        self.assertFalse(real["dry_run"])
        self.assertEqual(real["roots"]["jobs"]["removed_count"], 2)
        self.assertEqual(real["roots"]["runs"]["removed_count"], 1)
        self.assertEqual(real["roots"]["collect"]["removed_count"], 2)

        # Active jobs untouched.
        self.assertTrue((active_db_jdir / "staging").exists())
        self.assertTrue(active_db_rdir.exists())
        self.assertTrue((active_disk_jdir / "staging").exists())
        self.assertTrue(active_disk_rdir.exists())

        # Recent terminal job untouched.
        self.assertTrue((recent_jdir / "staging").exists())
        self.assertTrue(recent_rdir.exists())

        # Old terminal job: metadata preserved, staging & runs removed.
        self.assertTrue((old_jdir / "summary.json").exists())
        self.assertTrue((old_jdir / "state.json").exists())
        self.assertFalse((old_jdir / "staging").exists())
        self.assertFalse(orphan_jdir.exists())
        self.assertFalse(old_rdir.exists())

        # .state/collect/: old removed, recent kept.
        self.assertTrue(c_recent.exists())
        self.assertFalse(c_old_file.exists())
        self.assertFalse(c_old_dir.exists())


class PruneSafetyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.dict(os.environ, {"HVLAB_HARNESS_HOME": str(self.home)}))
        self.enterContext(mock.patch("hyperv_harness.maintenance.cleanup_stale_mux", return_value=0))

    def test_cli_dry_run_reports_every_candidate_in_full_mode_without_creating_db(self) -> None:
        runs = config.runs_dir()
        runs.mkdir()
        names = [f"old-artifact-{index:02d}-{'x' * 40}.log" for index in range(40)]
        for name in names:
            (runs / name).write_text("log\n", encoding="utf-8")
        command = [sys.executable, "-B", str(ROOT / "bin" / "hvlabctl"), "prune", "--keep", "0", "--dry-run"]

        compact = subprocess.run(command, cwd=ROOT, capture_output=True, check=True)
        report = json.loads(compact.stdout)
        self.assertLessEqual(len(compact.stdout), 2048)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["roots"]["runs"]["removed_count"], len(names))

        full = subprocess.run([*command, "--full"], cwd=ROOT, capture_output=True, check=True)
        self.assertCountEqual(json.loads(full.stdout)["roots"]["runs"]["removed"], names)
        self.assertCountEqual([path.name for path in runs.iterdir()], names)
        self.assertFalse(config.state_dir().exists())

    def test_corrupt_state_file_protects_job_and_run(self) -> None:
        job = config.job_dir("job-interrupted")
        (job / "staging").mkdir(parents=True)
        (job / "state.json").write_text('{"state":', encoding="utf-8")
        run = config.runs_dir() / "campaign" / job.name
        run.mkdir(parents=True)

        result = prune_artifacts(keep_jobs=0)
        self.assertEqual(result["roots"]["jobs"]["skipped_active"], [job.name])
        self.assertEqual(result["roots"]["runs"]["skipped_active"], [f"campaign/{job.name}"])
        self.assertTrue((job / "staging").is_dir())
        self.assertTrue(run.is_dir())

    def test_unreadable_database_stops_cleanup(self) -> None:
        config.state_dir().mkdir()
        config.db_path().write_bytes(b"unreadable SQLite database")
        runs = config.runs_dir()
        runs.mkdir()
        artifact = runs / "archive.log"
        artifact.write_text("keep this\n", encoding="utf-8")

        with self.assertRaises(sqlite3.DatabaseError):
            prune_artifacts(keep_jobs=0)
        self.assertTrue(artifact.exists())

    @unittest.skipIf(os.name == "nt", "requires permission to create directory symlinks")
    def test_redirected_root_stops_cleanup_before_removing_any_files(self) -> None:
        external = Path(self.enterContext(tempfile.TemporaryDirectory()))
        artifact = external / "archive.log"
        artifact.write_text("keep this\n", encoding="utf-8")
        config.runs_dir().symlink_to(external, target_is_directory=True)
        job = config.job_dir("job-old")
        job.mkdir(parents=True)

        with self.assertRaisesRegex(ValueError, "redirected directory"):
            prune_artifacts(keep_jobs=0)
        self.assertTrue(artifact.exists())
        self.assertTrue(job.is_dir())


if __name__ == "__main__":
    unittest.main()
