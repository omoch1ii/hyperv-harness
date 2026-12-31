from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"
HVLABMUT = ROOT / "bin" / "hvlabmut"
sys.path.insert(0, str(ROOT))

SAMPLE_BUGCHECK_CDB = """
PAGE_FAULT_IN_NONPAGED_AREA (50)
Invalid system memory was referenced.
BUGCHECK_CODE: 50
IMAGE_NAME:  HyperVideo.sys
MODULE_NAME: HyperVideo
SYMBOL_NAME:  HyperVideo!VspHandleMessage+1a2
FAILURE_BUCKET_ID:  AV_R_(null)_HyperVideo!VspHandleMessage+1a2
STACK_TEXT:
fffff800`11111111 fffff800`22222222 : nt!KeBugCheckEx+0x0
fffff800`11111112 fffff800`22222223 : nt!KiBugCheckDispatch+0x69
fffff800`11111113 fffff800`22222224 : HyperVideo!VspHandleMessage+0x1a2
fffff800`11111114 fffff800`22222225 : vmbusr!KmclProcessPacket+0x88
fffff800`11111115 fffff800`22222226 : vmbus!ChmDispatch+0x14

FOLLOWUP_IP:
HyperVideo!VspHandleMessage+1a2
"""

SAMPLE_VMWP_CDB = """
EXCEPTION_CODE_STR:  c0000005
MODULE_NAME: vmwp
IMAGE_NAME:  vmwp.exe
SYMBOL_NAME:  vmwp!SynthVidVsp::OnMessage+44
FAILURE_BUCKET_ID:  NULL_CLASS_PTR_READ_c0000005_vmwp.exe!SynthVidVsp::OnMessage
STACK_TEXT:
00000001`00000000 00000000`00000000 : vmwp!SynthVidVsp::OnMessage+0x44
00000001`00000010 00000000`00000000 : vmbusr!ChannelDispatch+0x20
"""


class StrengtheningTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("HVLAB_HARNESS_HOME", "HVLAB_BACKEND", "PYTHONPATH")
        }
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-strength-")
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

    def test_parse_cdb_analyze_bugcheck_and_vmwp(self) -> None:
        from hyperv_harness.oracle import parse_cdb_analyze

        bc = parse_cdb_analyze(SAMPLE_BUGCHECK_CDB, verdict="host_bugcheck")
        self.assertEqual(bc["bugcheck_code"], "0x00000050")
        self.assertEqual(bc["bugcheck_name"], "PAGE_FAULT_IN_NONPAGED_AREA")
        self.assertEqual(bc["module_name"], "HyperVideo")
        self.assertEqual(bc["image_name"], "HyperVideo.sys")
        self.assertTrue(bc["signature_v1"].startswith("sigv1-"))
        self.assertEqual(bc["stack_frames"][0], "HyperVideo!VspHandleMessage+0x1a2")
        self.assertFalse(any("KeBugCheckEx" in f for f in bc["stack_frames"]))
        self.assertTrue(bc["msrc_candidate"]["in_scope"])
        self.assertEqual(bc["msrc_candidate"]["category"], "memory_corruption_candidate")

        vmwp = parse_cdb_analyze(SAMPLE_VMWP_CDB, verdict="vmwp_crash")
        self.assertEqual(vmwp["exception_code"], "0xc0000005")
        self.assertEqual(vmwp["module_name"], "vmwp")
        self.assertTrue(vmwp["signature_v1"].startswith("sigv1-"))
        self.assertTrue(vmwp["msrc_candidate"]["in_scope"])
        self.assertEqual(vmwp["msrc_candidate"]["category"], "memory_corruption_candidate")

        guest = parse_cdb_analyze(SAMPLE_BUGCHECK_CDB, verdict="guest_crash")
        self.assertFalse(guest["msrc_candidate"]["in_scope"])
        self.assertEqual(guest["msrc_candidate"]["category"], "out_of_scope")

    def test_cmd_triage_parses_existing_cdb_txt_offline(self) -> None:
        cdir = self.home / "case_offline"
        cdir.mkdir(parents=True)
        (cdir / "verdict.json").write_text(
            json.dumps({"verdict": "host_bugcheck", "signature": "host-bugcheck:0x00000050", "known": False, "new_signal": True}),
            encoding="utf-8",
        )
        (cdir / "cdb.txt").write_text(SAMPLE_BUGCHECK_CDB, encoding="utf-8")
        rc, out, err = self.cli("triage", str(cdir), "--max-bytes", "1024")
        self.assertEqual(rc, 0, out + err)
        self.assertLessEqual(len(out.encode("utf-8")), 1024)
        full = json.loads((cdir / "triage.json").read_text(encoding="utf-8"))
        self.assertEqual(full["analysis"]["bugcheck_code"], "0x00000050")
        self.assertEqual(full["analysis"]["msrc_candidate"]["category"], "memory_corruption_candidate")
        self.assertTrue(full["signature_v1"].startswith("sigv1-"))

    def test_vmbus_core_signature_includes_op(self) -> None:
        from hyperv_harness.oracle import classify_case

        cfg = {"target": "vmbus_core", "oracle": {"use_registry": False}}
        c1 = {"target": "vmbus_core", "params": {"op": "gpadl_teardown"}}
        c2 = {"target": "vmbus_core", "params": {"op": "gpadl_create"}}
        v1 = classify_case(c1, {"rc": 124, "timed_out": True}, None, cfg)
        v2 = classify_case(c2, {"rc": 124, "timed_out": True}, None, cfg)
        self.assertEqual(v1["signature"], "vmbus_core-wedge-opgpadl_teardown")
        self.assertEqual(v2["signature"], "vmbus_core-wedge-opgpadl_create")
        self.assertNotEqual(v1["signature"], v2["signature"])

    def test_minimize_ddmin_hex_dedup_and_abort(self) -> None:
        from hyperv_harness.minimize import MinimizeAbort, minimize, shrink_candidates

        ops = [{"op": "send", "params": {"id": i}} for i in range(8)]
        # Signal only requires op id=6 to remain (also shrinks payload_hex away).
        out = minimize(
            {"_ops": ops, "payload_hex": "deadbeef" * 8},
            lambda p: any((op.get("params") or {}).get("id") == 6 for op in p.get("_ops", [])),
            max_trials=20,
            wall_s=600,
        )
        self.assertEqual(len(out["params"]["_ops"]), 1)
        self.assertNotIn("payload_hex", out["params"])
        self.assertLessEqual(out["trials"], 12)

        # Pure 8-op ddmin shrinks to 1 op in <= 6 trials.
        calls_dd = {"n": 0}
        def only_op6(p: dict) -> bool:
            calls_dd["n"] += 1
            return any((op.get("params") or {}).get("id") == 6 for op in p.get("_ops", []))

        dd_out = minimize({"_ops": ops}, only_op6, max_trials=20, wall_s=600)
        self.assertEqual(len(dd_out["params"]["_ops"]), 1)
        self.assertEqual(dd_out["params"]["_ops"][0]["params"]["id"], 6)
        self.assertLessEqual(dd_out["trials"], 8)

        # Hex string shrinking emits half and 16-char candidates.
        cands = shrink_candidates({"payload_hex": "ab" * 16, "big": 1024})
        self.assertTrue(any(c.get("payload_hex") == "ab" * 8 for c in cands))
        self.assertTrue(any(c.get("big") == 512 for c in cands))

        # Failed candidates are never retried.
        seen: list[str] = []
        def fail_after_one(p: dict) -> bool:
            key = json.dumps(p, sort_keys=True)
            seen.append(key)
            return p.get("a") == 0 and p.get("b") == 2

        minimize({"a": 2, "b": 2}, fail_after_one, max_trials=20, wall_s=600)
        self.assertEqual(len(seen), len(set(seen)))

        # MinimizeAbort stops immediately.
        def abort_on_second(p: dict) -> bool:
            raise MinimizeAbort("recovery_failed")

        ab_out = minimize({"a": 2}, abort_on_second, max_trials=10, wall_s=600)
        self.assertEqual(ab_out["stopped"], "aborted:recovery_failed")
        self.assertEqual(ab_out["trials"], 1)

    def test_cmd_minimize_fails_closed_on_anomaly(self) -> None:
        state_dir = self.home / ".state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "lab_anomaly.json").write_text(
            json.dumps({"reason": "stuck lab", "detail": {}, "ts": "2026-12-29T00:00:00Z"}),
            encoding="utf-8",
        )
        rc, out, err = self.cli("minimize", "job-x", "0")
        self.assertEqual(rc, 3, out + err)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["next"], "hvlabctl recover")

    def test_mutator_dedup_determinism_and_modes(self) -> None:
        from hyperv_harness.mutator import generate_cases

        schema = ROOT / "schemas" / "synthvid.yaml"
        seeds = ROOT / "corpus" / "synthvid" / "valid-size"
        a = generate_cases(schema, seeds, 60, seed=42)
        b = generate_cases(schema, seeds, 60, seed=42)
        c = generate_cases(schema, seeds, 60, seed=43)
        self.assertEqual([x["case_sha256"] for x in a], [x["case_sha256"] for x in b])
        self.assertNotEqual([x["case_sha256"] for x in a], [x["case_sha256"] for x in c])
        uniq = len({
            json.dumps({k: v for k, v in x["params"].items() if not k.startswith("_")}, sort_keys=True)
            for x in a
        })
        self.assertGreaterEqual(uniq, 55)

        out_seq = self.home / "seq.jsonl"
        r = subprocess.run(
            [str(HVLABMUT), "generate", "--schema", str(schema), "--seeds", str(seeds),
             "--count", "12", "--seed", "7", "--mode", "sequence", "--out", str(out_seq)],
            capture_output=True, text=True, env=self.env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [json.loads(l) for l in out_seq.read_text().splitlines() if l.strip()]
        self.assertEqual(len(rows), 12)
        self.assertTrue(any(isinstance(x["params"].get("_ops"), list) for x in rows))

        out_race = self.home / "race.jsonl"
        r2 = subprocess.run(
            [str(HVLABMUT), "generate", "--schema", str(schema), "--seeds", str(seeds),
             "--count", "12", "--seed", "7", "--mode", "race", "--out", str(out_race)],
            capture_output=True, text=True, env=self.env,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_archive_novelty_key_includes_vmbus_core_status(self) -> None:
        from hyperv_harness.archive import novelty_key

        case = {"target": "vmbus_core", "params": {"op": "gpadl_create"}}
        v = {"verdict": "negative", "signature": None}
        k1 = novelty_key(case, {"rc": 0, "status": {"last_ret": "0", "last_op": "gpadl_create"}}, v)
        k2 = novelty_key(case, {"rc": 0, "status": {"last_ret": "-22", "last_op": "gpadl_create"}}, v)
        k3 = novelty_key(case, {"rc": 0, "status": {"last_ret": "0", "last_op": "recv"}}, v)
        self.assertNotEqual(k1, k2)
        self.assertNotEqual(k1, k3)

    def test_compute_metrics_iso_fallback_and_fact_draft(self) -> None:
        from hyperv_harness import db, runner

        db.init_db()
        db.create_job("job-iso", "camp-iso", "/tmp/c.yaml", "0" * 64, 1, str(self.home / "runs" / "camp-iso" / "job-iso"))
        db.record_verdict("job-iso", 0, "a" * 64, "c0", "negative", None, False, False, "runs/camp-iso/job-iso/0")
        m = runner.compute_metrics("job-iso", {
            "run_started_monotonic": time.monotonic() + 99999.0,
            "started_at": "2026-12-29T00:00:00.000Z",
        })
        self.assertIsNotNone(m["wall_s"])
        self.assertGreater(m["wall_s"], 0.0)
        gr = runner.go_result("job-iso")
        self.assertIn("runs/camp-iso/job-iso", gr["fact_draft"])

    def test_hvlabctl_metrics_command(self) -> None:
        from hyperv_harness import db

        db.init_db()
        db.create_job("job-m", "camp-m", "/tmp/c.yaml", "0" * 64, 2, str(self.home / "runs"))
        db.record_verdict("job-m", 0, "a" * 64, "c0", "negative", None, False, False, "p0")
        db.record_verdict("job-m", 1, "b" * 64, "c1", "host_wedge", "sig-new", False, True, "p1")
        db.record_cli_call("status", 120, 0, "job-m")
        rc, out, err = self.cli("metrics")
        self.assertEqual(rc, 0, out + err)
        self.assertLessEqual(len(out.encode("utf-8")), 2048)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["total_cases"], 2)
        self.assertEqual(data["total_new_signals"], 1)
        self.assertEqual(data["cli_calls_total"], 1)
        self.assertIn("status", data["cli_by_command"])

    def test_ssh_iter_execute_batch_no_pipe_resource_warning(self) -> None:
        from hyperv_harness.backend import SSHBackend

        fake = self.home / "fake_l2.py"
        fake.write_text(
            'import json, sys, time\n'
            'sys.stdin.buffer.read()\n'
            'print(json.dumps({"_setup_done": True}), flush=True)\n'
            'print(json.dumps({"index": 0, "case_id": "a", "case_sha256": "' + "a" * 64 + '", "rc": 0, "timed_out": True}), flush=True)\n'
            'time.sleep(10)\n',
            encoding="utf-8",
        )
        b = SSHBackend.__new__(SSHBackend)
        b._base = [sys.executable, str(fake)]
        b._mux_enabled = False
        cases = [{"index": 0, "case_id": "a", "case_sha256": "a" * 64, "target": "synthvid", "params": {}}]
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            res = list(b.iter_execute_batch("job-rw", {"target": "synthvid", "per_case_timeout_s": 3}, cases, 0))
            import gc
            gc.collect()
        self.assertEqual(len(res), 1)
        rw = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(rw, [], [str(w.message) for w in rw])


if __name__ == "__main__":
    unittest.main()
