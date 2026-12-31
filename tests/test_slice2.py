from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"
sys.path.insert(0, str(ROOT))

from hyperv_harness.archive import Archive, novelty_key  # noqa: E402
from hyperv_harness.mutator import generate_cases, load_schema, validate_ops  # noqa: E402


def _case(sha: str, params: dict | None = None) -> dict:
    return {"case_id": sha[:16], "case_sha256": sha, "target": "synthvid",
            "params": params or {"msg_type": 5}}


class ArchiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-archive-")
        self.arch = Archive(root=Path(self.tmp.name) / "archive", cap=3)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _add(self, n: int, uses: int = 0) -> None:
        self.arch.add("synthvid", {
            "key": f"rc={n}|verdict=negative",
            "case_sha256": f"{n:016x}" + "0" * 48,
            "params": {"msg_type": n},
            "uses": uses,
            "first_seen": f"2026-12-29T00:00:0{n}+00:00",
        })

    def test_cap_evicts_least_used_oldest(self) -> None:
        for n in range(5):
            self._add(n, uses=10 if n == 0 else 0)
        entries = self.arch.entries("synthvid")
        self.assertEqual(len(entries), 3)
        keys = {e["key"] for e in entries}
        self.assertIn("rc=0|verdict=negative", keys)  # high uses survive
        self.assertNotIn("rc=1|verdict=negative", keys)  # oldest unused evicted

    def test_quarantine_on_replay_mismatch(self) -> None:
        case = _case("a" * 64)
        result = {"rc": 0, "status": {"last_send_ret": "0"}}
        verdict = {"verdict": "negative", "signature": None, "is_signal": False}
        out = self.arch.consider(
            "synthvid", case, result, verdict,
            replay_fn=lambda c: ({"rc": 1, "status": {}}, verdict),
        )
        self.assertEqual(out["status"], "quarantined")
        self.assertEqual(self.arch.entries("synthvid"), [])
        q = list((Path(self.tmp.name) / "archive" / "synthvid" / "quarantine").glob("*.json"))
        self.assertEqual(len(q), 1)

    def test_replay_match_archives_and_known_key_skips(self) -> None:
        case = _case("b" * 64)
        result = {"rc": 0, "status": {"last_send_ret": "0"}}
        verdict = {"verdict": "negative", "signature": None, "is_signal": False}
        out = self.arch.consider("synthvid", case, result, verdict,
                                 replay_fn=lambda c: (result, verdict))
        self.assertEqual(out["status"], "archived")
        out2 = self.arch.consider("synthvid", case, result, verdict,
                                  replay_fn=lambda c: (result, verdict))
        self.assertEqual(out2["status"], "known_key")
        self.assertEqual(len(self.arch.entries("synthvid")), 1)

    def test_key_ignores_timing(self) -> None:
        case = _case("c" * 64)
        verdict = {"verdict": "negative", "signature": None}
        k1 = novelty_key(case, {"rc": 0, "duration_ms": 10, "status": {}}, verdict)
        k2 = novelty_key(case, {"rc": 0, "duration_ms": 99999, "status": {}}, verdict)
        self.assertEqual(k1, k2)

    def test_select_seeds_low_use_first_and_bumps(self) -> None:
        self._add(1, uses=5)
        self._add(2, uses=0)
        chosen = self.arch.select_seeds("synthvid", limit=1)
        self.assertEqual(chosen[0]["key"], "rc=2|verdict=negative")
        entries = {e["key"]: e for e in self.arch.entries("synthvid")}
        self.assertEqual(entries["rc=2|verdict=negative"]["uses"], 1)

    def test_snapshot_hash_changes(self) -> None:
        h0 = self.arch.snapshot_hash("synthvid")
        self._add(1)
        self.assertNotEqual(h0, self.arch.snapshot_hash("synthvid"))


class OpsGenerationTest(unittest.TestCase):
    def test_sequence_mutation_builds_ops(self) -> None:
        cases = generate_cases(
            ROOT / "schemas/synthvid.yaml", ROOT / "corpus/synthvid/valid-size",
            40, seed=3, ops=["sequence"],
        )
        ops_cases = [c for c in cases if isinstance(c["params"].get("_ops"), list)]
        self.assertTrue(ops_cases)
        kinds = [o["op"] for o in ops_cases[0]["params"]["_ops"]]
        self.assertEqual(kinds, ["open", "send", "send", "close"])
        self.assertIn("_defaults", ops_cases[0]["params"])

    def test_validate_ops_resource_type(self) -> None:
        schema = load_schema(ROOT / "schemas/synthvid.yaml")
        with self.assertRaises(ValueError):
            validate_ops([{"op": "send", "resource": "gpadl", "params": {}}], schema)
        ok = validate_ops([{"op": "send", "resource": "channel", "params": {}}], schema)
        self.assertEqual(ok[0]["resource"], "channel")

    def test_strategy_rotation_cycles(self) -> None:
        cases = generate_cases(
            ROOT / "schemas/synthvid.yaml", ROOT / "corpus/synthvid/valid-size",
            60, seed=3, ops=["int_edge", "type_enum"], strategy_rotation=True,
        )
        strategies = [c["params"].get("_strategy") for c in cases if c["params"].get("_strategy")]
        self.assertIn("int_edge", strategies)
        self.assertIn("type_enum", strategies)


class Slice2SimTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hvlab-slice2-")
        self.home = Path(self.tmp.name)
        self.env = os.environ.copy()
        self.env.update({
            "HVLAB_HARNESS_HOME": str(self.home),
            "HVLAB_BACKEND": "sim",
            "PYTHONPATH": str(ROOT),
        })

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def cli(self, *args: str, timeout: float = 90.0) -> tuple[int, str, str]:
        r = subprocess.run([str(HVLABCTL), *args], capture_output=True, text=True,
                           env=self.env, timeout=timeout, cwd=str(ROOT))
        return r.returncode, r.stdout, r.stderr

    def write(self, name: str, text: str) -> Path:
        p = self.home / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def campaign(self, name: str, cases_file: str, extra: str = "") -> Path:
        return self.write(f"{name}.yaml", f"""
id: {name}
target: synthvid
harness: {{name: synthvid}}
grammar: schemas/synthvid.yaml
cases_from: {cases_file}
budget: {{cases: 100, wall_min: 60, recoveries: 5}}
batch: 10
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {{known_signatures: [], collect_dumps: false}}
{extra}
""")

    def test_ops_wedge_last_op_attribution_and_novelty(self) -> None:
        cases = [
            {"params": {"msg_type": 5, "declared_size": 16, "wire_len": 24}},
            {"params": {
                "msg_type": 1, "declared_size": 0, "wire_len": 0,
                "_ops": [
                    {"op": "open", "resource": "channel"},
                    {"op": "send", "resource": "channel",
                     "params": {"msg_type": 5, "declared_size": 16, "wire_len": 24}},
                    {"op": "send", "resource": "channel",
                     "params": {"msg_type": 0, "declared_size": 8, "wire_len": 16}},
                    {"op": "close", "resource": "channel"},
                ],
            }},
        ]
        cf = self.write("cases.jsonl", "\n".join(json.dumps(c) for c in cases) + "\n")
        y = self.campaign("s2ops", str(cf))
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        self.assertEqual(data["state"], "done")
        # Novelty is a real value now: negative case archived after
        # replay, wedge signal archived without replay.
        self.assertGreaterEqual(data["novelty"]["new_keys"], 1)
        self.assertGreaterEqual(data["novelty"]["archived"], 1)
        # Last-op attribution in the wedge verdict document.
        verdicts = list((self.home / "runs" / "s2ops").glob("*/*/verdict.json"))
        docs = [json.loads(v.read_text()) for v in verdicts]
        wedge = [d for d in docs if d["verdict"] == "host_wedge"]
        self.assertEqual(len(wedge), 1)
        self.assertEqual(wedge[0]["last_op_index"], 2)
        self.assertEqual(wedge[0]["op_rcs"], [0, 0, 124])
        self.assertEqual(wedge[0]["signature"], "synthvid-wedge-msg0-size8")
        self.assertTrue(wedge[0]["known"])
        # Archive files exist and manifest carries the snapshot hash.
        arch = list((self.home / "archive" / "synthvid").glob("*.json"))
        self.assertGreaterEqual(len(arch), 1)
        manifest = json.loads(
            (self.home / "jobs" / data["job_id"] / "manifest.json").read_text())
        self.assertIn("archive_snapshot", manifest)

    def test_race_campaign_repro_rate(self) -> None:
        cases = [{"params": {"msg_type": 0, "declared_size": 8, "wire_len": 16,
                             "_sim_verdict": "host_wedge"}}]
        cf = self.write("race.jsonl", "\n".join(json.dumps(c) for c in cases) + "\n")
        y = self.campaign("s2race", str(cf), extra="kind: race\nrace: {repeats: 3}\n")
        rc, out, err = self.cli("go", str(y), "--wait", "60")
        self.assertEqual(rc, 0, out + err)
        data = json.loads(out)
        summary = json.loads(
            (self.home / "jobs" / data["job_id"] / "summary.json").read_text())
        self.assertEqual(summary["kind"], "race")
        self.assertEqual(summary["race"]["attempts"], 3)
        self.assertEqual(summary["race"]["successes"], 3)
        self.assertEqual(summary["race"]["repro_rate"], 1.0)


class RefinedTrackingTest(unittest.TestCase):
    def test_refined_signal_archived_and_race_counted(self) -> None:
        from hyperv_harness import runner

        with tempfile.TemporaryDirectory(prefix="hvlab-refined-") as tmp:
            old_env = os.environ.get("HVLAB_HARNESS_HOME")
            os.environ["HVLAB_HARNESS_HOME"] = tmp
            try:
                cfg = {"target": "synthvid", "archive": {"cap": 200, "enabled": True}}
                state: dict = {}
                case = _case("d" * 64, {"msg_type": 1, "_race_group": "g1"})
                result = {"rc": 0, "status": {"last_send_ret": "0"}}
                old = {"verdict": "negative", "signature": None, "is_signal": False}
                new = {"verdict": "host_wedge",
                       "signature": "synthvid-wedge-msg1-decl0-wire0",
                       "is_signal": True}
                runner._archive_track(cfg, state, case, result, old, "job-x")
                runner._track_refined(cfg, state, case, result, old, new, "job-x")
                self.assertEqual(state["novelty"]["new_keys"], 2)
                self.assertEqual(state["novelty"]["archived"], 1)
                self.assertEqual(state["race_groups"]["g1"]["successes"], 1)
                arch = Archive(root=Path(tmp) / "archive")
                self.assertEqual(len(arch.entries("synthvid")), 1)
            finally:
                if old_env is None:
                    os.environ.pop("HVLAB_HARNESS_HOME", None)
                else:
                    os.environ["HVLAB_HARNESS_HOME"] = old_env


if __name__ == "__main__":
    unittest.main()
