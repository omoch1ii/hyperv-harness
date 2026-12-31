from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hyperv_harness.adaptive import AdaptiveExplorer
from hyperv_harness.archive import Archive
from hyperv_harness.mutator import (
    active_field_set,
    effective_param_sig,
    generate_cases,
    load_schema,
    load_seeds,
)

ROOT = Path(__file__).resolve().parent.parent
HVLABCTL = ROOT / "bin" / "hvlabctl"


class TestActiveFieldsAndMutations(unittest.TestCase):
    def test_effective_uniqueness_across_targets(self) -> None:
        targets = [
            ("schemas/synthvid.yaml", "corpus/synthvid/valid-size", 0.95),
            ("schemas/hvcall.yaml", "corpus/hvcall/baseline", 0.95),
            ("schemas/vmbus_core.yaml", "corpus/vmbus_core", 0.90),
        ]
        for schema_rel, seeds_rel, min_ratio in targets:
            schema = load_schema(ROOT / schema_rel)
            cases = generate_cases(
                ROOT / schema_rel,
                ROOT / seeds_rel,
                300,
                seed=1337,
                strategy_rotation=True,
            )
            sigs = {effective_param_sig(c["params"], schema) for c in cases}
            ratio = len(sigs) / len(cases)
            self.assertGreaterEqual(
                ratio,
                min_ratio,
                f"{schema_rel}: effective unique ratio {ratio:.3f} < {min_ratio}",
            )

    def test_active_field_set_respects_overrides_and_rules(self) -> None:
        sv = load_schema(ROOT / "schemas/synthvid.yaml")
        af_hex = active_field_set(sv, {"msg_type": 7, "payload_hex": "deadbeef"})
        self.assertIsNotNone(af_hex)
        self.assertIn("payload_hex", af_hex)
        self.assertNotIn("dirt_count", af_hex)

        af_dirt = active_field_set(sv, {"msg_type": 10, "payload_hex": ""})
        self.assertIsNotNone(af_dirt)
        self.assertIn("dirt_count", af_dirt)
        self.assertNotIn("ptr_image_x", af_dirt)

        hc = load_schema(ROOT / "schemas/hvcall.yaml")
        af_fast = active_field_set(hc, {"fast": 1, "gpa_override": 0})
        self.assertIn("fast_in1", af_fast)
        self.assertNotIn("in_gpa", af_fast)
        af_gpa = active_field_set(hc, {"fast": 0, "gpa_override": 1})
        self.assertIn("in_gpa", af_gpa)
        self.assertNotIn("fast_in1", af_gpa)

    def test_archive_select_seeds_prefers_signals_at_same_uses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-arch-") as td:
            arch = Archive(root=Path(td))
            arch.add(
                "synthvid",
                {
                    "key": "rc=0|verdict=negative",
                    "case_sha256": "a" * 64,
                    "params": {"msg_type": 1},
                    "verdict": "negative",
                    "is_signal": False,
                    "uses": 0,
                    "first_seen": "2026-12-30T00:00:02Z",
                },
            )
            arch.add(
                "synthvid",
                {
                    "key": "rc=1|verdict=host_wedge|sig=w1",
                    "case_sha256": "b" * 64,
                    "params": {"msg_type": 7},
                    "verdict": "host_wedge",
                    "is_signal": True,
                    "uses": 0,
                    "first_seen": "2026-12-30T00:00:01Z",
                },
            )
            chosen = arch.select_seeds("synthvid", limit=1, bump_uses=False)
            self.assertEqual(len(chosen), 1)
            self.assertTrue(chosen[0]["is_signal"])


class TestAdaptiveExplorer(unittest.TestCase):
    def test_ucb_weights_favor_productive_ops_and_promote_frontier(self) -> None:
        schema = load_schema(ROOT / "schemas/synthvid.yaml")
        seeds = load_seeds(ROOT / "corpus/synthvid/valid-size", schema)
        exp = AdaptiveExplorer(
            schema,
            seeds,
            ops=["int_edge", "int_arith", "len_consistency"],
            base_seed=42,
        )
        # int_arith yields signals & novelty; int_edge yields nothing.
        for i in range(10):
            exp.observe(
                {"params": {"msg_type": 1, "declared_size": 16 + i, "wire_len": 24, "_strategy": "int_edge"}},
                {"rc": 0},
                {"verdict": "negative", "is_signal": False},
                is_new_key=False,
            )
            exp.observe(
                {"params": {"msg_type": 7, "declared_size": 100 + i, "wire_len": 108, "_strategy": "int_arith"}},
                {"rc": 1},
                {"verdict": "host_wedge", "is_signal": i < 3},
                is_new_key=(i < 5),
            )
        weights = exp.op_weights()
        self.assertGreater(weights["int_arith"], weights["int_edge"])
        self.assertGreaterEqual(len(exp.frontier), 5)

        batch = exp.generate_next_batch([10, 11, 12, 13, 14], batch_num=1)
        self.assertEqual([c["index"] for c in batch], [10, 11, 12, 13, 14])
        self.assertEqual(exp.adapted_batches, 1)

    def test_unattended_sim_run_uses_adaptive_feedback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hvlab-adapt-") as td:
            home = Path(td)
            camp = home / "adapt-sim.yaml"
            camp.write_text(
                """
id: adapt-sim
engine: unattended
target: synthvid
harness: {name: synthvid}
grammar: schemas/synthvid.yaml
seeds: corpus/synthvid/valid-size
mutation: {mode: structured, seed: 101}
cases: 30
batch: 10
per_case_timeout_s: 1
checkpoint: null
sensitivity: none
oracle: {known_signatures: [], collect_dumps: false}
""",
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update({
                "HVLAB_HARNESS_HOME": str(home),
                "HVLAB_BACKEND": "sim",
                "PYTHONPATH": str(ROOT),
            })
            r = subprocess.run(
                [str(HVLABCTL), "go", str(camp), "--wait", "60"],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(ROOT),
                timeout=90,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["state"], "done")
            job_id = out["job_id"]
            state = json.loads((home / "jobs" / job_id / "state.json").read_text(encoding="utf-8"))
            self.assertIn("adaptive", state)
            self.assertGreaterEqual(state["adaptive"]["adapted_batches"], 1)
            self.assertGreaterEqual(state["adaptive"]["total_observed"], 30)


if __name__ == "__main__":
    unittest.main()