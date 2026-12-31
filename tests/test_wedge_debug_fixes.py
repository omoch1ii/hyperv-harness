from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hyperv_harness.backend import PS_COLLECT  # noqa: E402
from hyperv_harness.mutator import load_schema, normalize_cases_from  # noqa: E402
from hyperv_harness.runner import match_result_case  # noqa: E402


class MatchResultCaseTest(unittest.TestCase):
    def test_index_wins_over_duplicate_sha(self) -> None:
        sha = "a" * 64
        cases = [
            {"index": 7, "case_sha256": sha},
            {"index": 16, "case_sha256": sha},
        ]
        got = match_result_case(cases, {"index": 16, "case_sha256": sha})
        self.assertEqual(got["index"], 16)

    def test_sha_fallback_without_index(self) -> None:
        cases = [{"index": 3, "case_sha256": "b" * 64}]
        got = match_result_case(cases, {"case_sha256": "b" * 64})
        self.assertEqual(got["index"], 3)
        self.assertIsNone(match_result_case(cases, {"index": 9}))


class NormalizeCasesFromTest(unittest.TestCase):
    def _normalize(self, items: list[dict]) -> list[dict]:
        schema = load_schema(ROOT / "schemas" / "synthvid.yaml")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cases.jsonl"
            path.write_text(
                "\n".join(json.dumps(x) for x in items) + "\n", encoding="utf-8"
            )
            return normalize_cases_from(path, schema)

    def test_replicate_metadata_preserved_and_unique(self) -> None:
        params = {"msg_type": 1, "declared_size": 0, "wire_len": 0}
        cases = self._normalize([
            {"params": params, "condition": "A", "replicate": 0},
            {"params": params, "condition": "A", "replicate": 1},
            {"params": params, "condition": "C", "replicate": 0},
        ])
        self.assertEqual(len({c["case_sha256"] for c in cases}), 3)
        self.assertEqual(
            cases[0]["params"]["_case_meta"], {"condition": "A", "replicate": 0}
        )

    def test_identical_entries_disambiguated(self) -> None:
        params = {"msg_type": 1, "declared_size": 0, "wire_len": 0}
        cases = self._normalize([{"params": params}, {"params": params}])
        self.assertNotEqual(cases[0]["case_sha256"], cases[1]["case_sha256"])
        self.assertEqual(cases[1]["params"]["_duplicate_occurrence"], 1)


class CollectThreadSnapshotTest(unittest.TestCase):
    def test_ps_collect_captures_vmwp_threads(self) -> None:
        self.assertIn("ThreadSnap 'vmwp'", PS_COLLECT)
        self.assertIn("WaitReason", PS_COLLECT)


if __name__ == "__main__":
    unittest.main()
