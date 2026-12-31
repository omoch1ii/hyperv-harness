#!/usr/bin/env python3
"""Repeatable sim-backend throughput benchmark (200 cases, 100 archive entries)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    os.environ["HVLAB_BACKEND"] = "sim"
    with tempfile.TemporaryDirectory(prefix="hvlab-bench-") as td:
        os.environ["HVLAB_HARNESS_HOME"] = td
        from hyperv_harness import runner
        from hyperv_harness.archive import Archive

        arch = Archive(cap=200)
        for i in range(100):
            arch.add(
                "synthvid",
                {
                    "key": f"synthetic-key-{i}",
                    "case_sha256": f"{i:064x}",
                    "params": {"msg_type": 1},
                },
            )
        camp = Path(td) / "bench.yaml"
        camp.write_text(
            "id: bench-200\n"
            "target: synthvid\n"
            "cases: 200\n"
            "batch: 200\n"
            "per_case_timeout_s: 3\n"
            "sensitivity: none\n"
            "oracle: {known_signatures: [], collect_dumps: false}\n",
            encoding="utf-8",
        )
        t0 = time.monotonic()
        job = runner.create_job(camp, detach=False, run_inline=True)
        rc = runner.run_job(job["job_id"])
        wall_s = time.monotonic() - t0
        st = runner.status_obj(job["job_id"])
        done = int(st.get("cases_done", 0))
        out = {
            "ok": rc == 0 and done == 200,
            "cases": done,
            "wall_s": round(wall_s, 4),
            "cases_per_sec": round(done / wall_s, 2) if wall_s > 0 else 0.0,
        }
        print(json.dumps(out, separators=(",", ":")))
        return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
