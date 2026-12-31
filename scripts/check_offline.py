"""Run local audit and simulated VM lifecycle checks with the current Python."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = (
    "tests/test_audit_review.py",
    "tests/test_evidence_audit.py",
    "tests/test_evidence_compatibility.py",
    "tests/test_hyperv_regression.py",
)
SOURCES = (
    "hyperv_harness/audit_review.py",
    "hyperv_harness/evidence.py",
    "hyperv_harness/_evidence_files.py",
    "hyperv_harness/_evidence_report.py",
    "hyperv_harness/_evidence_types.py",
    "hyperv_harness/regression.py",
    "scripts/check_offline.py",
    *TESTS,
)


def main() -> int:
    commands = [
        ("ruff", "check", *SOURCES),
        ("mypy", "--follow-imports=silent", *SOURCES),
        *(("unittest", "discover", "-s", "tests", "-p", Path(test).name) for test in TESTS),
    ]
    for command in commands:
        print("+", *command, flush=True)
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", "-m", *command],
            cwd=ROOT,
        )
        if result.returncode:
            return result.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
