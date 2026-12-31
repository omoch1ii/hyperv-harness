from __future__ import annotations

import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

GUESTS: dict[str, dict[str, Any]] = {
    "l2": {
        "id": "l2",
        "vm_name": "HVLab-L2",
        "ssh_host": "hvlab-l2",
        "os": "linux",
        "expect_secureboot": "off",
        "expect_vtpm": False,
    },
    "l2-vtpm": {
        "id": "l2-vtpm",
        "vm_name": "HVLab-L2-vTPM",
        "ssh_host": "hvlab-l2-vtpm",
        "os": "linux",
        "expect_secureboot": "on",
        "expect_vtpm": True,
    },
    "l2-win": {
        "id": "l2-win",
        "vm_name": "HVLab-L2-Win",
        "ssh_host": "hvlab-l2-win",
        "os": "windows",
        "expect_secureboot": "on",
        "expect_vtpm": True,
    },
}


def get_guest(name: str | None = None) -> dict[str, Any]:
    gid = (name or os.environ.get("HVLAB_GUEST") or "l2").strip().lower()
    if gid not in GUESTS:
        valid = ", ".join(sorted(GUESTS))
        raise ValueError(f"unknown guest {gid!r}; expected one of: {valid}")
    return dict(GUESTS[gid])


def symbol_path() -> str:
    lab_root = os.environ.get("HVLAB_LAB_ROOT") or r"C:\HyperV-Lab"
    return (
        os.environ.get("HVLAB_SYMBOL_PATH")
        or rf"srv*{lab_root}\symbols*https://msdl.microsoft.com/download/symbols"
    )


def kdnet_settings() -> tuple[int, str]:
    port = int(os.environ.get("HVLAB_KDNET_PORT") or "50000")
    key = os.environ.get("HVLAB_KDNET_KEY") or "1.2.3.4"
    return port, key


def harness_home() -> Path:
    """State/output root. Overridable for tests and sandboxed runs."""
    env = os.environ.get("HVLAB_HARNESS_HOME")
    if env:
        return Path(env).expanduser().resolve()
    return ROOT


def state_dir() -> Path:
    return harness_home() / ".state"


def db_path() -> Path:
    return state_dir() / "state.db"


def lock_path() -> Path:
    return state_dir() / "hvlab.lock"


def events_path() -> Path:
    return state_dir() / "events.jsonl"


def jobs_dir() -> Path:
    return harness_home() / "jobs"


def job_dir(job_id: str) -> Path:
    return jobs_dir() / job_id


def runs_dir() -> Path:
    return harness_home() / "runs"


def resolve_asset(path: str | os.PathLike[str], campaign_dir: Path | None = None) -> Path:
    p = Path(path).expanduser()
    if p.is_absolute():
        return p
    # Campaign-relative first, then harness root (design examples use schemas/...).
    if campaign_dir is not None:
        cand = campaign_dir / p
        if cand.exists():
            return cand
    return ROOT / p


def strict_allowed_roots() -> list[Path]:
    """Allowlisted roots for user-supplied upload/campaign paths.

    The design narrows the MCP attack surface to the four staging trees
    (jobs/, campaigns/, assets/, corpus/) plus the read-only templates that
    campaigns legitimately reference (examples/, schemas/, plugins/).
    """
    home = harness_home().resolve()
    roots = [
        home / "jobs",
        home / "campaigns",
        home / "assets",
        home / "corpus",
        ROOT / "jobs",
        ROOT / "campaigns",
        ROOT / "assets",
        ROOT / "corpus",
        ROOT / "examples",
        ROOT / "schemas",
        ROOT / "plugins",
    ]
    extra = os.environ.get("HVLAB_MCP_ALLOWED_ROOTS") or ""
    for raw in extra.split(":"):
        item = raw.strip()
        if item:
            roots.append(Path(item).expanduser().resolve())
    return roots


def upload_allowed_roots() -> list[Path]:
    """Strict four-tree roots for MCP upload_paths (no template dirs)."""
    home = harness_home().resolve()
    roots = [
        home / "jobs", home / "campaigns", home / "assets", home / "corpus",
        ROOT / "jobs", ROOT / "campaigns", ROOT / "assets", ROOT / "corpus",
    ]
    extra = os.environ.get("HVLAB_MCP_ALLOWED_ROOTS") or ""
    for raw in extra.split(":"):
        item = raw.strip()
        if item:
            roots.append(Path(item).expanduser().resolve())
    return roots


def is_under_allowed_root(path: str | os.PathLike[str], roots: list[Path] | None = None) -> bool:
    try:
        resolved = Path(path).expanduser().resolve()
    except (OSError, RuntimeError):
        return False
    for root in roots if roots is not None else strict_allowed_roots():
        try:
            if resolved == root or resolved.is_relative_to(root.resolve()):
                return True
        except (OSError, RuntimeError):
            continue
    return False


def ssh_config_args() -> list[str]:
    cfg = os.environ.get("HVLAB_SSH_CONFIG")
    candidates = [Path(cfg).expanduser()] if cfg else [
        Path.home() / ".ssh" / "hvlab-config",
        Path.home() / ".ssh" / "config",
    ]
    for c in candidates:
        if c.exists():
            return ["-F", str(c)]
    return []
