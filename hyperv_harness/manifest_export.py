"""Export evidence directory manifests compatible with hyperv_harness.evidence.

Used for both job run directories and ad-hoc probe bundles. The manifest is
also the input consumed by ARTEX's non-HTTP VerifyToolArtifactProof gate:
it carries all file SHA-256 hashes, the verdict, execution parameters and the
target host / VM identifiers so a finding can be proven without HTTP traffic.
"""
from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from . import config
from .evidence import MANIFEST, OWNER_FIELDS
from .util import atomic_write_json, file_sha256, iso

PROOF_VERDICTS = frozenset({"host_bugcheck", "vmwp_crash", "host_wedge", "info_leak"})


def _extract_owner(path: Path) -> dict[str, Any] | None:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    owner = {k: obj.get(k) for k in OWNER_FIELDS}
    job_id = owner.get("job_id")
    case_index = owner.get("case_index")
    attempt_id = owner.get("attempt_id")
    if (
        isinstance(job_id, str)
        and job_id.strip()
        and isinstance(case_index, int)
        and not isinstance(case_index, bool)
        and case_index >= 0
        and isinstance(attempt_id, str)
        and attempt_id.strip()
    ):
        return owner
    return None


def _is_verdict_file(name: str) -> bool:
    return name == "verdict.json" or (name.startswith("verdict-refined-") and name.endswith(".json"))


def build_archive_manifest(
    root: Path,
    *,
    archive_id: str,
    metadata: dict[str, Any] | None = None,
    exclude: set[str] | None = None,
) -> dict[str, Any]:
    """Build a schema_version=1 manifest dict for all files under root."""
    root = Path(root)
    excluded = {MANIFEST.casefold(), "repro_bundle.zip"}
    for name in exclude or set():
        excluded.add(name.casefold())
    files: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if rel.casefold() in excluded:
            continue
        if path.name.startswith("."):
            continue
        fmt = "json" if path.suffix.lower() == ".json" else "opaque"
        entry: dict[str, Any] = {
            "path": rel,
            "size": path.stat().st_size,
            "sha256": file_sha256(path),
            "format": fmt,
        }
        if fmt == "json" and _is_verdict_file(path.name):
            owner = _extract_owner(path)
            if owner is not None:
                entry["owner"] = owner
        files.append(entry)
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "archive_id": str(archive_id),
        "source": "hyperv_harness",
        "observed_at": iso(),
        "timestamp": iso(),
        "files": files,
    }
    if metadata:
        # Extra keys are ignored by hyperv_harness.evidence.read_manifest but
        # consumed by ARTEX VerifyToolArtifactProof (verdict/target/vm ids).
        for key, value in metadata.items():
            if value is not None:
                manifest[str(key)] = value
    return manifest


def write_archive_manifest(
    root: str | Path,
    *,
    archive_id: str,
    metadata: dict[str, Any] | None = None,
) -> Path:
    root_p = Path(root)
    manifest = build_archive_manifest(root_p, archive_id=archive_id, metadata=metadata)
    out_path = root_p / MANIFEST
    atomic_write_json(out_path, manifest)
    return out_path


def write_repro_zip(root: str | Path, out_path: str | Path | None = None) -> Path:
    """Create a self-contained .zip with the manifest and every listed file."""
    root_p = Path(root)
    manifest_path = root_p / MANIFEST
    if not manifest_path.is_file():
        manifest_path = write_archive_manifest(root_p, archive_id=root_p.name)
    dest = Path(out_path) if out_path else root_p / "repro_bundle.zip"
    # Include exactly the manifest-listed members + manifest itself so an
    # extracted zip audits complete (no unlisted dotfile/extra members).
    listed: list[str] = []
    try:
        man = json.loads(manifest_path.read_text(encoding="utf-8"))
        listed = [str(f["path"]) for f in (man.get("files") or []) if isinstance(f, dict) and f.get("path")]
    except (OSError, json.JSONDecodeError):
        listed = []
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        members = listed + [MANIFEST]
        for rel in sorted(set(members)):
            path = root_p / rel
            if not path.is_file() or path.is_symlink():
                continue
            zf.write(path, arcname=rel)
    return dest


def export_job_audit_manifest(
    job_id: str,
    campaign_id: str,
    *,
    verdict: str | None = None,
    target_host: str | None = None,
    vm_id: str | None = None,
    exec_params: dict[str, Any] | None = None,
) -> Path | None:
    """Build runs/<campaign_id>/<job_id>/archive-manifest.json for evidence.audit()."""
    run_dir = config.runs_dir() / str(campaign_id) / str(job_id)
    if not run_dir.is_dir():
        return None
    meta: dict[str, Any] = {}
    if verdict:
        meta["verdict"] = verdict
    if target_host:
        meta["target_host"] = target_host
    if vm_id:
        meta["vm_id"] = vm_id
    if exec_params:
        meta["exec_params"] = exec_params
    # Enrich from the job manifest when present.
    jmanifest = config.job_dir(str(job_id)) / "manifest.json"
    if jmanifest.is_file():
        try:
            jm = json.loads(jmanifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            jm = {}
        if isinstance(jm, dict):
            meta.setdefault("job_id", jm.get("job_id"))
            meta.setdefault("campaign", jm.get("campaign"))
            meta.setdefault("target", jm.get("target"))
            meta.setdefault("vm_id", jm.get("guest") or jm.get("vm_id") or jm.get("target"))
            meta.setdefault("target_host", jm.get("target_host") or "hvlab-l1")
            meta.setdefault("exec_params", {"seed": jm.get("seed"), "batch": jm.get("batch")})
    return write_archive_manifest(run_dir, archive_id=str(job_id), metadata=meta)
