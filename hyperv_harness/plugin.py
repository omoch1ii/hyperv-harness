"""Slice 4: surface plugin manifests.

A surface is declared by one YAML manifest under plugins/<name>.yaml:

    name: vmbus_core
    module: assets/l2/vmbus_core_fuzz.ko   # L2 kernel module
    module_name: vmbus_core_fuzz           # optional, default: .ko stem
    schema: schemas/vmbus_core.yaml
    corpus: corpus/vmbus_core
    controls: {positive: ..., negative: ..., probe_field: op}
    cleanup: channel_close
    resources: [channel, gpadl, ring]
    l2:                                    # optional L2 runner hints
      unbind_driver: hyperv_drm            # driver to unbind before insmod
      insmod_params: ["handshake=1"]       # extra insmod arguments
      settle_s: 1.0                        # wait after insmod
      opened_param: opened                 # status param that must read 1
      status_keys: [opened, last_ret]      # params read back per case

The harness core holds no surface knowledge: adding a surface is
writing a manifest plus its module/schema/corpus/controls. The only
validation gate is the three controls (positive passes, negative is
rejected, probe changes the response); see runner.run_controls.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from . import config

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
REQUIRED = ("name", "module", "schema", "corpus", "controls", "cleanup", "resources")


class PluginError(ValueError):
    pass


def plugins_dir() -> Path:
    return config.ROOT / "plugins"


def _resolve(path: str, base: Path | None) -> Path:
    return config.resolve_asset(path, base)


def load_manifest(path: str | Path, *, check_files: bool = True) -> dict[str, Any]:
    """Load and validate one manifest; returns a normalized dict with
    resolved absolute paths under _module_path/_schema_path/_corpus_path
    and controls paths resolved in place."""
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = _resolve(str(p), None)
    if not p.exists():
        raise PluginError(f"plugin manifest not found: {p}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise PluginError(f"invalid manifest yaml {p}: {e}") from e
    if not isinstance(raw, dict):
        raise PluginError(f"plugin manifest must be a mapping: {p}")
    return validate_manifest(raw, manifest_dir=p.parent, check_files=check_files,
                             manifest_path=p)


def validate_manifest(raw: dict[str, Any], *, manifest_dir: Path | None = None,
                      check_files: bool = True,
                      manifest_path: Path | None = None) -> dict[str, Any]:
    m = dict(raw)
    for key in REQUIRED:
        if m.get(key) in (None, "", [], {}):
            raise PluginError(f"plugin manifest missing required field: {key}")
    name = str(m["name"])
    if not NAME_RE.match(name):
        raise PluginError(f"plugin name must match {NAME_RE.pattern}: {name!r}")
    m["name"] = name
    if not isinstance(m["resources"], list) or not all(
        isinstance(r, str) and r for r in m["resources"]
    ):
        raise PluginError("plugin resources must be a list of names")
    controls = m["controls"]
    if not isinstance(controls, dict):
        raise PluginError("plugin controls must be a mapping")
    for key in ("positive", "negative", "probe_field"):
        if not controls.get(key):
            raise PluginError(f"plugin controls.{key} is required")
    m["cleanup"] = str(m["cleanup"])

    module_path = _resolve(str(m["module"]), manifest_dir)
    schema_path = _resolve(str(m["schema"]), manifest_dir)
    corpus_path = _resolve(str(m["corpus"]), manifest_dir)
    controls_norm: dict[str, Any] = {"probe_field": str(controls["probe_field"])}
    for key in ("positive", "negative"):
        cpath = _resolve(str(controls[key]), manifest_dir)
        controls_norm[key] = str(cpath)
        if check_files and not cpath.exists():
            raise PluginError(f"plugin controls.{key} not found: {cpath}")
    if check_files:
        if not module_path.exists():
            raise PluginError(f"plugin module not found: {module_path}")
        if not schema_path.exists():
            raise PluginError(f"plugin schema not found: {schema_path}")
        if not corpus_path.exists():
            raise PluginError(f"plugin corpus not found: {corpus_path}")
    m["controls"] = controls_norm
    m["module_name"] = str(m.get("module_name") or module_path.stem)
    l2 = m.get("l2") or {}
    if not isinstance(l2, dict):
        raise PluginError("plugin l2 must be a mapping")
    runner = str(l2.get("runner") or "module")
    if runner not in ("module", "python"):
        raise PluginError(f"plugin l2.runner must be module or python: {runner!r}")
    m["l2"] = {
        "runner": runner,
        "unbind_driver": str(l2["unbind_driver"]) if l2.get("unbind_driver") else None,
        "insmod_params": [str(x) for x in (l2.get("insmod_params") or [])],
        "settle_s": float(l2.get("settle_s", 0.2)),
        "opened_param": str(l2["opened_param"]) if l2.get("opened_param") else None,
        "cleanup_trigger_op": (
            int(l2["cleanup_trigger_op"]) if l2.get("cleanup_trigger_op") is not None else None
        ),
        "cleanup_each_case": bool(l2.get("cleanup_each_case", False)),
        "post_case_settle_s": (
            float(l2["post_case_settle_s"]) if l2.get("post_case_settle_s") is not None else 0.0
        ),
        "status_keys": [str(x) for x in (l2.get("status_keys") or [])],
    }
    m["_manifest_path"] = str(manifest_path) if manifest_path else None
    m["_module_path"] = str(module_path)
    m["_schema_path"] = str(schema_path)
    m["_corpus_path"] = str(corpus_path)
    return m


def find_manifest(name: str) -> dict[str, Any] | None:
    """Manifest for a target name, or None if the surface is not
    plugin-declared (legacy campaigns keep working without one)."""
    cand = plugins_dir() / f"{name}.yaml"
    if cand.exists():
        return load_manifest(cand)
    return None


def list_manifests() -> list[dict[str, Any]]:
    out = []
    d = plugins_dir()
    if d.exists():
        for p in sorted(d.glob("*.yaml")):
            out.append(load_manifest(p))
    return out


def l2_spec(manifest: dict[str, Any]) -> dict[str, Any]:
    """JSON-serializable spec shipped to hvlab-l2run in the batch tar.
    This is the whole surface knowledge the L2 runner needs."""
    return {
        "name": manifest["name"],
        "module_name": manifest["module_name"],
        "module_file": Path(manifest["_module_path"]).name,
        "cleanup": manifest["cleanup"],
        "resources": list(manifest["resources"]),
        "l2": dict(manifest["l2"]),
    }
