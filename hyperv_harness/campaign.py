from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any

import yaml

from . import config
from .mutator import (
    generate_cases,
    load_cases_jsonl,
    load_schema,
    normalize_cases_from,
    write_cases_jsonl,
)
from .util import file_sha256

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class CampaignError(ValueError):
    pass


def _is_autonomous_engine(engine: str | None) -> bool:
    """Autonomous engines share the unattended defaults (budget/warm start/adaptive)."""
    return str(engine or "hypothesis").strip().lower() in ("unattended", "adaptive")


def _resolve(path: str, campaign_dir: Path) -> Path:
    """Resolve a campaign asset while confining it to allowlisted roots.

    Relative paths resolve against the campaign directory first, then the
    harness root (existing examples use schemas/... and corpus/...). Absolute
    paths and paths escaping the campaign directory are accepted only if the
    resolved target is inside jobs/, campaigns/, assets/, corpus/, schemas/,
    plugins/ or examples/. Symlinks are resolved before the check.
    """
    raw = Path(str(path)).expanduser()
    candidates: list[Path] = []
    if raw.is_absolute():
        candidates.append(raw)
    else:
        candidates.append(campaign_dir / raw)
        candidates.append(config.ROOT / raw)
    roots = config.strict_allowed_roots()
    # A campaign may reference sibling files from its own directory (never
    # its parent via ".."; resolved escapes are rejected below).
    try:
        cdir = Path(campaign_dir).expanduser().resolve()
        roots.append(cdir)
    except (OSError, RuntimeError):
        pass
    chosen: Path | None = None
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except (OSError, RuntimeError):
            continue
        allowed = any(
            resolved == root or resolved.is_relative_to(root) for root in roots
        )
        if not allowed:
            continue
        if cand.exists():
            chosen = resolved
            break
        if chosen is None:
            chosen = resolved
    if chosen is None:
        raise CampaignError(
            f"asset path outside allowed roots (jobs/, campaigns/, assets/, corpus/): {path}"
        )
    # Final fail-closed check: reject any resolved escape (symlink tricks).
    resolved = chosen.resolve()
    if not any(resolved == r or resolved.is_relative_to(r) for r in roots):
        raise CampaignError(f"asset path escapes allowed roots: {path}")
    return resolved


def load_campaign(path: str | Path) -> dict[str, Any]:
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise CampaignError(f"campaign yaml not found: {p}")
    raw = p.read_text(encoding="utf-8")
    try:
        cfg = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise CampaignError(f"invalid yaml: {e}") from e
    if not isinstance(cfg, dict):
        raise CampaignError("campaign yaml must be a mapping")
    cid = str(cfg.get("id", ""))
    if not ID_RE.match(cid):
        raise CampaignError("campaign id must match [A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
    target = str(cfg.get("target", ""))
    if not target:
        raise CampaignError("target is required")
    guest_raw = cfg.get("guest")
    try:
        guest_info = config.get_guest(str(guest_raw) if guest_raw is not None else "l2")
    except ValueError as e:
        raise CampaignError(str(e)) from e
    cfg["guest"] = guest_info["id"]
    if guest_info.get("os") == "windows":
        raise CampaignError(
            "campaigns are not supported on Windows guest 'l2-win' "
            "(use hv_run_probe or hvlabctl preflight --guest l2-win)"
        )
    # Slice 4: surface plugin manifest. An explicit `plugin:` key (or a
    # manifest matching the target) supplies grammar/seeds/controls
    # defaults; explicit campaign fields always win per key. Controls
    # are always auto-filled from the manifest: a campaign without a
    # positive control must not reach exploration (audit 2026-12-29).
    from .plugin import PluginError, find_manifest, load_manifest

    manifest = None
    plugin_raw = cfg.get("plugin")
    try:
        if plugin_raw:
            cand = None
            try:
                cand = _resolve(str(plugin_raw), p.parent)
            except CampaignError:
                cand = None
            if cand is not None and cand.exists() and cand.suffix in (".yaml", ".yml"):
                manifest = load_manifest(cand)
            else:
                # Plugin name (e.g. "vmbus_core"): resolved via plugins/ manifests,
                # not as a filesystem path.
                manifest = find_manifest(str(plugin_raw))
                if manifest is None:
                    raise CampaignError(f"plugin manifest not found: {plugin_raw}")
        else:
            manifest = find_manifest(target)
    except PluginError as e:
        raise CampaignError(str(e)) from e
    if manifest is not None:
        if manifest["name"] != target:
            raise CampaignError(
                f"plugin {manifest['name']!r} does not match target {target!r}")
        cfg["plugin"] = manifest["name"]
        cfg["_plugin"] = manifest
        cfg.setdefault("grammar", manifest["_schema_path"])
        if not cfg.get("cases_from"):
            cfg.setdefault("seeds", manifest["_corpus_path"])
        merged_controls = dict(manifest["controls"])
        merged_controls.update(cfg.get("controls") or {})
        cfg["controls"] = merged_controls
    if "harness" not in cfg:
        cfg["harness"] = {"name": target}
    elif isinstance(cfg["harness"], str):
        cfg["harness"] = {"name": cfg["harness"]}
    if not isinstance(cfg.get("harness"), dict):
        raise CampaignError("harness must be a mapping or string")

    grammar_path_raw = cfg.get("grammar")
    if not grammar_path_raw:
        # Fall back to a schema matching the target name.
        grammar_path_raw = f"schemas/{target}.yaml"
    schema_path = _resolve(str(grammar_path_raw), p.parent)
    if not schema_path.exists():
        raise CampaignError(f"schema not found: {schema_path}")
    schema = load_schema(schema_path)
    if schema.get("target") != target:
        raise CampaignError(
            f"schema target {schema.get('target')!r} does not match campaign target {target!r}"
        )
    cfg["_path"] = str(p)
    cfg["_dir"] = str(p.parent)
    cfg["_raw_sha256"] = file_sha256(p)
    cfg["_schema_path"] = str(schema_path)
    cfg["_schema"] = schema

    cases_from = cfg.get("cases_from")
    if cases_from:
        cfg["_cases_from"] = str(_resolve(str(cases_from), p.parent))
    else:
        cfg["_cases_from"] = None
        seeds_raw = cfg.get("seeds")
        if not seeds_raw:
            raise CampaignError("seeds or cases_from is required")
        seeds_path = _resolve(str(seeds_raw), p.parent)
        if not seeds_path.exists():
            raise CampaignError(f"seeds path not found: {seeds_path}")
        cfg["_seeds_path"] = str(seeds_path)

    mutation = cfg.get("mutation") or {}
    if not isinstance(mutation, dict):
        raise CampaignError("mutation must be a mapping")
    cfg["mutation"] = mutation
    cfg["mode"] = str(mutation.get("mode", "structured"))
    cfg["ops"] = mutation.get("ops")
    cfg["seed"] = int(mutation.get("seed", 1337))

    # --- Slice 1: engine / hypothesis packet / budget / controls ---
    engine = str(cfg.get("engine", "hypothesis")).strip().lower()
    if engine not in ("hypothesis", "unattended", "adaptive"):
        raise CampaignError("engine must be hypothesis, unattended or adaptive")
    cfg["engine"] = engine

    hyp = cfg.get("hypothesis")
    if hyp is None:
        hyp = {}
    if isinstance(hyp, str):
        hyp = {"pattern": hyp}
    if not isinstance(hyp, dict):
        raise CampaignError("hypothesis must be a string or a mapping")
    hyp_norm: dict[str, Any] = {}
    for key in ("target_function", "pattern", "reachability", "refutation"):
        if hyp.get(key) is not None:
            hyp_norm[key] = str(hyp[key])
    for key, val in hyp.items():
        if key not in hyp_norm:
            hyp_norm[str(key)] = val
    cfg["hypothesis"] = hyp_norm

    budget = cfg.get("budget") or {}
    if not isinstance(budget, dict):
        raise CampaignError("budget must be a mapping")

    def _budget_int(name: str, default: int, minimum: int, maximum: int) -> int:
        raw = budget.get(name, default)
        try:
            v = int(raw)
        except (TypeError, ValueError) as e:
            raise CampaignError(f"budget.{name} must be an integer") from e
        if v < minimum or v > maximum:
            raise CampaignError(f"budget.{name} out of range [{minimum}, {maximum}]")
        return v

    def _budget_float(name: str, default: float, minimum: float, maximum: float) -> float:
        raw = budget.get(name, default)
        if raw is None:
            return default
        try:
            v = float(raw)
        except (TypeError, ValueError) as e:
            raise CampaignError(f"budget.{name} must be a number") from e
        if v < minimum or v > maximum:
            raise CampaignError(f"budget.{name} out of range [{minimum}, {maximum}]")
        return v

    autonomous = _is_autonomous_engine(engine)
    default_cases = 20000 if autonomous else 2000
    default_wall = 360 if autonomous else 60
    budget_cases_explicit = budget.get("cases") is not None
    budget_cases = budget.get("cases", cfg.get("cases"))
    wall_s_raw = budget.get("wall_s")
    wall_s: float | None = None
    if wall_s_raw is not None:
        try:
            wall_s = float(wall_s_raw)
        except (TypeError, ValueError) as e:
            raise CampaignError("budget.wall_s must be a number") from e
        if wall_s < 0 or wall_s > 6_000_000:
            raise CampaignError("budget.wall_s out of range [0, 6000000]")
        wall_min_value: float = wall_s / 60.0
    else:
        wall_min_value = _budget_int("wall_min", default_wall, 0, 100000)
    cfg["budget"] = {
        "cases": _budget_int("cases", int(budget_cases) if budget_cases is not None else default_cases, 0, 1_000_000)
        if budget_cases is not None
        else default_cases,
        "wall_min": wall_min_value,
        "recoveries": _budget_int("recoveries", 5, 0, 100000),
        "max_consecutive_errors": _budget_int("max_consecutive_errors", 10, 0, 100000),
        "max_inconclusive_ratio": _budget_float("max_inconclusive_ratio", 0.5, 0.0, 1.0),
        "max_inconclusive_min_cases": _budget_int("max_inconclusive_min_cases", 50, 1, 100000),
    }
    if wall_s is not None:
        # Explicit wall_s override wins over any pre-existing wall_min.
        cfg["budget"]["wall_s"] = wall_s
    if isinstance(cfg.get("recovery"), dict) and cfg["recovery"].get("max_recoveries") is not None:
        try:
            mr = int(cfg["recovery"]["max_recoveries"])
        except (TypeError, ValueError) as e:
            raise CampaignError("recovery.max_recoveries must be an integer") from e
        if mr < 0 or mr > 100000:
            raise CampaignError("recovery.max_recoveries out of range")
        cfg["budget"]["recoveries"] = mr

    controls = cfg.get("controls") or {}
    if not isinstance(controls, dict):
        raise CampaignError("controls must be a mapping")
    controls_norm: dict[str, Any] = {}
    for key in ("positive", "negative"):
        if controls.get(key):
            cpath = _resolve(str(controls[key]), p.parent)
            if not cpath.exists():
                raise CampaignError(f"controls.{key} not found: {cpath}")
            controls_norm[key] = str(cpath)
    if controls.get("probe_field"):
        controls_norm["probe_field"] = str(controls["probe_field"])
    cfg["controls"] = controls_norm

    try:
        if budget_cases_explicit:
            cfg["cases_total"] = int(cfg["budget"]["cases"])
            # Keep top-level cases consistent for cases_from slicing.
            cfg["cases"] = cfg["cases_total"]
        else:
            cfg["cases_total"] = int(cfg.get("cases", cfg["budget"]["cases"]))
    except (TypeError, ValueError) as e:
        raise CampaignError("cases must be an integer") from e
    if cfg["_cases_from"] is None and cfg["cases_total"] <= 0:
        raise CampaignError("cases must be > 0 when cases_from is not used")

    def _int(name: str, default: int, minimum: int = 1, maximum: int = 10**9) -> int:
        try:
            v = int(cfg.get(name, default))
        except (TypeError, ValueError) as e:
            raise CampaignError(f"{name} must be an integer") from e
        if v < minimum or v > maximum:
            raise CampaignError(f"{name} out of range [{minimum}, {maximum}]")
        return v

    cfg["batch"] = _int("batch", 100, 1, 100000)
    cfg["per_case_timeout_s"] = _int("per_case_timeout_s", 3, 1, 300)
    # Module setup (insmod + host handshake) is not a case: the synthvid
    # handshake alone can wait 10s, so keep this separate from the
    # per-case timeout.
    cfg["setup_timeout_s"] = _int("setup_timeout_s", 30, 5, 600)
    # Optional case-phase idle watchdog override (seconds of silence
    # between L2 results before a wedge is declared). Unset means
    # per_case_timeout_s + 7; the backend clamps it to at least
    # per_case_timeout_s + 5 so the L2 timed_out path still wins.
    if cfg.get("idle_timeout_s") is not None:
        cfg["idle_timeout_s"] = _int("idle_timeout_s", 0, 1, 600)
    else:
        cfg["idle_timeout_s"] = None
    if cfg["cases_total"] > 1_000_000:
        raise CampaignError("cases exceeds hard limit 1,000,000")

    oracle = cfg.get("oracle") or {}
    if not isinstance(oracle, dict):
        raise CampaignError("oracle must be a mapping")
    oracle.setdefault("known_signatures", [])
    if not isinstance(oracle["known_signatures"], list):
        raise CampaignError("oracle.known_signatures must be a list")
    _collect_dumps_explicit = "collect_dumps" in oracle
    oracle.setdefault("collect_dumps", False)
    cfg["oracle"] = oracle

    job_cfg = cfg.get("job") or {}
    if not isinstance(job_cfg, dict):
        raise CampaignError("job must be a mapping")
    job_cfg.setdefault("detach", True)
    job_cfg.setdefault("resume", True)
    job_cfg.setdefault("summary_max_bytes", 2048)
    summary_max = int(job_cfg["summary_max_bytes"])
    if summary_max < 512 or summary_max > 65536:
        summary_max = 2048
    job_cfg["summary_max_bytes"] = summary_max
    cfg["job"] = job_cfg

    rec = cfg.get("recovery") or {}
    if not isinstance(rec, dict):
        raise CampaignError("recovery must be a mapping")
    rec.setdefault("on_wedge", "vmms_restart_resume")
    rec.setdefault("on_known_signature", "classify_and_continue")
    rec.setdefault("on_bugcheck", "collect_then_restore")
    cfg["recovery"] = rec

    checkpoint = cfg.get("checkpoint")
    cfg["checkpoint"] = str(checkpoint) if checkpoint else None
    sensitivity = str(cfg.get("sensitivity", "none"))
    if sensitivity not in ("none", "pageheap", "verifier", "both"):
        raise CampaignError("sensitivity must be none, pageheap, verifier or both")
    cfg["sensitivity"] = sensitivity
    # Slice 3: reboot-inclusive sensitivity toggle only on explicit
    # opt-in; otherwise a profile mismatch stops the campaign.
    cfg["sensitivity_allow_reboot"] = bool(cfg.get("sensitivity_allow_reboot", False))
    repro_cfg = cfg.get("repro") or {}
    if not isinstance(repro_cfg, dict):
        raise CampaignError("repro must be a mapping")
    cfg["repro"] = {
        "auto": bool(repro_cfg.get("auto", True)),
        "of": str(repro_cfg["of"]) if repro_cfg.get("of") else None,
        "signature": str(repro_cfg["signature"]) if repro_cfg.get("signature") else None,
    }
    min_cfg = cfg.get("minimize") or {}
    if not isinstance(min_cfg, dict):
        raise CampaignError("minimize must be a mapping")
    try:
        max_trials = int(min_cfg.get("max_trials", 20))
        wall_min = float(min_cfg.get("wall_min", 10))
    except (TypeError, ValueError) as e:
        raise CampaignError("minimize.max_trials/wall_min must be numeric") from e
    if max_trials < 0 or max_trials > 1000 or wall_min <= 0:
        raise CampaignError("minimize budget out of range")
    cfg["minimize"] = {"max_trials": max_trials, "wall_min": wall_min}
    cfg.setdefault("backend", None)

    # --- Slice 2: campaign kind (race), archive ---
    kind = str(cfg.get("kind", "normal"))
    if kind not in ("normal", "race"):
        raise CampaignError("kind must be normal or race")
    cfg["kind"] = kind
    race_cfg = cfg.get("race") or {}
    if not isinstance(race_cfg, dict):
        raise CampaignError("race must be a mapping")
    raw_repeats = race_cfg.get("repeats", cfg.get("race_repeats", 5))
    try:
        repeats = int(raw_repeats) if raw_repeats is not None else 5
    except (TypeError, ValueError) as e:
        raise CampaignError("race.repeats must be an integer") from e
    if repeats < 1 or repeats > 1000:
        raise CampaignError("race.repeats out of range [1, 1000]")
    cfg["race"] = {"repeats": repeats}

    archive_cfg = cfg.get("archive") or {}
    if not isinstance(archive_cfg, dict):
        raise CampaignError("archive must be a mapping")
    try:
        cap = int(archive_cfg.get("cap", 200))
    except (TypeError, ValueError) as e:
        raise CampaignError("archive.cap must be an integer") from e
    if cap < 1 or cap > 100000:
        raise CampaignError("archive.cap out of range [1, 100000]")
    cfg["archive"] = {"cap": cap, "enabled": bool(archive_cfg.get("enabled", True))}

    storage_raw = str(cfg.get("storage") or os.environ.get("HVLAB_STORAGE", "full")).strip().lower()
    if storage_raw not in ("full", "compact"):
        raise CampaignError("storage must be 'full' or 'compact'")
    cfg["storage"] = storage_raw
    cfg["l1_fast_collect"] = bool(cfg.get("l1_fast_collect", True))
    cfg["adaptive_streaming"] = bool(cfg.get("adaptive_streaming", True))

    adaptive_raw = mutation.get("adaptive")
    if adaptive_raw is None:
        cfg["adaptive"] = (
            _is_autonomous_engine(engine)
            and not cfg.get("_cases_from")
            and kind == "normal"
            and cfg["mode"] != "seed_only"
        )
    else:
        cfg["adaptive"] = bool(adaptive_raw)
    # D-3: adaptive/autonomous campaigns collect dumps by default (size caps
    # are split between user dumps and kernel minidumps).
    if not _collect_dumps_explicit and (
        cfg.get("adaptive") or _is_autonomous_engine(cfg.get("engine"))
    ):
        cfg["oracle"]["collect_dumps"] = True
    cdb_loc_raw = str(
        cfg.get("cdb_location") or os.environ.get("HVLAB_CDB_LOCATION", "l0")
    ).strip().lower() or "l0"
    if cdb_loc_raw not in ("l0", "l1"):
        raise CampaignError("cdb_location must be 'l0' or 'l1'")
    cfg["cdb_location"] = cdb_loc_raw
    cfg["lazy_checkpoint"] = bool(cfg.get("lazy_checkpoint", True))
    try:
        cfg["bisect_max_recoveries"] = int(cfg.get("bisect_max_recoveries", 4))
    except (TypeError, ValueError):
        cfg["bisect_max_recoveries"] = 4
    return cfg


def build_cases(
    cfg: dict[str, Any],
    out_path: str | Path,
    *,
    limit_count: int | None = None,
) -> list[dict[str, Any]]:
    schema = cfg["_schema"]
    if cfg.get("_cases_from"):
        cases = normalize_cases_from(cfg["_cases_from"], schema)
        if cfg.get("cases"):
            # Explicit case files may also specify an upper bound.
            cases = cases[: int(cfg["cases"])]
        cfg["cases_total"] = len(cases)
    else:
        extra_seeds: list[dict[str, Any]] = []
        rotation = False
        if _is_autonomous_engine(cfg.get("engine")) and cfg.get("archive", {}).get("enabled", True):
            # Strategy rotation + archive seed preference (Slice 2).
            from .archive import Archive

            rotation = True
            arch = Archive(cap=int(cfg["archive"]["cap"]))
            for entry in arch.select_seeds(str(cfg["target"]), limit=20):
                if isinstance(entry.get("params"), dict):
                    extra_seeds.append(entry["params"])
            cfg["_archive_seeds_used"] = len(extra_seeds)
            cfg["_archive_snapshot"] = arch.snapshot_hash(str(cfg["target"]))
        gen_count = int(cfg["cases_total"])
        if limit_count is not None:
            gen_count = max(1, min(gen_count, int(limit_count)))
        cases = generate_cases(
            cfg["_schema_path"],
            cfg["_seeds_path"],
            gen_count,
            seed=int(cfg["seed"]),
            ops=cfg.get("ops"),
            mode=cfg.get("mode", "structured"),
            extra_seeds=extra_seeds or None,
            strategy_rotation=rotation,
        )
    if cfg.get("kind") == "race":
        # Each case is attempted repeats times; attempts share a race
        # group so the summary can report attempts/successes.
        from .mutator import make_case

        repeats = int(cfg.get("race", {}).get("repeats", 5))
        expanded: list[dict[str, Any]] = []
        for case in cases:
            group = str(case["case_sha256"])
            for attempt in range(repeats):
                params = copy.deepcopy(case.get("params", {}))
                params["_race_group"] = group
                params["_race_attempt"] = attempt
                rec = make_case(str(case["target"]), params)
                rec["index"] = len(expanded)
                expanded.append(rec)
        cases = expanded
        cfg["cases_total"] = len(cases)
    if not cases:
        raise CampaignError("campaign produced zero cases")
    write_cases_jsonl(out_path, cases)
    return cases


def load_cases(path: str | Path) -> list[dict[str, Any]]:
    return load_cases_jsonl(path)


def make_ab_campaigns(
    yaml_path: str | Path,
    out_dir: str | Path,
    cases: int = 500,
) -> list[Path]:
    """Slice 3 A/B template: same corpus/seed, 3 sensitivity profiles.

    Generated campaigns carry sensitivity_allow_reboot: true so a
    serialized go --batch run toggles (and reboots) between profiles
    by itself; generating them changes nothing in the lab.
    """
    src = Path(yaml_path).expanduser().resolve()
    raw = yaml.safe_load(src.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise CampaignError("campaign yaml must be a mapping")
    base_id = str(raw.get("id", "campaign"))
    out = Path(out_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for profile in ("none", "pageheap", "verifier"):
        cfg = copy.deepcopy(raw)
        cfg["id"] = f"{base_id}-ab-{profile}"
        cfg["sensitivity"] = profile
        cfg["sensitivity_allow_reboot"] = True
        cfg["cases"] = int(cases)
        budget = dict(cfg.get("budget") or {})
        budget["cases"] = int(cases)
        cfg["budget"] = budget
        path = out / f"{cfg['id']}.yaml"
        path.write_text(
            yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )
        written.append(path)
    return written
