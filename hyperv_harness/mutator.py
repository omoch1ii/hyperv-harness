from __future__ import annotations

import copy
import json
import random
from pathlib import Path
from typing import Any

import yaml

from .util import case_sha256, ensure_dir


def load_schema(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict) or "target" not in data:
        raise ValueError(f"invalid schema: {path}")
    data.setdefault("defaults", {})
    data.setdefault("fields", {})
    data.setdefault("mutation_ops", {})
    return data


def _seed_files(path: str | Path) -> list[Path]:
    p = Path(path)
    if p.is_file():
        return [p]
    if p.is_dir():
        return sorted(x for x in p.iterdir() if x.suffix.lower() in (".json", ".yaml", ".yml"))
    raise FileNotFoundError(f"seeds path not found: {path}")


def load_seeds(path: str | Path, schema: dict[str, Any]) -> list[dict[str, Any]]:
    defaults = schema.get("defaults", {})
    out: list[dict[str, Any]] = []
    for sf in _seed_files(path):
        if sf.suffix.lower() == ".json":
            data = json.loads(sf.read_text(encoding="utf-8"))
        else:
            data = yaml.safe_load(sf.read_text(encoding="utf-8"))
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict) and "params" in data:
            items = [data]
        elif isinstance(data, dict):
            items = [{"params": data}]
        else:
            continue
        for item in items:
            params = copy.deepcopy(defaults)
            params.update(copy.deepcopy(item.get("params", {})))
            out.append(params)
    if not out:
        raise ValueError(f"no seeds loaded from {path}")
    return out


def _boundary_for(schema: dict[str, Any], field: str, default: Any) -> list[Any]:
    spec = schema.get("fields", {}).get(field, {})
    vals = spec.get("boundary") or spec.get("values")
    if vals:
        return list(vals)
    # Generic integer fallback around the current value.
    if isinstance(default, int):
        return [0, 1, max(0, default - 1), default + 1, 0x7FFF, 0xFFFF, 0xFFFFFFFF]
    return [default]


def _match_when(params: dict[str, Any], when: dict[str, Any]) -> bool:
    for k, cond in when.items():
        val = params.get(k)
        if isinstance(cond, dict):
            if "non_empty" in cond:
                if bool(val) != bool(cond["non_empty"]):
                    return False
            if "neq" in cond:
                if val == cond["neq"]:
                    return False
            if "in" in cond:
                if val not in cond["in"]:
                    return False
        else:
            if val != cond:
                return False
    return True


def active_field_set(schema: dict[str, Any], params: dict[str, Any]) -> set[str] | None:
    """Return the set of fields that actually affect wire/call behavior for params.

    Returns None when the schema does not declare active_fields (all fields active).
    """
    af = schema.get("active_fields")
    if not isinstance(af, dict):
        return None
    for ov in af.get("overrides") or []:
        if isinstance(ov, dict) and isinstance(ov.get("when"), dict) and _match_when(params, ov["when"]):
            return {str(f) for f in (ov.get("fields") or [])}
    active: set[str] = {str(f) for f in (af.get("common") or [])}
    by_field = af.get("by_field") or {}
    if isinstance(by_field, dict):
        for key_field, mapping in by_field.items():
            if not isinstance(mapping, dict):
                continue
            val = params.get(key_field)
            matched = mapping.get(val)
            if matched is None and val is not None:
                matched = mapping.get(str(val))
            if matched is None and isinstance(val, str) and val.isdigit():
                matched = mapping.get(int(val))
            if isinstance(matched, list):
                active.update(str(f) for f in matched)
    for rule in af.get("rules") or []:
        if isinstance(rule, dict) and isinstance(rule.get("when"), dict) and _match_when(params, rule["when"]):
            active.update(str(f) for f in (rule.get("fields") or []))
    return active


def effective_param_sig(params: dict[str, Any], schema: dict[str, Any]) -> str:
    """Canonical signature over fields that actually affect execution."""
    active = active_field_set(schema, params)
    if active is None:
        core = {k: v for k, v in params.items() if not k.startswith("_") or k == "_ops"}
    else:
        core = {k: params[k] for k in active if k in params}
        if "_ops" in params:
            core["_ops"] = params["_ops"]
    return json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _field_names(
    schema: dict[str, Any],
    op_name: str,
    field_kinds: tuple[str, ...] | None = None,
    active: set[str] | None = None,
) -> list[str]:
    ops = schema.get("mutation_ops", {})
    spec = ops.get(op_name)
    names: list[str] = []
    if isinstance(spec, list):
        names = [str(x) for x in spec]
    elif isinstance(spec, dict):
        for v in spec.values():
            if isinstance(v, list):
                names.extend(str(x) for x in v)
            elif isinstance(v, str):
                names.append(v)
    if not names:
        for name, fs in schema.get("fields", {}).items():
            kind = fs.get("kind", "")
            if field_kinds is None or kind in field_kinds:
                names.append(name)
    valid = [n for n in names if n in schema.get("fields", {})]
    if active is not None:
        valid = [n for n in valid if n in active]
    return valid


def _clamp_int(val: int, kind: str) -> int:
    if kind == "uint64":
        return max(0, min(val, 0xFFFFFFFFFFFFFFFF))
    if kind == "int":
        return max(-0x80000000, min(val, 0x7FFFFFFF))
    return max(0, min(val, 0xFFFFFFFF))


def _arith_mutate_int(cur: int, kind: str, rng: random.Random) -> int:
    bits = 64 if kind == "uint64" else 32
    mode = rng.randrange(4)
    if mode == 0:
        delta = rng.choice([-4096, -64, -16, -8, -4, -2, -1, 1, 2, 4, 8, 16, 64, 4096])
        return _clamp_int(cur + delta, kind)
    if mode == 1:
        bit = rng.randrange(bits)
        if kind == "int" and bit == 31:
            return _clamp_int(-cur if cur != -0x80000000 else 0x7FFFFFFF, kind)
        return _clamp_int(cur ^ (1 << bit), kind)
    if mode == 2:
        k = rng.choice([1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 15, 16, 20, 24, 30, 31, 32] if bits == 64
                       else [1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 15, 16, 20, 24, 30, 31])
        base = 1 << k
        return _clamp_int(base + rng.choice([-1, 0, 1]), kind)
    # Alignment / mask perturbation
    mask = rng.choice([0xFF, 0xFFF, 0xFFFF])
    return _clamp_int((cur & ~mask) + rng.choice([0, 1, mask, mask + 1]), kind)


def _pick_different(choices: list[Any], current: Any, rng: random.Random) -> Any:
    if len(choices) <= 1:
        return choices[0] if choices else current
    diff = [c for c in choices if c != current]
    return rng.choice(diff) if diff else rng.choice(choices)


def _hex_value(field: str, spec: dict[str, Any], rng: random.Random) -> str:
    lengths = spec.get("lengths") or [1, 2, 4, 8, 16, 32, 64, 256, 1024]
    n = rng.choice(lengths)
    if n <= 0:
        return ""
    pattern = bytes(rng.randrange(0, 256) for _ in range(min(n, 64)))
    data = (pattern * (n // max(1, len(pattern)) + 1))[:n]
    return data.hex()


def _mutate_hex_inplace(current: str, field: str, spec: dict[str, Any], rng: random.Random) -> str:
    if not current or rng.random() < 0.4:
        return _hex_value(field, spec, rng)
    try:
        raw = bytearray(bytes.fromhex(current))
    except ValueError:
        return _hex_value(field, spec, rng)
    if not raw:
        return _hex_value(field, spec, rng)
    op = rng.randrange(4)
    if op == 0:
        # Bit flip
        idx = rng.randrange(len(raw))
        raw[idx] ^= 1 << rng.randrange(8)
    elif op == 1:
        # Interesting byte overwrite
        idx = rng.randrange(len(raw))
        raw[idx] = rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF])
    elif op == 2:
        # Truncate or extend by small delta
        if len(raw) > 1 and rng.random() < 0.5:
            cut = rng.randint(1, min(8, len(raw) - 1))
            del raw[-cut:]
        else:
            extra = bytes(rng.randrange(0, 256) for _ in range(rng.choice([1, 2, 4, 8])))
            raw.extend(extra)
    else:
        # Duplicate a slice (up to max length)
        max_len = max(spec.get("lengths") or [256])
        if len(raw) < max_len:
            chunk = raw[: min(len(raw), rng.choice([4, 8, 16, 32]))]
            raw.extend(chunk)
            del raw[max_len:]
        else:
            idx = rng.randrange(len(raw))
            raw[idx] = rng.randrange(0, 256)
    return raw.hex()


def _apply_op(
    params: dict[str, Any],
    schema: dict[str, Any],
    op_name: str,
    rng: random.Random,
    *,
    pool: list[dict[str, Any]] | None = None,
    active: set[str] | None = None,
) -> bool:
    """Apply one mutation op in place. Returns True if an active field was modified."""
    fields = schema.get("fields", {})
    if active is None:
        active = active_field_set(schema, params)
    if op_name == "int_edge":
        names = _field_names(schema, "int_edge", ("uint", "int", "uint64"), active=active)
        if not names:
            return False
        f = rng.choice(names)
        vals = _boundary_for(schema, f, params.get(f, 0))
        params[f] = _pick_different(vals, params.get(f), rng)
        return True
    elif op_name == "int_arith":
        names = _field_names(schema, "int_arith", ("uint", "int", "uint64"), active=active)
        if not names:
            names = _field_names(schema, "int_edge", ("uint", "int", "uint64"), active=active)
        if not names:
            return False
        f = rng.choice(names)
        kind = str(fields.get(f, {}).get("kind", "uint"))
        cur = int(params.get(f, 0))
        params[f] = _arith_mutate_int(cur, kind, rng)
        return True
    elif op_name == "len_consistency":
        spec = schema.get("mutation_ops", {}).get("len_consistency", {})
        declared = spec.get("declared", "declared_size")
        wire = spec.get("wire", "wire_len")
        if active is not None and declared not in active and wire not in active:
            return False
        declared_vals = _boundary_for(schema, declared, params.get(declared, 0))
        wire_vals = _boundary_for(schema, wire, params.get(wire, 0))
        payload_hex = str(params.get("payload_hex") or "")
        if payload_hex and rng.random() < 0.5:
            plen = len(payload_hex) // 2
            d = max(0, 8 + plen + rng.choice([-8, -4, -1, 0, 1, 4, 8]))
            w = max(0, 8 + d + rng.choice([-8, -1, 0, 1, 8]))
        elif rng.random() < 0.45:
            # Tight off-by-one / header-relative mismatch around boundary declared size.
            d = rng.choice(declared_vals)
            base_w = 8 + (d if d < 0x10000 else 16)
            w = max(0, base_w + rng.choice([-8, -4, -1, 1, 4, 8]))
        else:
            d = rng.choice(declared_vals)
            w = rng.choice(wire_vals)
            # Force at least one mismatch relative to the 8-byte VMBus pipe header.
            if rng.random() < 0.8:
                mismatch = [x for x in wire_vals if x not in (0, 8 + (d if d else 0))]
                if mismatch:
                    w = rng.choice(mismatch)
        params[declared] = _clamp_int(int(d), str(fields.get(declared, {}).get("kind", "uint")))
        params[wire] = _clamp_int(int(w), str(fields.get(wire, {}).get("kind", "uint")))
        if "payload_len" in fields and (active is None or "payload_len" in active) and rng.random() < 0.45:
            if rng.random() < 0.5 and d < 0x10000:
                params["payload_len"] = max(0, d - 8 + rng.choice([-4, -1, 0, 1, 4]))
            else:
                params["payload_len"] = rng.choice(
                    _boundary_for(schema, "payload_len", params.get("payload_len", 0))
                )
        return True
    elif op_name == "count_len":
        names = _field_names(schema, "count_len", ("uint", "int", "uint64"), active=active)
        if not names:
            return False
        f = rng.choice(names)
        if rng.random() < 0.35:
            kind = str(fields.get(f, {}).get("kind", "uint"))
            params[f] = _arith_mutate_int(int(params.get(f, 0)), kind, rng)
        else:
            params[f] = _pick_different(_boundary_for(schema, f, params.get(f, 0)), params.get(f), rng)
        return True
    elif op_name == "type_enum":
        names = _field_names(schema, "type_enum", active=active)
        if not names:
            return False
        f = rng.choice(names)
        spec = fields.get(f, {})
        choices = list(spec.get("values") or spec.get("boundary") or [0, 1, 0xFFFFFFFF])
        params[f] = _pick_different(choices, params.get(f), rng)
        return True
    elif op_name == "gpa_dup_overlap":
        # For hvcall, enable gpa_override when fast==0 so in_gpa/out_gpa are actually used.
        if "gpa_override" in params and params.get("fast", 0) == 0 and params.get("gpa_override", 0) == 0:
            params["gpa_override"] = 1
            active = active_field_set(schema, params)
        names = _field_names(schema, "gpa_dup_overlap", ("uint", "int", "uint64"), active=active)
        if not names:
            return False
        choices = [0, 1, 0x1000, 0x2000, 0xFEE00000, 0x80000000, 0x100000000,
                   0xFFFFFFFFFFFFF000, 0xFFFFFFFFFFFFFFFF]
        if len(names) >= 2 and rng.random() < 0.55:
            f1, f2 = rng.sample(names, 2)
            base_gpa = rng.choice(choices) if rng.random() < 0.6 else int(params.get(f1, 0x1000))
            offset = rng.choice([-4096, -8, -1, 0, 1, 8, 64, 4096])
            k1 = str(fields.get(f1, {}).get("kind", "uint64"))
            k2 = str(fields.get(f2, {}).get("kind", "uint64"))
            params[f1] = _clamp_int(base_gpa, k1)
            params[f2] = _clamp_int(base_gpa + offset, k2)
        else:
            f = rng.choice(names)
            kind = str(fields.get(f, {}).get("kind", "uint64"))
            params[f] = _clamp_int(_pick_different(choices, params.get(f), rng), kind)
        return True
    elif op_name == "ring_index":
        names = _field_names(schema, "ring_index", ("uint", "int", "uint64"), active=active)
        if not names:
            return False
        if "read_index" in names and "write_index" in names and rng.random() < 0.55:
            rsize = int(params.get("ring_size", 4096)) or 4096
            base_idx = rng.choice([0, 1, rsize - 1, rsize, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF])
            delta = rng.choice([-1, 0, 1, 2, rsize, -rsize])
            params["read_index"] = _clamp_int(base_idx, "uint")
            params["write_index"] = _clamp_int(base_idx + delta, "uint")
            if "ring_size" in names and rng.random() < 0.4:
                params["ring_size"] = rng.choice([0, 1, 4096, 0x10000, 0xFFFFFFFF])
        else:
            f = rng.choice(names)
            choices = [0, 1, 2, 0xFFFE, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
            params[f] = _pick_different(choices, params.get(f), rng)
        return True
    elif op_name == "splice":
        if not pool or len(pool) < 2:
            return False
        other = rng.choice(pool)
        target_fields = [
            k for k in fields
            if (active is None or k in active) and k in other and other[k] != params.get(k)
        ]
        if not target_fields:
            return False
        k_take = rng.randint(1, min(3, len(target_fields)))
        for f in rng.sample(target_fields, k_take):
            params[f] = copy.deepcopy(other[f])
        return True
    elif op_name in ("sequence", "race"):
        if "op" in params:
            ops = fields.get("op", {}).get("values") or [params["op"]]
            params["op"] = rng.choice(list(ops))
        if op_name == "race" and "threads" in params:
            params["threads"] = rng.choice([2, 4, 8, 16, 32])
        # Keep the requested operation as metadata so the runner can log it.
        seq = list(params.get("_sequence", []))
        seq.append(op_name)
        params["_sequence"] = seq
        return True
    elif op_name == "loop":
        names = _field_names(schema, "count_len", ("uint", "int", "uint64"), active=active)
        if not names:
            return False
        f = rng.choice(names)
        params[f] = rng.randint(0, 8)
        return True
    elif op_name == "hex_mutate":
        hex_fields = [
            n for n, s in fields.items()
            if s.get("kind") == "hex" and (active is None or n in active)
        ]
        if not hex_fields:
            return False
        f = rng.choice(hex_fields)
        params[f] = _mutate_hex_inplace(str(params.get(f, "")), f, fields[f], rng)
        return True
    elif op_name == "bitflip":
        int_names = [
            n for n, s in fields.items()
            if s.get("kind") in ("uint", "int", "uint64") and (active is None or n in active)
        ]
        hex_names = [
            n for n, s in fields.items()
            if s.get("kind") == "hex" and (active is None or n in active)
        ]
        if int_names and (not hex_names or rng.random() < 0.75):
            f = rng.choice(int_names)
            kind = str(fields[f].get("kind", "uint"))
            max_bits = 64 if kind == "uint64" else 32
            cur = int(params.get(f, 0))
            n_flips = 1 if rng.random() < 0.65 else 2
            for _ in range(n_flips):
                if rng.random() < 0.25:
                    # Flip a random byte.
                    shift = rng.choice([0, 8, 16, 24] if max_bits == 32 else [0, 8, 16, 24, 32, 48, 56])
                    cur ^= 0xFF << shift
                else:
                    bit = rng.randint(0, max_bits - 1)
                    cur ^= 1 << bit
            params[f] = _clamp_int(cur, kind)
            return True
        if hex_names:
            f = rng.choice(hex_names)
            raw = str(params.get(f, ""))
            if not raw:
                params[f] = _mutate_hex_inplace(raw, f, fields[f], rng)
                return True
            try:
                buf = bytearray(bytes.fromhex(raw))
            except ValueError:
                params[f] = _mutate_hex_inplace("", f, fields[f], rng)
                return True
            if buf:
                pos = rng.randrange(len(buf))
                buf[pos] ^= 1 << rng.randint(0, 7)
                params[f] = buf.hex()
                return True
        return False
    elif op_name == "interesting_const":
        int_names = [
            n for n, s in fields.items()
            if s.get("kind") in ("uint", "int", "uint64") and (active is None or n in active)
        ]
        if not int_names:
            return False
        f = rng.choice(int_names)
        spec = fields.get(f, {})
        kind = str(spec.get("kind", "uint"))
        consts = [
            0, 1, 2, 4, 7, 8, 15, 16, 31, 32, 63, 64,
            0x7F, 0x80, 0xFF, 0x100, 0xFFF, 0x1000, 0x1001,
            0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x100000,
            0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF,
        ]
        if kind == "uint64":
            consts.extend([0x100000000, 0xFFFFFFFFFFFFF000, 0xFFFFFFFFFFFFFFFF])
        extra_dict = schema.get("dictionary")
        if isinstance(extra_dict, list):
            for item in extra_dict:
                if isinstance(item, int):
                    consts.append(item)
        if isinstance(spec.get("boundary"), list):
            consts.extend(int(x) for x in spec["boundary"] if isinstance(x, int))
        params[f] = _clamp_int(_pick_different(consts, params.get(f), rng), kind)
        return True
    elif op_name == "havoc":
        havoc_ops = ["bitflip", "int_arith", "interesting_const", "hex_mutate"]
        if pool and len(pool) >= 2:
            havoc_ops.append("splice")
        avail = schema.get("mutation_ops", {})
        for extra in ("len_consistency", "count_len", "type_enum", "gpa_dup_overlap", "ring_index"):
            if extra in avail:
                havoc_ops.append(extra)
        n_stack = rng.randint(3, 5)
        applied_any = False
        cur_active = active
        for _ in range(n_stack):
            sub_op = rng.choice(havoc_ops)
            if _apply_op(params, schema, sub_op, rng, pool=pool, active=cur_active):
                applied_any = True
                cur_active = active_field_set(schema, params)
        return applied_any
    else:
        # Unknown ops are metadata-only; do not silently alter module params.
        seq = list(params.get("_sequence", []))
        seq.append(op_name)
        params["_sequence"] = seq
        return False


OPS_KINDS = ("open", "send", "close", "rescind", "sleep", "thread")


def schema_resources(schema: dict[str, Any]) -> list[str]:
    res = schema.get("resources")
    if isinstance(res, list) and res:
        return [str(r) for r in res]
    return ["channel"]


def validate_ops(ops: Any, schema: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate an ops sequence against the schema's resource types."""
    if not isinstance(ops, list) or not ops:
        raise ValueError("_ops must be a non-empty list")
    if len(ops) > 64:
        raise ValueError("_ops exceeds 64 operations")
    resources = schema_resources(schema)
    out: list[dict[str, Any]] = []
    for j, op in enumerate(ops):
        if not isinstance(op, dict):
            raise ValueError(f"_ops[{j}] must be a mapping")
        kind = str(op.get("op", "send"))
        if kind not in OPS_KINDS:
            raise ValueError(f"_ops[{j}] unknown op {kind!r}")
        resource = str(op.get("resource", resources[0]))
        if resource not in resources:
            raise ValueError(
                f"_ops[{j}] resource {resource!r} not declared in schema resources {resources}"
            )
        entry: dict[str, Any] = {"op": kind, "resource": resource}
        if isinstance(op.get("params"), dict):
            entry["params"] = copy.deepcopy(op["params"])
        if kind == "sleep":
            try:
                ms = int(op.get("ms", 0))
            except (TypeError, ValueError) as e:
                raise ValueError(f"_ops[{j}] ms must be an integer") from e
            entry["ms"] = max(0, min(ms, 10000))
        if kind == "thread":
            try:
                threads = int(op.get("threads", 2))
            except (TypeError, ValueError) as e:
                raise ValueError(f"_ops[{j}] threads must be an integer") from e
            entry["threads"] = max(1, min(threads, 32))
        out.append(entry)
    return out


def _attach_ops(params: dict[str, Any], base: dict[str, Any], schema: dict[str, Any],
                chosen: list[str], rng: random.Random) -> None:
    """Turn a sequence/race mutation into an executable _ops list.

    The sequence is the normal transition (send the seed) followed by
    the mutated send; race wraps the mutated send in a thread op.
    No free-form random sequences are generated.
    """
    resource = schema_resources(schema)[0]
    mutated = {k: copy.deepcopy(v) for k, v in params.items() if not k.startswith("_")}
    clean_base = {k: copy.deepcopy(v) for k, v in base.items() if not k.startswith("_")}
    if "race" in chosen:
        threads = int(params.get("threads", rng.choice([2, 4, 8]))) if "threads" in params else rng.choice([2, 4, 8])
        ops = [
            {"op": "open", "resource": resource},
            {"op": "thread", "resource": resource, "threads": max(2, min(threads, 32)),
             "params": mutated},
            {"op": "close", "resource": resource},
        ]
    else:
        ops = [
            {"op": "open", "resource": resource},
            {"op": "send", "resource": resource, "params": clean_base},
            {"op": "send", "resource": resource, "params": mutated},
            {"op": "close", "resource": resource},
        ]
    params["_ops"] = validate_ops(ops, schema)
    params["_defaults"] = copy.deepcopy(schema.get("defaults", {}))


def _weighted_choice(items: list[Any], weights: list[float] | None, rng: random.Random) -> Any:
    if not weights or len(weights) != len(items):
        return rng.choice(items)
    total = sum(max(0.0, float(w)) for w in weights)
    if total <= 0.0:
        return rng.choice(items)
    r = rng.random() * total
    acc = 0.0
    for item, w in zip(items, weights):
        acc += max(0.0, float(w))
        if r <= acc:
            return item
    return items[-1]


def _resolve_valid_ops(
    schema: dict[str, Any],
    ops: list[str] | None,
    *,
    allow_splice: bool = False,
) -> list[str]:
    available_ops = schema.get("mutation_ops", {})
    if ops is None:
        default_ops = [k for k in available_ops.keys() if k not in ("sequence", "race")]
        if allow_splice and "splice" not in default_ops:
            default_ops.append("splice")
        ops = default_ops or ["int_edge"]
    # sequence/race/splice/int_arith/bitflip/interesting_const/havoc are
    # executable even when the schema does not explicitly list them.
    builtin_ops = (
        "sequence", "race", "splice", "int_arith",
        "bitflip", "interesting_const", "havoc",
    )
    valid_ops = [o for o in ops if o in available_ops or o in builtin_ops]
    if not valid_ops:
        valid_ops = ["int_edge"] if "int_edge" in available_ops else list(ops)
    return valid_ops


def _mutate_one(
    base: dict[str, Any],
    schema: dict[str, Any],
    valid_ops: list[str],
    rng: random.Random,
    *,
    mode: str,
    pool: list[dict[str, Any]],
    seen_sigs: set[str],
    exclude_sigs: set[str] | None = None,
    preferred_op: str | None = None,
    op_weights: dict[str, float] | None = None,
    havoc_prob: float = 0.0,
) -> tuple[dict[str, Any], list[str]]:
    """Mutate base into a novel effective candidate, retrying on no-ops/dups."""
    weights = (
        [max(0.05, float(op_weights.get(o, 1.0))) for o in valid_ops]
        if op_weights
        else None
    )
    fallback_ops = [
        o for o in ("havoc", "int_arith", "interesting_const", "bitflip", "int_edge", "type_enum", "splice")
        if o not in valid_ops
    ]
    blocked = exclude_sigs or set()
    params = copy.deepcopy(base)
    best_chosen: list[str] = [preferred_op or valid_ops[0]]
    for attempt in range(16):
        cand = copy.deepcopy(base)
        active = active_field_set(schema, cand)
        if preferred_op is not None and attempt == 0:
            chosen = [preferred_op]
        elif havoc_prob > 0.0 and rng.random() < havoc_prob:
            chosen = ["havoc"]
        else:
            if attempt < 4:
                n_mut = 1 if rng.random() < 0.65 else 2
            elif attempt < 10:
                n_mut = 2 if rng.random() < 0.6 else 3
            else:
                n_mut = min(4, max(2, len(valid_ops)))
            chosen = []
            for _ in range(n_mut):
                op = _weighted_choice(valid_ops, weights, rng)
                if op not in chosen:
                    chosen.append(op)
        changed = False
        for op in chosen:
            if op not in ("sequence", "race"):
                if _apply_op(cand, schema, op, rng, pool=pool, active=active):
                    changed = True
                    # Recompute active set because type_enum/gpa_override may unlock new fields.
                    active = active_field_set(schema, cand)
        if "sequence" in chosen or "race" in chosen or mode in ("sequence", "race"):
            _attach_ops(cand, base, schema, chosen, rng)
            changed = True
        # If none of the chosen ops could touch an active field (or late retry
        # still collided), apply an active fallback op to escape saturation.
        if (not changed or attempt >= 8) and fallback_ops:
            fb_op = rng.choice(fallback_ops)
            if _apply_op(cand, schema, fb_op, rng, pool=pool, active=active):
                changed = True
                if fb_op not in chosen:
                    chosen.append(fb_op)
        elif not changed and "int_arith" in valid_ops:
            if _apply_op(cand, schema, "int_arith", rng, pool=pool, active=active):
                changed = True
                if "int_arith" not in chosen:
                    chosen.append("int_arith")
        sig = effective_param_sig(cand, schema)
        params = cand
        best_chosen = chosen
        if changed and sig not in seen_sigs and sig not in blocked:
            break
    return params, best_chosen


def mutate_batch(
    schema: dict[str, Any],
    seed_pool: list[dict[str, Any]],
    count: int,
    *,
    seed: int = 1337,
    ops: list[str] | None = None,
    mode: str = "structured",
    op_weights: dict[str, float] | None = None,
    seed_weights: list[float] | None = None,
    seen_sigs: set[str] | None = None,
    exclude_sigs: set[str] | None = None,
    havoc_prob: float = 0.0,
    start_index: int = 0,
    strategy_rotation: bool = False,
) -> list[dict[str, Any]]:
    """Generate a batch of mutated cases from a weighted seed pool and op weights."""
    if not seed_pool or count <= 0:
        return []
    target = schema["target"]
    valid_ops = _resolve_valid_ops(schema, ops, allow_splice=len(seed_pool) >= 2)
    rng = random.Random(int(seed))
    seen = seen_sigs if seen_sigs is not None else set()
    out: list[dict[str, Any]] = []
    for k in range(int(count)):
        idx = start_index + k
        base = copy.deepcopy(_weighted_choice(seed_pool, seed_weights, rng))
        preferred = valid_ops[idx % len(valid_ops)] if strategy_rotation else None
        params, chosen = _mutate_one(
            base,
            schema,
            valid_ops,
            rng,
            mode=mode,
            pool=seed_pool,
            seen_sigs=seen,
            exclude_sigs=exclude_sigs,
            preferred_op=preferred,
            op_weights=op_weights,
            havoc_prob=havoc_prob,
        )
        params["_strategy"] = "+".join(chosen)
        params["_seed"] = int(seed)
        seen.add(effective_param_sig(params, schema))
        rec = make_case(target, params)
        rec["index"] = idx
        out.append(rec)
    return out


def generate_cases(
    schema_path: str | Path,
    seeds_path: str | Path,
    count: int,
    seed: int = 1337,
    ops: list[str] | None = None,
    mode: str = "structured",
    extra_seeds: list[dict[str, Any]] | None = None,
    strategy_rotation: bool = False,
    op_weights: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    """Generate deterministic case records from schema + seeds.

    extra_seeds (archive entries for unattended runs) join the seed
    pool after the corpus seeds. strategy_rotation cycles mutation
    strategies deterministically instead of choosing at random, so
    unattended runs cover every strategy evenly.
    """
    schema = load_schema(schema_path)
    seeds = load_seeds(seeds_path, schema)
    if extra_seeds:
        defaults = schema.get("defaults", {})
        for item in extra_seeds:
            params = copy.deepcopy(defaults)
            params.update(copy.deepcopy(item))
            seeds.append(params)
    target = schema["target"]
    valid_ops = _resolve_valid_ops(schema, ops, allow_splice=len(seeds) >= 2)

    rng = random.Random(int(seed))
    out: list[dict[str, Any]] = []
    seen_sigs: set[str] = set()
    for i in range(int(count)):
        base = copy.deepcopy(seeds[i % len(seeds)])
        params = copy.deepcopy(base)
        # Emit unmodified seeds first, then structured mutations.
        if i >= len(seeds) and mode != "seed_only":
            preferred = valid_ops[i % len(valid_ops)] if strategy_rotation else None
            params, chosen = _mutate_one(
                base,
                schema,
                valid_ops,
                rng,
                mode=mode,
                pool=seeds,
                seen_sigs=seen_sigs,
                preferred_op=preferred,
                op_weights=op_weights,
            )
            params["_strategy"] = "+".join(chosen)
            params["_seed"] = int(seed)
        elif isinstance(params.get("_ops"), list):
            # Archive seed carrying an ops sequence: keep it executable.
            params["_ops"] = validate_ops(params["_ops"], schema)
            params.setdefault("_defaults", copy.deepcopy(schema.get("defaults", {})))
        seen_sigs.add(effective_param_sig(params, schema))
        rec = make_case(target, params)
        rec["index"] = i
        out.append(rec)
    return out


def make_case(target: str, params: dict[str, Any]) -> dict[str, Any]:
    # Metadata keys prefixed with '_' are excluded from module params by the L2 runner,
    # but are intentionally part of the case hash so tests can reproduce them.
    payload = {"target": target, "params": params}
    sha = case_sha256(payload)
    return {
        "case_id": sha[:16],
        "case_sha256": sha,
        "target": target,
        "params": params,
    }


def normalize_cases_from(path: str | Path, schema: dict[str, Any]) -> list[dict[str, Any]]:
    p = Path(path)
    defaults = schema.get("defaults", {})
    records: list[dict[str, Any]] = []
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".jsonl":
        items = [json.loads(line) for line in raw.splitlines() if line.strip()]
    else:
        data = json.loads(raw)
        items = data if isinstance(data, list) else [data]
    for i, item in enumerate(items):
        params = copy.deepcopy(defaults)
        if isinstance(item, dict):
            params.update(copy.deepcopy(item.get("params", item)))
            # Allow named convenience flag for oracle tests without leaking into sysfs.
            if "sim_verdict" in item and "_sim_verdict" not in params:
                params["_sim_verdict"] = item["sim_verdict"]
            # Preserve experiment metadata (condition/replicate/...) in
            # the case hash. Dropping it collapsed replicates of one
            # parameter set onto a single case_sha256/evidence dir, so
            # later executions overwrote earlier verdicts (2026-12-29
            # wedge-state job: 32 replicates -> 4 evidence dirs).
            if "params" in item and "_case_meta" not in params:
                meta = {
                    k: copy.deepcopy(v)
                    for k, v in item.items()
                    if k not in ("params", "index", "case_id",
                                 "case_sha256", "target", "sim_verdict")
                }
                if meta:
                    params["_case_meta"] = meta
        if isinstance(params.get("_ops"), list):
            params["_ops"] = validate_ops(params["_ops"], schema)
            params.setdefault("_defaults", copy.deepcopy(defaults))
        rec = make_case(schema["target"], params)
        rec["index"] = i
        records.append(rec)
    # Identical entries (no distinguishing metadata) still share a sha;
    # give later occurrences their own identity so evidence dirs and
    # progress attribution stay per-occurrence.
    seen: dict[str, int] = {}
    for rec in records:
        sha = str(rec["case_sha256"])
        occurrence = seen.get(sha, 0)
        seen[sha] = occurrence + 1
        if occurrence:
            params = copy.deepcopy(rec["params"])
            params["_duplicate_occurrence"] = occurrence
            fresh = make_case(schema["target"], params)
            fresh["index"] = rec["index"]
            rec.update(fresh)
    return records


def write_cases_jsonl(path: str | Path, cases: list[dict[str, Any]]) -> None:
    p = Path(path)
    ensure_dir(p.parent)
    with open(p, "w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")


def load_cases_jsonl(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
