from __future__ import annotations

import argparse

from . import __version__
from .mutator import generate_cases, load_schema, load_seeds, write_cases_jsonl
from .util import compact_json


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hvlabmut", description="Structured mutation generator for Hyper-V campaigns")
    p.add_argument("--version", action="version", version=f"hvlabmut {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="generate deterministic cases JSONL")
    g.add_argument("--schema", required=True)
    g.add_argument("--seeds", required=True)
    g.add_argument("--count", type=int, default=100)
    g.add_argument("--seed", type=int, default=1337)
    g.add_argument("--ops", default="", help="comma-separated mutation ops (default: schema ops)")
    g.add_argument("--mode", default="structured", choices=["structured", "seed_only", "sequence", "race"])
    g.add_argument("--out", required=True)

    s = sub.add_parser("seeds", help="list seed count and defaults")
    s.add_argument("--schema", required=True)
    s.add_argument("--seeds", required=True)

    args = p.parse_args(argv)
    if args.command == "seeds":
        schema = load_schema(args.schema)
        seeds = load_seeds(args.seeds, schema)
        print(compact_json({"ok": True, "target": schema["target"], "seeds": len(seeds),
                            "default_fields": len(schema.get("defaults", {}))}))
        return 0
    ops = [x.strip() for x in args.ops.split(",") if x.strip()] or None
    cases = generate_cases(
        args.schema,
        args.seeds,
        args.count,
        seed=args.seed,
        ops=ops,
        mode=args.mode,
    )
    write_cases_jsonl(args.out, cases)
    print(compact_json({
        "ok": True,
        "out": args.out,
        "count": len(cases),
        "seed": args.seed,
        "first_case_id": cases[0]["case_id"] if cases else None,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
