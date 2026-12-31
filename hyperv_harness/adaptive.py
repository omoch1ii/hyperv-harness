"""Online batch-to-batch adaptive explorer (v2).

Uses discrete execution feedback (new novelty keys and confirmed signals)
to update per-operator UCB1 weights, schedule frontier seeds with
rarity-weighted energy, detect plateaus and escalate to havoc mutation,
warm-start from cross-job Archive seeds, and suppress known-wedge inputs.
"""
from __future__ import annotations

import copy
import math
import random
from typing import Any

from .mutator import (
    _resolve_valid_ops,
    _weighted_choice,
    effective_param_sig,
    mutate_batch,
)


def _clean_seed_params(params: dict[str, Any]) -> dict[str, Any]:
    out = {
        k: copy.deepcopy(v)
        for k, v in params.items()
        if not k.startswith("_") or k in ("_ops", "_defaults")
    }
    return out


class AdaptiveExplorer:
    """Tracks per-strategy novelty yield, rarity energy, plateaus, and a live frontier."""

    def __init__(
        self,
        schema: dict[str, Any],
        initial_seeds: list[dict[str, Any]],
        *,
        ops: list[str] | None = None,
        mode: str = "structured",
        base_seed: int = 1337,
        seen_sigs: set[str] | None = None,
        archive_seeds: list[dict[str, Any]] | None = None,
        known_wedge_sigs: set[str] | None = None,
        max_frontier: int = 64,
    ) -> None:
        self.schema = schema
        self.initial_seeds = [_clean_seed_params(s) for s in initial_seeds]
        self.mode = mode
        self.base_seed = int(base_seed)
        self.max_frontier = max(4, int(max_frontier))
        self.valid_ops = _resolve_valid_ops(
            schema, ops, allow_splice=len(self.initial_seeds) >= 2
        )
        self.seen_sigs: set[str] = set(seen_sigs or set())
        self.suppressed_sigs: set[str] = set(known_wedge_sigs or set())
        self._signal_sig_hits: dict[str, int] = {}
        self.op_stats: dict[str, dict[str, int]] = {
            op: {"trials": 0, "novel": 0, "signals": 0, "errors": 0} for op in self.valid_ops
        }
        self.frontier: list[dict[str, Any]] = []
        self._frontier_sigs: set[str] = set()
        self.key_hits: dict[str, int] = {}
        self.total_observed: int = 0
        self.adapted_batches: int = 0
        self.stagnant_batches: int = 0
        self._novel_since_last_batch: int = 0
        self.archive_seeds_loaded: int = 0

        if archive_seeds:
            for item in archive_seeds:
                if not isinstance(item, dict):
                    continue
                raw_params = item.get("params") if "params" in item else item
                if not isinstance(raw_params, dict):
                    continue
                clean = _clean_seed_params(raw_params)
                sig = effective_param_sig(clean, self.schema)
                if sig in self._frontier_sigs:
                    continue
                is_sig = bool(item.get("is_signal"))
                key = str(item.get("key") or "")
                self.frontier.append({
                    "params": clean,
                    "sig": sig,
                    "key": key,
                    "is_signal": is_sig,
                    "uses": 0,
                    "priority": 4.0 if is_sig else 2.5,
                    "source_sha": str(item.get("case_sha256") or ""),
                })
                self._frontier_sigs.add(sig)
                self.archive_seeds_loaded += 1
                if len(self.frontier) >= self.max_frontier:
                    break

    def observe(
        self,
        case: dict[str, Any],
        result: dict[str, Any],
        verdict: dict[str, Any],
        *,
        is_new_key: bool = False,
        novelty_key: str | None = None,
    ) -> None:
        params = case.get("params") or {}
        if not isinstance(params, dict):
            return
        sig = effective_param_sig(params, self.schema)
        self.seen_sigs.add(sig)
        self.total_observed += 1

        if novelty_key:
            self.key_hits[novelty_key] = int(self.key_hits.get(novelty_key, 0)) + 1

        is_signal = bool(verdict.get("is_signal"))
        is_known = bool(verdict.get("known"))
        if is_new_key or is_signal:
            self._novel_since_last_batch += 1
            self.stagnant_batches = 0

        if is_signal:
            if is_known:
                self.suppressed_sigs.add(sig)
            v_sig = str(verdict.get("signature") or "")
            if v_sig:
                hits = int(self._signal_sig_hits.get(v_sig, 0)) + 1
                self._signal_sig_hits[v_sig] = hits
                if hits >= 2:
                    self.suppressed_sigs.add(sig)

        strat = str(params.get("_strategy") or "")
        used_ops = [o for o in strat.split("+") if o] if strat else []
        is_error_result = str(verdict.get("verdict") or "") in ("inconclusive", "host_error")
        for op in used_ops:
            st = self.op_stats.setdefault(op, {"trials": 0, "novel": 0, "signals": 0, "errors": 0})
            st["trials"] += 1
            if is_new_key:
                st["novel"] += 1
            if is_signal:
                st["signals"] += 1
            if is_error_result:
                st["errors"] = int(st.get("errors", 0)) + 1

        if (is_new_key or is_signal) and sig not in self._frontier_sigs:
            if is_known and is_signal:
                return
            entry = {
                "params": _clean_seed_params(params),
                "sig": sig,
                "key": str(novelty_key or ""),
                "is_signal": is_signal,
                "uses": 0,
                "priority": 4.0 if is_signal else 2.0,
                "source_sha": str(case.get("case_sha256") or ""),
            }
            self.frontier.append(entry)
            self._frontier_sigs.add(sig)
            if len(self.frontier) > self.max_frontier:
                # Evict lowest-priority, most-used non-signal frontier entry first.
                self.frontier.sort(
                    key=lambda e: (
                        0 if e["is_signal"] else 1,
                        e["uses"],
                        -e["priority"],
                    )
                )
                dropped = self.frontier.pop()
                self._frontier_sigs.discard(dropped["sig"])
        elif is_signal and sig in self._frontier_sigs:
            # Upgrade an already-promoted frontier entry if L1 evidence refined it to signal.
            for entry in self.frontier:
                if entry["sig"] == sig:
                    entry["is_signal"] = True
                    entry["priority"] = max(float(str(entry["priority"])), 4.0)
                    break

    def op_weights(self) -> dict[str, float]:
        """UCB1-inspired weights balancing novelty/signal exploitation with exploration."""
        total_trials = sum(st["trials"] for st in self.op_stats.values()) + 1
        weights: dict[str, float] = {}
        boost_havoc = self.stagnant_batches >= 2
        for op in self.valid_ops:
            st = self.op_stats.get(op) or {"trials": 0, "novel": 0, "signals": 0, "errors": 0}
            trials = int(st.get("trials", 0))
            errors = int(st.get("errors", 0))
            fail_rate = errors / max(1, trials)
            if trials <= 0:
                w = 2.5
            else:
                reward = float(st["novel"]) * 1.0 + float(st["signals"]) * 4.0
                mean = reward / trials
                explore = 1.2 * math.sqrt(math.log(total_trials + 1.0) / trials)
                w = mean + explore
            if boost_havoc and op in ("havoc", "bitflip", "interesting_const", "splice"):
                w *= 1.6
            # Phase C-1: multiplicative failure-rate penalty, never additive -0.25.
            w *= max(0.05, (1.0 - fail_rate) ** 2)
            weights[op] = round(max(0.05, min(6.0, w)), 4)
        return weights

    def _entry_energy(self, entry: dict[str, Any]) -> float:
        base = float(entry["priority"])
        key = str(entry.get("key") or "")
        hits = max(1, int(self.key_hits.get(key, 1))) if key else 1
        rarity_factor = 1.0 / math.sqrt(hits)
        use_decay = 1.0 / (1.0 + 0.4 * float(entry["uses"]))
        return max(0.35, base * rarity_factor * use_decay)

    def generate_next_batch(
        self, indices: list[int], batch_num: int
    ) -> list[dict[str, Any]]:
        if not indices:
            return []
        if self.adapted_batches > 0 or self.total_observed > 0:
            if self._novel_since_last_batch == 0:
                self.stagnant_batches += 1
            else:
                self.stagnant_batches = 0
        self._novel_since_last_batch = 0

        seed_pool: list[dict[str, Any]] = []
        seed_weights: list[float] = []
        frontier_slots: list[dict[str, Any] | None] = []
        for s in self.initial_seeds:
            seed_pool.append(s)
            seed_weights.append(1.0)
            frontier_slots.append(None)
        for entry in self.frontier:
            if entry["sig"] in self.suppressed_sigs:
                continue
            seed_pool.append(entry["params"])
            seed_weights.append(self._entry_energy(entry))
            frontier_slots.append(entry)
        if not seed_pool:
            return []

        batch_seed = self.base_seed + (int(batch_num) + 1) * 100003
        rng = random.Random(batch_seed ^ 0x5A5A5A)
        # Pre-select parent seeds per slot so only ACTUALLY selected frontier
        # entries have their uses counter incremented.
        selected_parents: list[dict[str, Any]] = []
        for _ in indices:
            pos = _weighted_choice(list(range(len(seed_pool))), seed_weights, rng)
            selected_parents.append(seed_pool[pos])
            fentry = frontier_slots[pos]
            if fentry is not None:
                fentry["uses"] = int(fentry["uses"]) + 1

        havoc_prob = min(0.5, 0.15 * self.stagnant_batches) if self.stagnant_batches >= 2 else 0.0
        ops = list(self.valid_ops)
        if havoc_prob > 0.0:
            for extra in ("havoc", "bitflip", "interesting_const"):
                if extra not in ops:
                    ops.append(extra)

        generated: list[dict[str, Any]] = []
        op_w = self.op_weights()
        for off, (idx, parent) in enumerate(zip(indices, selected_parents)):
            one = mutate_batch(
                self.schema,
                [parent] + ([seed_pool[off % len(seed_pool)]] if len(seed_pool) > 1 else []),
                1,
                seed=batch_seed + off * 97,
                ops=ops,
                mode=self.mode,
                op_weights=op_w,
                seed_weights=[10.0, 1.0] if len(seed_pool) > 1 else None,
                seen_sigs=self.seen_sigs,
                exclude_sigs=self.suppressed_sigs,
                havoc_prob=havoc_prob,
                start_index=int(idx),
                strategy_rotation=False,
            )
            if one:
                c = one[0]
                c["index"] = int(idx)
                generated.append(c)
        self.adapted_batches += 1
        return generated

    def snapshot(self) -> dict[str, Any]:
        return {
            "total_observed": self.total_observed,
            "adapted_batches": self.adapted_batches,
            "frontier_size": len(self.frontier),
            "seen_effective_sigs": len(self.seen_sigs),
            "unique_novelty_keys": len(self.key_hits),
            "stagnant_batches": self.stagnant_batches,
            "havoc_active": self.stagnant_batches >= 2,
            "suppressed_sigs_count": len(self.suppressed_sigs),
            "archive_seeds_loaded": self.archive_seeds_loaded,
            "op_weights": self.op_weights(),
            "op_stats": {
                k: {
                    **dict(v),
                    "fail_rate": round(int(v.get("errors", 0)) / max(1, int(v.get("trials", 0))), 6),
                }
                for k, v in self.op_stats.items()
            },
        }
