"""Arm A3: seed-level stability report (protocol A3.1-A3.3; reporting class, no new run).

Input: the frozen full_r3 evaluator outputs (decision_rows.json) for the four submitted rules over the
12 seeds, and, labelled as such, the six confirmatory seeds of the new comparators from the A1
evaluation. Output: per arm x rule x engine x pipeline, the per-seed outcome rates with range, median
and a constant-across-seeds flag. Seed sensitivity only; not a convergence or best-solution analysis.
"""
from __future__ import annotations

import csv
import statistics
import sys
from collections import Counter, defaultdict

import r1common as C
import r1_truth as T

A3 = C.OUT / "a3"
CATS = ("UNIQUE_CORRECT", "UNIQUE_MIXED", "UNIQUE_WRONG", "EMPTY_UNRESOLVED", "ABSTENTION")
RULE_NAME = {"declared_contract": "L0 Declared contract", "tuple_unique": "L0b Tuple unique", "nearest_time": "L0c Nearest time", "guarded_contract": "L0d Guarded contract"}


def category(outcome: str) -> str:
    return outcome if outcome in CATS[:4] else "ABSTENTION"


def summarise(groups: dict, seeds: tuple[int, ...], source: str) -> list[dict]:
    rows = []
    for (arm, rule, engine, pipeline), per_seed in sorted(groups.items()):
        for cat in CATS:
            vals = []
            for s in seeds:
                cnt = per_seed.get(s)
                vals.append(cnt[cat] / sum(cnt.values()) if cnt else None)
            present = [v for v in vals if v is not None]
            rows.append({"source": source, "arm": arm, "rule": rule, "engine": engine, "pipeline": pipeline, "category": cat,
                         "seeds": len(present), "min": min(present), "median": statistics.median(present), "max": max(present),
                         "constant_across_seeds": len(set(present)) == 1,
                         **{f"s{s}": v for s, v in zip(seeds, vals)}})
    return rows


def main() -> int:
    # the frozen rows carry confirmatory outcomes: read only after every A1 decision file is hashed (protocol 0.4)
    if not T._confirmatory_unlocked():
        raise SystemExit("A3 runs after out/a1/decision_hashes.json (protocol 0.4)")
    frozen = C.read_json(T.TRUTH / "decision_rows.json")
    g = defaultdict(lambda: defaultdict(Counter))
    for r in frozen:
        g[(r["arm"], RULE_NAME[r["rule"]], r["threat_engine"], r["traffic_pipeline"])][int(r["seed"])][category(r["outcome"])] += 1
    seeds12 = tuple(range(20260901, 20260913))
    rows = summarise(g, seeds12, "frozen full_r3 (12 seeds)")
    evaluated = C.OUT / "a1" / "results" / "decisions_evaluated.csv"
    if evaluated.is_file():
        g2 = defaultdict(lambda: defaultdict(Counter))
        with open(evaluated, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["split"] != "conf" or r["comparator"] in ("L0", "L0b", "L0c", "L0d"):
                    continue
                g2[(r["arm"], r["comparator"], r["engine"], r["pipeline"])][int(r["seed"])][category(r["outcome"])] += 1
        rows += summarise(g2, C.CONF_SEEDS, "new comparators, confirmatory seeds only (6 seeds)")
    fields = ["source", "arm", "rule", "engine", "pipeline", "category", "seeds", "min", "median", "max", "constant_across_seeds"] + [f"s{s}" for s in seeds12]
    digest = C.write_csv_atomic(A3 / "seed_stability.csv", rows, fields)
    const = sum(1 for r in rows if r["constant_across_seeds"])
    C.write_json_atomic(A3 / "a3_summary.json", {
        "protocol_item": "A3.1-A3.3", "rows": len(rows), "constant_rows": const, "csv_sha256": digest,
        "loso_note": "leave-one-seed-out bounds of Section 4.3 are cross-referenced only for the zero-divergence surface cells they were computed for; they are not transferred to outcome rates",
        "scope": "seed sensitivity of exact outcome rates; not a convergence or best-solution analysis",
        "frozen_input_sha256": C.sha256_file(T.TRUTH / "decision_rows.json"), "written_at": C.now_iso()})
    print({"rows": len(rows), "constant_rows": const, "sha256": digest})
    return 0


if __name__ == "__main__":
    sys.exit(main())
