#!/usr/bin/env python3
"""Unit and hand-calculated smoke checks for the matching scorer."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "src" / "run_factor_sweep.py"
SPEC = importlib.util.spec_from_file_location("run_factor_sweep", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def check(actual, expected, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected}, got {actual}")


def main() -> int:
    # Hand calculation: accepting two same-ID candidates, one of which is truth,
    # produces TP=1, FP=1, FN=0, accepted=1, ambiguity=1.
    check(MODULE.score_candidates(["f1", "f3"], "f1", unique_only=False), (1, 1, 0, 1, 1), "multi-accept")
    # The fail-closed audit rejects that same multiplicity: no predicted link and
    # therefore TP=0, FP=0, FN=1, accepted=0, ambiguity=1.
    check(MODULE.score_candidates(["f1", "f3"], "f1", unique_only=True), (0, 0, 1, 0, 1), "ambiguous-reject")
    check(MODULE.score_candidates(["f1"], "f1", unique_only=True), (1, 0, 0, 1, 0), "unique-correct")
    check(MODULE.score_candidates(["f2"], "f1", unique_only=True), (0, 1, 1, 1, 0), "unique-wrong")
    check(MODULE.score_candidates([], "f1", unique_only=True), (0, 0, 1, 0, 0), "zero-candidate")
    conditions = MODULE.make_conditions()
    check(len(conditions), 226, "locked-condition-count")
    check(len({c["condition_id"] for c in conditions}), 226, "unique-condition-ids")
    print("PASS: 5 hand-calculated scorer cases and 226-condition design assertion")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
