#!/usr/bin/env python3
"""Compare independently recomputed deterministic outputs byte for byte."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    first = root / "out" / "experiment"
    second = root / "out" / "rerun_check"
    names = [
        "condition_scenario_metrics.csv", "condition_pooled_metrics.csv", "condition_macro_metrics.csv", "baseline_metrics.csv",
        "condition_realizations.csv", "factor_seed_summary.csv", "reuse_x_window_summary.csv", "baseline_bootstrap_ci.csv",
        "deterministic_core.json",
    ]
    comparisons = {
        name: {"first_sha256": sha(first / name), "rerun_sha256": sha(second / name), "equal": sha(first / name) == sha(second / name)}
        for name in names
    }
    report = {
        "status": "PASS" if all(item["equal"] for item in comparisons.values()) else "FAIL",
        "checked_at": datetime.now().astimezone().isoformat(),
        "comparison_type": "byte-level SHA-256 equality after independent full recomputation",
        "comparisons": comparisons,
    }
    target = root / "validation" / "deterministic_rerun_report.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
