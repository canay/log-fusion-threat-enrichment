#!/usr/bin/env python3
"""Independently recompute every reported metric and audit the locked grid."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import os
from collections import defaultdict
from datetime import datetime
from pathlib import Path


METHODS = {
    "identifier_only",
    "identifier_window",
    "identifier_time_tuple_audit",
    "time_tuple_only",
}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def as_float(value: str) -> float | None:
    return None if value == "" else float(value)


def close(actual: float | None, expected: float | None, label: str, failures: list[str]) -> None:
    if actual is None or expected is None:
        if actual is not expected:
            failures.append(f"{label}: actual={actual}, expected={expected}")
        return
    if not math.isclose(actual, expected, rel_tol=1e-12, abs_tol=1e-12):
        failures.append(f"{label}: actual={actual}, expected={expected}")


def recompute_row(row: dict[str, str], failures: list[str]) -> None:
    tp, fp, fn = int(row["tp"]), int(row["fp"]), int(row["fn"])
    events = int(row["events"])
    accepted = int(row["accepted_events"])
    rejected = int(row["rejected_events"])
    ambiguous = int(row["ambiguous_events"])
    predicted = tp + fp
    precision = tp / predicted if predicted else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 0.0 if precision is None or recall is None or precision + recall == 0 else 2 * precision * recall / (precision + recall)
    prefix = f"{row['condition_id']}/{row['scope']}/{row['scenario']}/{row['method']}"
    close(as_float(row["precision"]), precision, prefix + "/precision", failures)
    close(as_float(row["recall"]), recall, prefix + "/recall", failures)
    close(as_float(row["f1"]), f1, prefix + "/f1", failures)
    close(as_float(row["false_link_rate"]), fp / predicted if predicted else None, prefix + "/false_link_rate", failures)
    close(as_float(row["acceptance_rate"]), accepted / events, prefix + "/acceptance_rate", failures)
    close(as_float(row["rejection_rate"]), rejected / events, prefix + "/rejection_rate", failures)
    close(as_float(row["ambiguity_rate"]), ambiguous / events, prefix + "/ambiguity_rate", failures)
    if tp + fn != events:
        failures.append(f"{prefix}: tp+fn={tp+fn} != events={events}")
    if accepted + rejected != events:
        failures.append(f"{prefix}: accepted+rejected != events")


def atomic_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    run_root = Path(__file__).resolve().parents[1]
    out = run_root / "out" / "experiment"
    scenario_rows = load_csv(out / "condition_scenario_metrics.csv")
    pooled_rows = load_csv(out / "condition_pooled_metrics.csv")
    macro_rows = load_csv(out / "condition_macro_metrics.csv")
    failures: list[str] = []
    for row in scenario_rows + pooled_rows:
        recompute_row(row, failures)
    if {row["method"] for row in scenario_rows} != METHODS:
        failures.append("method set differs from locked design")
    condition_ids = {row["condition_id"] for row in scenario_rows}
    if len(condition_ids) != 226:
        failures.append(f"expected 226 conditions, found {len(condition_ids)}")
    scenario_names = {row["scenario"] for row in scenario_rows}
    if len(scenario_names) != 8:
        failures.append(f"expected eight scenarios, found {sorted(scenario_names)}")
    scenario_index: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in scenario_rows:
        scenario_index[(row["condition_id"], row["method"])].append(row)
    for row in pooled_rows:
        children = scenario_index[(row["condition_id"], row["method"])]
        if len(children) != 8:
            failures.append(f"pooled row lacks eight scenarios: {row['condition_id']}/{row['method']}")
            continue
        for field in ("events", "tp", "fp", "fn", "accepted_events", "rejected_events", "ambiguous_events"):
            expected = sum(int(child[field]) for child in children)
            if int(row[field]) != expected:
                failures.append(f"pooled {field} mismatch: {row['condition_id']}/{row['method']}")
    macro_metric_names = (
        "precision", "recall", "f1", "false_link_rate", "acceptance_rate", "rejection_rate", "ambiguity_rate", "candidate_multiplicity_mean"
    )
    for row in macro_rows:
        children = scenario_index[(row["condition_id"], row["method"])]
        for field in macro_metric_names:
            values = [as_float(child[field]) for child in children]
            finite = [value for value in values if value is not None]
            expected = sum(finite) / len(finite) if finite else None
            close(as_float(row[field]), expected, f"macro/{row['condition_id']}/{row['method']}/{field}", failures)
    interaction_cells = {
        (float(row["collision_rate"]), float(row["retention"]), row["crop_direction"])
        for row in pooled_rows if row["phase"] == "reuse_x_window"
    }
    expected_cells = {(c, r, d) for c in (0.0, 0.01, 0.05, 0.10, 0.25) for r in (1.0, 0.75, 0.50, 0.25) for d in ("leading", "trailing")}
    if interaction_cells != expected_cells:
        failures.append("reuse x window interaction grid is incomplete")
    core_path = out / "deterministic_core.json"
    core = json.loads(core_path.read_text(encoding="utf-8"))
    hash_failures: list[str] = []
    for name, expected in core["deterministic_artifacts"].items():
        actual = sha256_file(out / name)
        if actual != expected:
            hash_failures.append(f"{name}: {actual} != {expected}")
    failures.extend(hash_failures)
    report = {
        "status": "PASS" if not failures else "FAIL",
        "checked_at": now_iso(),
        "scenario_metric_rows": len(scenario_rows),
        "pooled_metric_rows": len(pooled_rows),
        "macro_metric_rows": len(macro_rows),
        "conditions": len(condition_ids),
        "scenarios": sorted(scenario_names),
        "methods": sorted(METHODS),
        "interaction_cells": len(interaction_cells),
        "metric_formula_rows_recomputed": len(scenario_rows) + len(pooled_rows),
        "deterministic_artifact_hashes_checked": len(core["deterministic_artifacts"]),
        "failures": failures[:100],
        "failure_count": len(failures),
    }
    atomic_json(run_root / "validation" / "independent_recompute_report.json", report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
