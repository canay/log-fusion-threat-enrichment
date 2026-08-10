#!/usr/bin/env python3
"""Run the locked AIT controlled linkage benchmark in a prepared run directory.

The script consumes only the already-created unique exact reference pairs.  It
does not read attack labels and it does not extract any archive.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import math
import os
import shutil
import statistics
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

import numpy as np
import psutil


RUN_ID = "ait-controlled-linkage-benchmark"
OPERATION_ID = "fw3-ret-comcom-03-ait-bounded-benchmark-20260810"
SEEDS = (17, 31, 47, 73, 101)
METHODS = (
    "identifier_only",
    "identifier_window",
    "identifier_time_tuple_audit",
    "time_tuple_only",
)
TOLERANCE_SECONDS = 30.0
MAX_RUN_TREE_BYTES = 5 * 1024**3
MIN_FREE_DISK_BYTES = 20_000_000_000
MIN_AVAILABLE_RAM_AT_START = 8_000_000_000
BOOTSTRAP_REPLICATES = 500


@dataclass(frozen=True, slots=True)
class Flow:
    uid: str
    scenario: str
    start: float
    end: float
    tuple_key: tuple[str, int, str, int, str]


@dataclass(frozen=True, slots=True)
class Event:
    uid: str
    scenario: str
    time: float
    tuple_key: tuple[str, int, str, int, str]
    truth_flow_uid: str


def now_iso() -> str:
    return datetime.now().astimezone().isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def stable_bytes(*parts: object) -> bytes:
    return hashlib.sha256("|".join(map(str, parts)).encode("utf-8")).digest()


def stable_unit(*parts: object) -> float:
    return int.from_bytes(stable_bytes(*parts)[:8], "big") / 2**64


def stable_index(n: int, *parts: object) -> int:
    if n <= 0:
        raise ValueError("stable_index requires n > 0")
    return int.from_bytes(stable_bytes(*parts)[:8], "big") % n


def atomic_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def run_tree_bytes(root: Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


class ResourceGuard:
    def __init__(self, run_root: Path, heartbeat_path: Path):
        self.run_root = run_root
        self.heartbeat_path = heartbeat_path
        self.process = psutil.Process()
        self.peak_rss = 0
        self.peak_tree = 0
        self.min_free = shutil.disk_usage(run_root).free
        self.start = time.monotonic()
        self.last_heartbeat = 0.0

    def sample(self, phase: str, message: str, *, force: bool = False, **extra: object) -> None:
        now = time.monotonic()
        if not force and now - self.last_heartbeat < 30.0:
            return
        rss = self.process.memory_info().rss
        tree = run_tree_bytes(self.run_root)
        free = shutil.disk_usage(self.run_root).free
        available = psutil.virtual_memory().available
        self.peak_rss = max(self.peak_rss, rss)
        self.peak_tree = max(self.peak_tree, tree)
        self.min_free = min(self.min_free, free)
        record = {
            "at": now_iso(),
            "phase": phase,
            "message": message,
            "elapsed_seconds": round(now - self.start, 3),
            "rss_bytes": rss,
            "run_tree_bytes": tree,
            "disk_free_bytes": free,
            "available_ram_bytes": available,
            **extra,
        }
        self.heartbeat_path.parent.mkdir(parents=True, exist_ok=True)
        with self.heartbeat_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        self.last_heartbeat = now
        if tree > MAX_RUN_TREE_BYTES:
            raise RuntimeError(f"run tree hard limit exceeded: {tree} > {MAX_RUN_TREE_BYTES}")
        if free < MIN_FREE_DISK_BYTES:
            raise RuntimeError(f"free disk hard limit violated: {free} < {MIN_FREE_DISK_BYTES}")


def load_reference_pairs(path: Path) -> tuple[dict[str, dict[str, Flow]], dict[str, list[Event]]]:
    flows: dict[str, dict[str, Flow]] = defaultdict(dict)
    events: dict[str, list[Event]] = defaultdict(list)
    seen_events: set[str] = set()
    with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
        for line_number, line in enumerate(handle, 1):
            row = json.loads(line)
            scenario = str(row["scenario"])
            tuple_key = (
                str(row["src_ip"]),
                int(row["src_port"]),
                str(row["dst_ip"]),
                int(row["dst_port"]),
                str(row["protocol"]).upper(),
            )
            flow = Flow(
                uid=str(row["flow_uid"]),
                scenario=scenario,
                start=float(row["flow_start"]),
                end=float(row["flow_end"]),
                tuple_key=tuple_key,
            )
            existing = flows[scenario].get(flow.uid)
            if existing is not None and existing != flow:
                raise AssertionError(f"inconsistent repeated flow_uid at line {line_number}: {flow.uid}")
            flows[scenario][flow.uid] = flow
            event_uid = str(row["event_uid"])
            if event_uid in seen_events:
                raise AssertionError(f"duplicate event_uid at line {line_number}: {event_uid}")
            seen_events.add(event_uid)
            events[scenario].append(
                Event(
                    uid=event_uid,
                    scenario=scenario,
                    time=float(row["event_time"]),
                    tuple_key=tuple_key,
                    truth_flow_uid=flow.uid,
                )
            )
    if set(flows) != set(events) or len(flows) != 8:
        raise AssertionError(f"expected eight aligned scenarios, got flows={sorted(flows)}, events={sorted(events)}")
    return dict(flows), dict(events)


def base_session_id(scenario: str, flow_uid: str) -> str:
    return "SID-" + hashlib.sha256(f"{scenario}|{flow_uid}".encode()).hexdigest()[:24]


def make_conditions() -> list[dict[str, object]]:
    conditions: list[dict[str, object]] = []

    def add(phase: str, collision: float, missing: float, retention: float, crop: str, jitter: float, seed: int | None) -> None:
        condition_id = (
            f"{phase}__c{collision:.2f}__m{missing:.2f}__r{retention:.2f}__"
            f"{crop}__j{jitter:g}__s{seed if seed is not None else 'det'}"
        )
        conditions.append(
            {
                "condition_id": condition_id,
                "phase": phase,
                "collision_rate": collision,
                "missingness": missing,
                "retention": retention,
                "crop_direction": crop,
                "jitter_seconds": jitter,
                "seed": seed,
            }
        )

    add("baseline", 0.0, 0.0, 1.0, "none", 0.0, None)
    add("collision_ofat", 0.0, 0.0, 1.0, "none", 0.0, None)
    for value in (0.01, 0.05, 0.10, 0.25):
        for seed in SEEDS:
            add("collision_ofat", value, 0.0, 1.0, "none", 0.0, seed)
    add("missingness_ofat", 0.0, 0.0, 1.0, "none", 0.0, None)
    for value in (0.25, 0.50):
        for seed in SEEDS:
            add("missingness_ofat", 0.0, value, 1.0, "none", 0.0, seed)
    add("missingness_ofat", 0.0, 1.0, 1.0, "none", 0.0, None)
    for direction in ("leading", "trailing"):
        for value in (1.0, 0.75, 0.50, 0.25):
            add("window_ofat", 0.0, 0.0, value, direction, 0.0, None)
    add("jitter_ofat", 0.0, 0.0, 1.0, "none", 0.0, None)
    for value in (1.0, 5.0, 30.0):
        for seed in SEEDS:
            add("jitter_ofat", 0.0, 0.0, 1.0, "none", value, seed)
    for collision in (0.0, 0.01, 0.05, 0.10, 0.25):
        seeds: Iterable[int | None] = (None,) if collision == 0.0 else SEEDS
        for retention in (1.0, 0.75, 0.50, 0.25):
            for direction in ("leading", "trailing"):
                for seed in seeds:
                    add("reuse_x_window", collision, 0.0, retention, direction, 0.0, seed)
    ids = [str(c["condition_id"]) for c in conditions]
    if len(ids) != len(set(ids)):
        raise AssertionError("condition IDs are not unique")
    return conditions


def retained_uids(flows: dict[str, Flow], retention: float, direction: str) -> set[str]:
    if retention >= 1.0 or direction == "none":
        return set(flows)
    ordered = sorted(flows.values(), key=lambda f: (f.start, f.end, f.uid))
    keep = max(0, min(len(ordered), int(math.ceil(len(ordered) * retention))))
    selected = ordered[-keep:] if direction == "leading" else ordered[:keep]
    return {flow.uid for flow in selected}


def score_candidates(candidates: list[str], truth_uid: str, *, unique_only: bool) -> tuple[int, int, int, int, int]:
    """Return tp, fp, fn, accepted_event, ambiguous_event for one event."""
    ambiguous = int(len(candidates) > 1)
    accepted = candidates if not unique_only else (candidates if len(candidates) == 1 else [])
    tp = int(truth_uid in accepted)
    fp = len(accepted) - tp
    fn = 1 - tp
    return tp, fp, fn, int(bool(accepted)), ambiguous


def percentile_from_hist(hist: Counter[int], q: float) -> int:
    total = sum(hist.values())
    if total == 0:
        return 0
    target = max(1, math.ceil(q * total))
    running = 0
    for value in sorted(hist):
        running += hist[value]
        if running >= target:
            return value
    return max(hist)


def finalize_accumulator(acc: dict[str, object]) -> dict[str, object]:
    tp, fp, fn = int(acc["tp"]), int(acc["fp"]), int(acc["fn"])
    n = int(acc["events"])
    accepted = int(acc["accepted_events"])
    ambiguous = int(acc["ambiguous_events"])
    hist: Counter[int] = acc["candidate_hist"]  # type: ignore[assignment]
    predicted = tp + fp
    precision = (tp / predicted) if predicted else None
    recall = tp / (tp + fn) if tp + fn else None
    if precision is None or recall is None or precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "events": n,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_link_rate": (fp / predicted) if predicted else None,
        "accepted_events": accepted,
        "acceptance_rate": accepted / n if n else None,
        "rejected_events": n - accepted,
        "rejection_rate": (n - accepted) / n if n else None,
        "ambiguous_events": ambiguous,
        "ambiguity_rate": ambiguous / n if n else None,
        "candidate_multiplicity_mean": (float(acc["candidate_sum"]) / n) if n else None,
        "candidate_multiplicity_p50": percentile_from_hist(hist, 0.50),
        "candidate_multiplicity_p95": percentile_from_hist(hist, 0.95),
        "candidate_multiplicity_max": max(hist) if hist else 0,
    }


def new_accumulator() -> dict[str, object]:
    return {
        "events": 0,
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "accepted_events": 0,
        "ambiguous_events": 0,
        "candidate_sum": 0,
        "candidate_hist": Counter(),
    }


def add_event(acc: dict[str, object], candidates: list[str], truth_uid: str, unique_only: bool) -> tuple[int, int, int, int, int, int]:
    tp, fp, fn, accepted, ambiguous = score_candidates(candidates, truth_uid, unique_only=unique_only)
    acc["events"] = int(acc["events"]) + 1
    acc["tp"] = int(acc["tp"]) + tp
    acc["fp"] = int(acc["fp"]) + fp
    acc["fn"] = int(acc["fn"]) + fn
    acc["accepted_events"] = int(acc["accepted_events"]) + accepted
    acc["ambiguous_events"] = int(acc["ambiguous_events"]) + ambiguous
    acc["candidate_sum"] = int(acc["candidate_sum"]) + len(candidates)
    hist: Counter[int] = acc["candidate_hist"]  # type: ignore[assignment]
    hist[len(candidates)] += 1
    return tp, fp, fn, accepted, ambiguous, len(candidates)


def evaluate_condition(
    condition: dict[str, object],
    flows_by_scenario: dict[str, dict[str, Flow]],
    events_by_scenario: dict[str, list[Event]],
    base_ids: dict[str, dict[str, str]],
    tuple_indexes: dict[str, dict[tuple[str, int, str, int, str], list[str]]],
    *,
    collect_contributions: bool = False,
) -> tuple[list[dict[str, object]], dict[str, dict[str, np.ndarray]], dict[str, object]]:
    collision = float(condition["collision_rate"])
    missing = float(condition["missingness"])
    retention = float(condition["retention"])
    direction = str(condition["crop_direction"])
    jitter = float(condition["jitter_seconds"])
    seed = condition["seed"]
    effective_seed = int(seed) if seed is not None else 0
    scenario_rows: list[dict[str, object]] = []
    contributions: dict[str, dict[str, np.ndarray]] = defaultdict(dict)
    realized_reassigned = 0
    realized_collision_flows = 0
    total_flows = 0
    retained_total = 0

    for scenario in sorted(flows_by_scenario):
        flows = flows_by_scenario[scenario]
        uids = sorted(flows)
        total_flows += len(uids)
        assigned_ids: dict[str, str] = {}
        for uid in uids:
            if collision > 0.0 and stable_unit("reuse-select", effective_seed, scenario, uid) < collision:
                donor_i = stable_index(len(uids), "reuse-donor", effective_seed, scenario, uid)
                if uids[donor_i] == uid and len(uids) > 1:
                    donor_i = (donor_i + 1) % len(uids)
                assigned_ids[uid] = base_ids[scenario][uids[donor_i]]
                realized_reassigned += 1
            else:
                assigned_ids[uid] = base_ids[scenario][uid]
        id_index: dict[str, list[str]] = defaultdict(list)
        for uid, identifier in assigned_ids.items():
            id_index[identifier].append(uid)
        collision_members = {uid for members in id_index.values() if len(members) > 1 for uid in members}
        realized_collision_flows += len(collision_members)
        retained = retained_uids(flows, retention, direction)
        retained_total += len(retained)
        accumulators = {method: new_accumulator() for method in METHODS}
        contrib_lists: dict[str, list[tuple[int, int, int, int, int, int]]] = {method: [] for method in METHODS}

        for event in events_by_scenario[scenario]:
            event_missing = missing >= 1.0 or (
                missing > 0.0 and stable_unit("missing", effective_seed, scenario, event.uid) < missing
            )
            event_identifier = None if event_missing else assigned_ids[event.truth_flow_uid]
            if jitter:
                event_time = event.time + (2.0 * stable_unit("jitter", effective_seed, scenario, event.uid) - 1.0) * jitter
            else:
                event_time = event.time

            id_candidates = [] if event_identifier is None else id_index.get(event_identifier, [])
            window_id_candidates = [uid for uid in id_candidates if uid in retained]
            audited_candidates = [
                uid
                for uid in window_id_candidates
                if flows[uid].tuple_key == event.tuple_key
                and flows[uid].start - TOLERANCE_SECONDS <= event_time <= flows[uid].end + TOLERANCE_SECONDS
            ]
            tuple_candidates = [
                uid
                for uid in tuple_indexes[scenario].get(event.tuple_key, [])
                if uid in retained
                and flows[uid].start - TOLERANCE_SECONDS <= event_time <= flows[uid].end + TOLERANCE_SECONDS
            ]
            candidate_map = {
                "identifier_only": id_candidates,
                "identifier_window": window_id_candidates,
                "identifier_time_tuple_audit": audited_candidates,
                "time_tuple_only": tuple_candidates,
            }
            for method, candidates in candidate_map.items():
                result = add_event(
                    accumulators[method],
                    candidates,
                    event.truth_flow_uid,
                    unique_only=method in {"identifier_time_tuple_audit", "time_tuple_only"},
                )
                if collect_contributions:
                    contrib_lists[method].append(result)

        for method in METHODS:
            row = {
                **condition,
                "scope": "scenario",
                "scenario": scenario,
                "method": method,
                **finalize_accumulator(accumulators[method]),
            }
            scenario_rows.append(row)
            if collect_contributions:
                contributions[scenario][method] = np.asarray(contrib_lists[method], dtype=np.int64)

    realization = {
        "actual_reassigned_flow_fraction": realized_reassigned / total_flows if total_flows else 0.0,
        "actual_collision_member_fraction": realized_collision_flows / total_flows if total_flows else 0.0,
        "actual_retained_flow_fraction": retained_total / total_flows if total_flows else 0.0,
        "total_unique_reference_flows": total_flows,
    }
    return scenario_rows, dict(contributions), realization


def pooled_rows(scenario_rows: list[dict[str, object]], condition: dict[str, object]) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for method in METHODS:
        rows = [r for r in scenario_rows if r["method"] == method]
        tp = sum(int(r["tp"]) for r in rows)
        fp = sum(int(r["fp"]) for r in rows)
        fn = sum(int(r["fn"]) for r in rows)
        events = sum(int(r["events"]) for r in rows)
        accepted = sum(int(r["accepted_events"]) for r in rows)
        ambiguous = sum(int(r["ambiguous_events"]) for r in rows)
        predicted = tp + fp
        precision = tp / predicted if predicted else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 0.0 if precision is None or recall is None or precision + recall == 0 else 2 * precision * recall / (precision + recall)
        results.append(
            {
                **condition,
                "scope": "pooled",
                "scenario": "POOLED",
                "method": method,
                "events": events,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "false_link_rate": fp / predicted if predicted else None,
                "accepted_events": accepted,
                "acceptance_rate": accepted / events if events else None,
                "rejected_events": events - accepted,
                "rejection_rate": (events - accepted) / events if events else None,
                "ambiguous_events": ambiguous,
                "ambiguity_rate": ambiguous / events if events else None,
                "candidate_multiplicity_mean": sum(float(r["candidate_multiplicity_mean"]) * int(r["events"]) for r in rows) / events,
                "candidate_multiplicity_p50": None,
                "candidate_multiplicity_p95": None,
                "candidate_multiplicity_max": max(int(r["candidate_multiplicity_max"]) for r in rows),
            }
        )
    return results


def macro_rows(scenario_rows: list[dict[str, object]], condition: dict[str, object]) -> list[dict[str, object]]:
    metric_names = (
        "precision",
        "recall",
        "f1",
        "false_link_rate",
        "acceptance_rate",
        "rejection_rate",
        "ambiguity_rate",
        "candidate_multiplicity_mean",
    )
    results: list[dict[str, object]] = []
    for method in METHODS:
        rows = [r for r in scenario_rows if r["method"] == method]
        row: dict[str, object] = {
            **condition,
            "scope": "macro",
            "scenario": "MACRO",
            "method": method,
            "events": sum(int(r["events"]) for r in rows),
            "tp": sum(int(r["tp"]) for r in rows),
            "fp": sum(int(r["fp"]) for r in rows),
            "fn": sum(int(r["fn"]) for r in rows),
            "accepted_events": sum(int(r["accepted_events"]) for r in rows),
            "rejected_events": sum(int(r["rejected_events"]) for r in rows),
            "ambiguous_events": sum(int(r["ambiguous_events"]) for r in rows),
            "candidate_multiplicity_p50": None,
            "candidate_multiplicity_p95": None,
            "candidate_multiplicity_max": max(int(r["candidate_multiplicity_max"]) for r in rows),
        }
        for metric in metric_names:
            values = [float(r[metric]) for r in rows if r[metric] is not None]
            row[metric] = statistics.mean(values) if values else None
        results.append(row)
    return results


CSV_FIELDS = [
    "condition_id", "phase", "collision_rate", "missingness", "retention", "crop_direction", "jitter_seconds", "seed",
    "scope", "scenario", "method", "events", "tp", "fp", "fn", "precision", "recall", "f1", "false_link_rate",
    "accepted_events", "acceptance_rate", "rejected_events", "rejection_rate", "ambiguous_events", "ambiguity_rate",
    "candidate_multiplicity_mean", "candidate_multiplicity_p50", "candidate_multiplicity_p95", "candidate_multiplicity_max",
]


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str] = CSV_FIELDS) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: "" if row.get(field) is None else row.get(field) for field in fields})


def bootstrap_metric(array: np.ndarray) -> tuple[float | None, float, float, float, float, float, float]:
    tp, fp, fn = array[:, 0].sum(), array[:, 1].sum(), array[:, 2].sum()
    accepted = array[:, 3].sum()
    ambiguous = array[:, 4].sum()
    predicted = tp + fp
    precision = float(tp / predicted) if predicted else None
    recall = float(tp / (tp + fn)) if tp + fn else 0.0
    f1 = 0.0 if precision is None or precision + recall == 0 else 2 * precision * recall / (precision + recall)
    return precision, recall, f1, float(accepted / len(array)), float(1 - accepted / len(array)), float(ambiguous / len(array)), float(array[:, 5].mean())


def bootstrap_rows(contributions: dict[str, dict[str, np.ndarray]]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    pooled: dict[str, np.ndarray] = {
        method: np.concatenate([contributions[s][method] for s in sorted(contributions)], axis=0) for method in METHODS
    }
    scopes = [(scenario, contributions[scenario]) for scenario in sorted(contributions)] + [("POOLED", pooled)]
    metric_names = ("precision", "recall", "f1", "acceptance_rate", "rejection_rate", "ambiguity_rate", "candidate_multiplicity_mean")
    for scope_name, method_arrays in scopes:
        for method in METHODS:
            array = method_arrays[method]
            rng_seed = int.from_bytes(stable_bytes("bootstrap", scope_name, method)[:8], "big")
            rng = np.random.default_rng(rng_seed)
            estimates = np.empty((BOOTSTRAP_REPLICATES, len(metric_names)), dtype=np.float64)
            for start in range(0, BOOTSTRAP_REPLICATES, 20):
                count = min(20, BOOTSTRAP_REPLICATES - start)
                indices = rng.integers(0, len(array), size=(count, len(array)), dtype=np.int64)
                for offset in range(count):
                    vals = bootstrap_metric(array[indices[offset]])
                    estimates[start + offset] = [np.nan if value is None else value for value in vals]
            points = bootstrap_metric(array)
            for i, metric in enumerate(metric_names):
                finite = estimates[:, i][np.isfinite(estimates[:, i])]
                point = points[i]
                rows.append(
                    {
                        "scope": "scenario" if scope_name != "POOLED" else "pooled",
                        "scenario": scope_name,
                        "method": method,
                        "metric": metric,
                        "point_estimate": "" if point is None else point,
                        "ci_low_2_5": "" if len(finite) == 0 else float(np.percentile(finite, 2.5)),
                        "ci_high_97_5": "" if len(finite) == 0 else float(np.percentile(finite, 97.5)),
                        "replicates": BOOTSTRAP_REPLICATES,
                        "bootstrap_unit": "event",
                    }
                )
    return rows


def factor_summary_rows(all_rows: list[dict[str, object]]) -> list[dict[str, object]]:
    metrics = ("precision", "recall", "f1", "false_link_rate", "acceptance_rate", "rejection_rate", "ambiguity_rate", "candidate_multiplicity_mean")
    grouped: dict[tuple[object, ...], list[dict[str, object]]] = defaultdict(list)
    for row in all_rows:
        if row["scope"] not in {"pooled", "macro"} or row["phase"] == "baseline":
            continue
        key = (
            row["phase"], row["collision_rate"], row["missingness"], row["retention"], row["crop_direction"], row["jitter_seconds"],
            row["scope"], row["scenario"], row["method"],
        )
        grouped[key].append(row)
    output: list[dict[str, object]] = []
    for key in sorted(grouped, key=lambda value: tuple(map(str, value))):
        rows = grouped[key]
        base = {
            "phase": key[0], "collision_rate": key[1], "missingness": key[2], "retention": key[3], "crop_direction": key[4],
            "jitter_seconds": key[5], "scope": key[6], "scenario": key[7], "method": key[8], "seed_replicates": len(rows),
        }
        for metric in metrics:
            values = [float(row[metric]) for row in rows if row[metric] is not None]
            base[f"{metric}_mean"] = statistics.mean(values) if values else None
            base[f"{metric}_sd"] = statistics.pstdev(values) if len(values) > 1 else 0.0 if values else None
            base[f"{metric}_min"] = min(values) if values else None
            base[f"{metric}_max"] = max(values) if values else None
        output.append(base)
    return output


def dict_csv(path: Path, rows: list[dict[str, object]]) -> None:
    fields = list(rows[0]) if rows else []
    write_csv(path, rows, fields)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", default="out/experiment")
    args = parser.parse_args()
    run_root = args.run_root.resolve()
    output_dir = (run_root / args.output_dir).resolve()
    if run_root not in output_dir.parents:
        raise SystemExit("output-dir must remain under run-root")
    output_dir.mkdir(parents=True, exist_ok=True)
    guard = ResourceGuard(run_root, run_root / "logs" / "heartbeat.jsonl")
    try:
        free = shutil.disk_usage(run_root).free
        available = psutil.virtual_memory().available
        if free < MIN_FREE_DISK_BYTES or available < MIN_AVAILABLE_RAM_AT_START:
            raise RuntimeError(f"resource preflight failed: free={free}, available_ram={available}")
        reference = run_root / "out" / "reference_pairs.jsonl.gz"
        feasibility = json.loads((run_root / "out" / "feasibility_report.json").read_text(encoding="utf-8"))
        if feasibility.get("route") != "A_DIRECT_UNIQUE_EXACT" or not feasibility.get("route_a_pass"):
            raise AssertionError("locked run expected a passed Route A reference set")
        guard.sample("factor_sweep", "loading unique exact reference pairs", force=True)
        flows_by_scenario, events_by_scenario = load_reference_pairs(reference)
        total_events = sum(map(len, events_by_scenario.values()))
        if total_events != int(feasibility["selected_reference_pairs"]):
            raise AssertionError("reference pair count differs from feasibility report")
        base_ids = {s: {uid: base_session_id(s, uid) for uid in flows} for s, flows in flows_by_scenario.items()}
        tuple_indexes: dict[str, dict[tuple[str, int, str, int, str], list[str]]] = {}
        for scenario, flows in flows_by_scenario.items():
            index: dict[tuple[str, int, str, int, str], list[str]] = defaultdict(list)
            for flow in flows.values():
                index[flow.tuple_key].append(flow.uid)
            tuple_indexes[scenario] = dict(index)
        conditions = make_conditions()
        part_dir = output_dir / "condition_parts"
        part_dir.mkdir(parents=True, exist_ok=True)
        realizations: list[dict[str, object]] = []
        for position, condition in enumerate(conditions, 1):
            part = part_dir / (str(condition["condition_id"]) + ".json")
            if part.exists():
                saved = json.loads(part.read_text(encoding="utf-8"))
                if saved.get("condition") == condition and len(saved.get("rows", [])) == 16:
                    realizations.append({**condition, **saved["realization"]})
                    guard.sample("factor_sweep", "reused completed condition", condition=position, total_conditions=len(conditions))
                    continue
            scenario_rows, _, realization = evaluate_condition(condition, flows_by_scenario, events_by_scenario, base_ids, tuple_indexes)
            rows = scenario_rows + pooled_rows(scenario_rows, condition) + macro_rows(scenario_rows, condition)
            atomic_json(part, {"condition": condition, "realization": realization, "rows": rows})
            realizations.append({**condition, **realization})
            guard.sample(
                "factor_sweep", "condition completed", force=(position == len(conditions)), condition=position,
                total_conditions=len(conditions), condition_id=condition["condition_id"],
            )
        all_rows: list[dict[str, object]] = []
        for condition in conditions:
            part = part_dir / (str(condition["condition_id"]) + ".json")
            all_rows.extend(json.loads(part.read_text(encoding="utf-8"))["rows"])
        scenario_rows = [row for row in all_rows if row["scope"] == "scenario"]
        pooled = [row for row in all_rows if row["scope"] == "pooled"]
        macro = [row for row in all_rows if row["scope"] == "macro"]
        write_csv(output_dir / "condition_scenario_metrics.csv", scenario_rows)
        write_csv(output_dir / "condition_pooled_metrics.csv", pooled)
        write_csv(output_dir / "condition_macro_metrics.csv", macro)
        baseline_rows = [row for row in all_rows if row["phase"] == "baseline"]
        write_csv(output_dir / "baseline_metrics.csv", baseline_rows)
        dict_csv(output_dir / "condition_realizations.csv", realizations)
        summaries = factor_summary_rows(all_rows)
        dict_csv(output_dir / "factor_seed_summary.csv", summaries)
        interaction = [row for row in summaries if row["phase"] == "reuse_x_window"]
        dict_csv(output_dir / "reuse_x_window_summary.csv", interaction)

        baseline = conditions[0]
        _, contributions, _ = evaluate_condition(
            baseline, flows_by_scenario, events_by_scenario, base_ids, tuple_indexes, collect_contributions=True
        )
        bootstrap = bootstrap_rows(contributions)
        dict_csv(output_dir / "baseline_bootstrap_ci.csv", bootstrap)

        deterministic_files = [
            "condition_scenario_metrics.csv", "condition_pooled_metrics.csv", "condition_macro_metrics.csv", "baseline_metrics.csv",
            "condition_realizations.csv", "factor_seed_summary.csv", "reuse_x_window_summary.csv", "baseline_bootstrap_ci.csv",
        ]
        core = {
            "schema_version": 1,
            "run_id": RUN_ID,
            "operation_id": OPERATION_ID,
            "scientific_class": "externally sourced controlled/testbed benchmark",
            "independent_operational_validation": False,
            "route": "A_DIRECT_UNIQUE_EXACT",
            "reference_sha256": sha256_file(reference),
            "reference_events": total_events,
            "unique_reference_flows": sum(map(len, flows_by_scenario.values())),
            "scenario_event_counts": {s: len(events_by_scenario[s]) for s in sorted(events_by_scenario)},
            "scenario_flow_counts": {s: len(flows_by_scenario[s]) for s in sorted(flows_by_scenario)},
            "condition_count": len(conditions),
            "seeds": list(SEEDS),
            "bootstrap_replicates": BOOTSTRAP_REPLICATES,
            "tolerance_seconds_fixed_from_manuscript": TOLERANCE_SECONDS,
            "threshold_learning_performed": False,
            "loso_required": False,
            "loso_reason": "The 30 s tolerance was fixed by the manuscript before compute; no threshold was learned.",
            "attack_phase_labels_used_for_identity": False,
            "ground_truth_source": "unique directed exact protocol and 5-tuple match with alert time inside flow interval",
            "deterministic_artifacts": {name: sha256_file(output_dir / name) for name in deterministic_files},
        }
        atomic_json(output_dir / "deterministic_core.json", core)
        guard.sample("factor_sweep", "outputs finalized", force=True, conditions=len(conditions), reference_events=total_events)
        resource = {
            "status": "COMPLETED",
            "completed_at": now_iso(),
            "runtime_seconds": time.monotonic() - guard.start,
            "peak_rss_bytes": guard.peak_rss,
            "peak_run_tree_bytes": guard.peak_tree,
            "minimum_free_disk_bytes": guard.min_free,
            "final_run_tree_bytes": run_tree_bytes(run_root),
            "output_dir": str(output_dir.relative_to(run_root)),
            "deterministic_core_sha256": sha256_file(output_dir / "deterministic_core.json"),
        }
        atomic_json(output_dir / "resource_report.json", resource)
        atomic_json(run_root / "checkpoints" / "factor_sweep_complete.json", resource)
        print(json.dumps(resource, indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        failure = {"status": "FAILED", "at": now_iso(), "error_type": type(exc).__name__, "error": str(exc)}
        atomic_json(run_root / "checkpoints" / "factor_sweep_failure.json", failure)
        try:
            guard.sample("factor_sweep", "failed", force=True, error=str(exc))
        except Exception:
            pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
