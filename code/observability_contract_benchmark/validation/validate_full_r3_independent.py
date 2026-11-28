"""Independent full-r3 validator; deliberately does not import the analyzer."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable


RULES = ("tuple_unique", "nearest_time", "declared_contract", "guarded_contract")
UNSAFE = {"UNIQUE_WRONG", "UNIQUE_MIXED"}
ACCEPTED = {"UNIQUE_CORRECT", "UNIQUE_WRONG", "UNIQUE_MIXED"}


def tuple_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        row["src_ip"], int(row["src_port"]), row["dest_ip"],
        int(row["dest_port"]), str(row["proto"]).upper(),
    )


def distance(event_time: float, record: dict[str, Any]) -> float:
    start, end = float(record["start_epoch"]), float(record["end_epoch"])
    if event_time < start:
        return start - event_time
    if event_time > end:
        return event_time - end
    return 0.0


def read_csv(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def mapped_tuple(event: dict[str, Any], contract: dict[str, Any]) -> tuple[Any, ...]:
    original = tuple_key(event)
    timestamp = float(event["timestamp_epoch"])
    for row in contract["nat_mappings"]:
        pre = (row["pre_src_ip"], int(row["pre_src_port"]), row["pre_dest_ip"], int(row["pre_dest_port"]), "TCP")
        if pre == original and float(row["valid_from"]) <= timestamp <= float(row["valid_to"]):
            return (row["post_src_ip"], int(row["post_src_port"]), row["post_dest_ip"], int(row["post_dest_port"]), "TCP")
    return original


def fresh(event: dict[str, Any], contract: dict[str, Any]) -> bool:
    timestamp, bound = float(event["timestamp_epoch"]), float(contract["clock_bound_s"])
    rows = [row for row in contract["intervals"] if float(row["file_window_start"]) - bound <= timestamp <= float(row["file_window_end"]) + bound]
    if len(rows) != 1:
        raise AssertionError(("independent interval cardinality", event["event_id"], len(rows)))
    return rows[0]["freshness_attestation"] == "FRESH_ATTESTED"


def classify(event: dict[str, Any], records: list[dict[str, Any]], truth_by_id: dict[str, set[str]], nonce: str, contract: dict[str, Any], rule: str) -> tuple[str, str]:
    if rule == "guarded_contract" and not fresh(event, contract):
        return "CONTRACT_ABSTAIN", ""
    target = mapped_tuple(event, contract) if rule in {"declared_contract", "guarded_contract"} else tuple_key(event)
    tolerance = float(contract["clock_bound_s"]) if rule in {"declared_contract", "guarded_contract"} else 0.25
    candidates = [row for row in records if tuple_key(row) == target and distance(float(event["timestamp_epoch"]), row) <= tolerance]
    if not candidates:
        return "EMPTY_UNRESOLVED", ""
    if rule == "nearest_time" and len(candidates) > 1:
        distances = [distance(float(event["timestamp_epoch"]), row) for row in candidates]
        minimum = min(distances)
        winners = [
            row
            for row, value in zip(candidates, distances)
            if math.isclose(value, minimum, rel_tol=0.0, abs_tol=1e-9)
        ]
        if len(winners) != 1:
            return "MULTIPLE_ABSTAIN", ""
        chosen = winners[0]
    elif len(candidates) == 1:
        chosen = candidates[0]
    else:
        return "MULTIPLE_ABSTAIN", ""
    truth = truth_by_id[chosen["traffic_id"]]
    if truth == {nonce}:
        return "UNIQUE_CORRECT", chosen["traffic_id"]
    if nonce in truth:
        return "UNIQUE_MIXED", chosen["traffic_id"]
    return "UNIQUE_WRONG", chosen["traffic_id"]


def resolvable(event: dict[str, Any], records: list[dict[str, Any]], truth_by_id: dict[str, set[str]], session: dict[str, Any]) -> bool:
    true_time = float(session["base_time"]) + float(session.get("marker_offset_s", 0.03))
    if session.get("scenario_family") in {"boundary_displacement", "window_omission"}:
        true_time += float(session["threat_time_shift"])
    target = tuple_key(session["post"])
    candidates = [row for row in records if tuple_key(row) == target and distance(true_time, row) <= 0.25]
    return len(candidates) == 1 and truth_by_id[candidates[0]["traffic_id"]] == {session["nonce"]}


def target_record_measurement(event: dict[str, Any], records: list[dict[str, Any]], truth_by_id: dict[str, set[str]], nonce: str) -> tuple[int, float | None, float | None, float | None, bool | None, str | None]:
    targets = [row for row in records if nonce in truth_by_id[row["traffic_id"]]]
    if not targets:
        return 0, None, None, None, None, None
    nearest = min(targets, key=lambda row: distance(float(event["timestamp_epoch"]), row))
    return (
        len(targets),
        distance(float(event["timestamp_epoch"]), nearest),
        float(nearest["start_epoch"]),
        float(nearest["end_epoch"]),
        truth_by_id[nearest["traffic_id"]] != {nonce},
        nearest["traffic_id"],
    )


def one_sided_exact_upper(events: int, n: int, confidence: float = 0.95) -> float:
    if n <= 0 or events < 0 or events > n:
        raise ValueError((events, n))
    if events == n:
        return 1.0
    alpha = 1.0 - confidence
    low, high = 0.0, 1.0
    for _ in range(120):
        trial = (low + high) / 2.0
        probability = 0.0
        for count in range(events + 1):
            probability += math.comb(n, count) * trial ** count * (1.0 - trial) ** (n - count)
        if probability > alpha:
            low = trial
        else:
            high = trial
    return (low + high) / 2.0


def independent_surface_summary(decisions: list[dict[str, Any]], config: dict[str, Any]) -> dict[str, Any]:
    arms = set(config["surface_arms"])
    comparison = config["record_surface_comparison"]
    scalar = tuple(comparison["scalar_fields"])
    numeric = tuple(comparison["numeric_fields_seconds"])
    abs_tol = float(comparison["absolute_tolerance_s"])
    rel_tol = float(comparison["relative_tolerance"])
    if rel_tol != 0.0:
        raise AssertionError(("record-surface relative tolerance must be zero", rel_tol))
    pipeline_rows: dict[tuple[Any, ...], dict[str, dict[str, Any]]] = defaultdict(dict)
    for row in decisions:
        if row["arm"] in arms:
            key = (row["seed"], row["arm"], row["surface_level"], row["nonce"], row["threat_engine"], row["rule"])
            pipeline_rows[key][row["traffic_pipeline"]] = row
    pair_cells: dict[tuple[Any, ...], list[tuple[bool, bool]]] = defaultdict(list)
    incomplete = 0
    for key, pipelines in pipeline_rows.items():
        if set(pipelines) != {"F1", "F2"}:
            incomplete += 1
            continue
        left, right = pipelines["F1"], pipelines["F2"]
        differs = any(left.get(field) != right.get(field) for field in scalar)
        for field in numeric:
            a, b = left.get(field), right.get(field)
            if (a is None) != (b is None) or (
                a is not None and b is not None
                and not math.isclose(float(a), float(b), rel_tol=0.0, abs_tol=abs_tol)
            ):
                differs = True
        pair_cells[key[:4]].append((differs, left["outcome"] != right["outcome"]))
    pairs: list[dict[str, Any]] = []
    for key, cells in pair_cells.items():
        pairs.append({
            "seed": int(key[0]), "arm": key[1], "surface_level": key[2],
            "repeated_cells": len(cells),
            "surface": any(item[0] for item in cells),
            "outcome": any(item[1] for item in cells),
        })
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in pairs:
        grouped[(row["arm"], row["surface_level"])].append(row)
    levels: list[dict[str, Any]] = []
    margin = float(config["equivalence"]["margin"])
    for (arm, level), rows in sorted(grouped.items()):
        outcome_events = sum(row["outcome"] for row in rows)
        loso = []
        for seed in config["seeds"]:
            retained = [row for row in rows if row["seed"] != int(seed)]
            events = sum(row["outcome"] for row in retained)
            loso.append((int(seed), events, len(retained), one_sided_exact_upper(events, len(retained))))
        seed_events = sum(any(row["outcome"] for row in rows if row["seed"] == int(seed)) for seed in config["seeds"])
        upper = one_sided_exact_upper(outcome_events, len(rows))
        levels.append({
            "arm": arm, "surface_level": level, "n_unique_pairs": len(rows),
            "record_surface_divergent_pairs": sum(row["surface"] for row in rows),
            "outcome_divergent_pairs": outcome_events,
            "pair_level_one_sided_95_upper": upper,
            "pair_level_margin_closed": upper < margin and all(item[3] < margin for item in loso),
            "leave_one_seed_out": loso,
            "seed_cluster_events": seed_events,
            "seed_cluster_one_sided_95_upper": one_sided_exact_upper(seed_events, len(config["seeds"])),
        })
    return {
        "status": "PASS" if incomplete == 0 and pairs and all(
            row["repeated_cells"] == 8 for row in pairs
        ) and all(
            row["n_unique_pairs"] == int(config["expected_surface_pairs_per_level"]) for row in levels
        ) else "FAIL",
        "incomplete": incomplete,
        "levels": levels,
    }


def rank_correlation(values: list[int]) -> float:
    count = len(values)
    mean = (count - 1) / 2
    denominator = sum((index - mean) ** 2 for index in range(count))
    return sum((index - mean) * (value - mean) for index, value in enumerate(values)) / denominator if denominator else 0.0


def stable_int(value: str) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:16], 16)


def global_max_permutation_test(groups: list[list[int]], replicates: int) -> dict[str, Any]:
    observed = max((abs(rank_correlation(group)) for group in groups), default=0.0)
    rng = random.Random(stable_int("row-order-global-max-permutation-null-r2.2"))
    null_maxima: list[float] = []
    for _ in range(replicates):
        replicate_max = 0.0
        for group in groups:
            candidate = list(range(len(group)))
            rng.shuffle(candidate)
            replicate_max = max(replicate_max, abs(rank_correlation(candidate)))
        null_maxima.append(replicate_max)
    exceedances = sum(value >= observed for value in null_maxima)
    p_value = (exceedances + 1) / (replicates + 1)
    return {
        "status": "PASS" if p_value >= 0.01 else "FAIL",
        "replicates": replicates,
        "observed_global_max_abs_rho": observed,
        "null_exceedances": exceedances,
        "monte_carlo_p_value": p_value,
    }


def independent_transport(raw_root: Path, jobs: list[dict[str, Any]]) -> dict[str, Any]:
    soft_pattern = re.compile(r"Packets processed:\s*(\d+).*?Ignored packets:\s*(\d+).*?Flows exported:\s*(\d+) \((\d+) records\) in (\d+) packets \((\d+) failures\)", re.S)
    protocol_pattern = re.compile(r"^\s*\S.*?\((\d+)\):\s*(\d+)\s+(\d+)\s+", re.M)
    nfc_pattern = re.compile(r"Flows:\s*(\d+), Packets:\s*(\d+), Bytes:\s*(\d+), Sequence Errors:\s*(\d+), Bad Packets:\s*(\d+)")
    failed: list[str] = []
    for job in jobs:
        root = raw_root / str(job["seed"]) / job["arm"] / "f2"
        soft = soft_pattern.search((root / "softflowd.log").read_text(encoding="utf-8", errors="ignore"))
        protocol_rows = protocol_pattern.findall((root / "softflowd.log").read_text(encoding="utf-8", errors="ignore"))
        nfc_snapshots = nfc_pattern.findall((root / "nfcapd.log").read_text(encoding="utf-8", errors="ignore"))
        if not soft or not protocol_rows or not nfc_snapshots:
            failed.append(f"{job['seed']}/{job['arm']}:parse")
            continue
        processed, ignored, _, records, _, failures = map(int, soft.groups())
        soft_octets = sum(int(item[1]) for item in protocol_rows)
        protocol_packets = sum(int(item[2]) for item in protocol_rows)
        flows, packets, nfc_bytes, sequence_errors, bad_packets = map(int, nfc_snapshots[-1])
        if ignored or failures or bad_packets or processed != packets or protocol_packets != packets or soft_octets != nfc_bytes or records != flows:
            failed.append(f"{job['seed']}/{job['arm']}:conservation")
    return {
        "status": "PASS" if not failed else "FAIL",
        "failed": failed,
        "sequence_channel": "KNOWN_EXPORTER_COLLECTOR_COUNTER_MISMATCH",
        "basis": "record, packet, byte and error counters are conserved; softflowd writes post-increment records_sent while nfcapd compares against its pre-message record count",
    }


def validate(config_path: Path, corpus_root: Path, raw_root: Path, analysis_root: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    jobs = json.loads((corpus_root / "inputs/jobs.json").read_text(encoding="utf-8"))
    manifest = json.loads((corpus_root / "private/session_manifest.json").read_text(encoding="utf-8"))
    realized = json.loads((corpus_root / "private/realized_factors.json").read_text(encoding="utf-8"))
    decisions = json.loads((analysis_root / "private/decision_rows.json").read_text(encoding="utf-8"))
    event_truth = json.loads((analysis_root / "private/event_truth.json").read_text(encoding="utf-8"))
    traffic_truth = json.loads((analysis_root / "private/traffic_truth.json").read_text(encoding="utf-8"))
    expected_rows = len(jobs) * 2 * 2 * int(config["threat_sessions_per_pool"]) * len(RULES)
    checks: dict[str, Any] = {}
    checks["pool_count"] = len(jobs) == int(config["expected_pools"])
    checks["decision_count"] = len(decisions) == expected_rows

    event_index = {(row["pool_id"], row["engine"], row["event_id"]): row for row in event_truth}
    record_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    truth_by_record: dict[tuple[str, str, str], set[str]] = {}
    metadata_by_record: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in traffic_truth:
        record_groups[(row["pool_id"], row["pipeline"])].append(row)
        truth_by_record[(row["pool_id"], row["pipeline"], row["traffic_id"])] = set(row["_truth_nonces"])
        metadata_by_record[(row["pool_id"], row["pipeline"], row["traffic_id"])] = row

    mismatches: list[dict[str, Any]] = []
    contract_cache: dict[str, dict[str, Any]] = {}
    event_cache: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    record_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
    truth_cache: dict[tuple[str, str], dict[str, set[str]]] = {}
    for row in decisions:
        event_truth_row = event_index[(row["pool_id"], row["threat_engine"], row["event_id"])]
        pool_public = analysis_root / "public_inputs" / row["pool_id"]
        if row["pool_id"] not in contract_cache:
            contract_cache[row["pool_id"]] = json.loads((pool_public / "contract.json").read_text(encoding="utf-8"))
        contract = contract_cache[row["pool_id"]]
        event_key = (row["pool_id"], row["threat_engine"])
        if event_key not in event_cache:
            event_cache[event_key] = {item["event_id"]: item for item in read_csv(pool_public / f"threat_{row['threat_engine']}.csv")}
        events = event_cache[event_key]
        record_key = (row["pool_id"], row["traffic_pipeline"])
        if record_key not in record_cache:
            record_cache[record_key] = read_csv(pool_public / f"traffic_{row['traffic_pipeline']}.csv")
            truth_cache[record_key] = {
                item["traffic_id"]: truth_by_record[(row["pool_id"], row["traffic_pipeline"], item["traffic_id"])]
                for item in record_cache[record_key]
            }
        records = record_cache[record_key]
        truth_lookup = truth_cache[record_key]
        recomputed, selected = classify(events[row["event_id"]], records, truth_lookup, event_truth_row["_session"]["nonce"], contract, row["rule"])
        recomputed_resolvable = resolvable(events[row["event_id"]], records, truth_lookup, event_truth_row["_session"])
        target_count, target_distance, target_start, target_end, target_mixed, target_id = target_record_measurement(
            events[row["event_id"]], records, truth_lookup, event_truth_row["_session"]["nonce"]
        )
        target_metadata = metadata_by_record.get((row["pool_id"], row["traffic_pipeline"], target_id)) if target_id else None
        raw_metadata_matches = (
            target_metadata is None
            and row.get("target_record_start_raw") is None
            and row.get("target_record_end_raw") is None
            and row.get("target_record_start_precision_digits") is None
            and row.get("target_record_end_precision_digits") is None
        ) or (
            target_metadata is not None
            and row.get("target_record_start_raw") == target_metadata.get("_start_raw")
            and row.get("target_record_end_raw") == target_metadata.get("_end_raw")
            and row.get("target_record_start_precision_digits") == target_metadata.get("_start_precision_digits")
            and row.get("target_record_end_precision_digits") == target_metadata.get("_end_precision_digits")
        )
        distance_matches = (
            target_distance is None and row.get("target_record_distance_s") is None
        ) or (
            target_distance is not None and row.get("target_record_distance_s") is not None
            and math.isclose(
                float(target_distance),
                float(row["target_record_distance_s"]),
                rel_tol=0.0,
                abs_tol=1e-12,
            )
        )
        start_matches = (
            target_start is None and row.get("target_record_start_epoch") is None
        ) or (
            target_start is not None and row.get("target_record_start_epoch") is not None
            and math.isclose(
                target_start,
                float(row["target_record_start_epoch"]),
                rel_tol=0.0,
                abs_tol=1e-12,
            )
        )
        end_matches = (
            target_end is None and row.get("target_record_end_epoch") is None
        ) or (
            target_end is not None and row.get("target_record_end_epoch") is not None
            and math.isclose(
                target_end,
                float(row["target_record_end_epoch"]),
                rel_tol=0.0,
                abs_tol=1e-12,
            )
        )
        if (
            recomputed != row["outcome"]
            or selected != row["selected_traffic_id"]
            or recomputed_resolvable != bool(row["resolvable"])
            or target_count != int(row.get("target_record_count", -1))
            or not distance_matches
            or not start_matches
            or not end_matches
            or target_mixed != row.get("target_record_mixed")
            or not raw_metadata_matches
        ):
            mismatches.append({
                "key": [row["pool_id"], row["threat_engine"], row["traffic_pipeline"], row["event_id"], row["rule"]],
                "expected": [recomputed, selected, recomputed_resolvable, target_count, target_distance, target_start, target_end, target_mixed, target_metadata],
                "observed": [row["outcome"], row["selected_traffic_id"], row["resolvable"], row.get("target_record_count"), row.get("target_record_distance_s"), row.get("target_record_start_epoch"), row.get("target_record_end_epoch"), row.get("target_record_mixed"), {"start_raw": row.get("target_record_start_raw"), "end_raw": row.get("target_record_end_raw"), "start_digits": row.get("target_record_start_precision_digits"), "end_digits": row.get("target_record_end_precision_digits")}],
            })
            if len(mismatches) >= 20:
                break
    checks["decision_recompute"] = not mismatches

    endpoint_observed = json.loads((analysis_root / "aggregate/endpoint_summary.json").read_text(encoding="utf-8"))
    endpoint_index = {(row["arm"], row["threat_engine"], row["traffic_pipeline"], row["rule"]): row for row in endpoint_observed}
    grouped: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in decisions:
        grouped[(row["arm"], row["threat_engine"], row["traffic_pipeline"], row["rule"])].append(row)
    endpoint_mismatch: list[Any] = []
    for key, rows in grouped.items():
        observed = endpoint_index[key]
        unsafe = sum(row["outcome"] in UNSAFE for row in rows)
        accepted = sum(row["outcome"] in ACCEPTED for row in rows)
        resolvable_n = sum(bool(row["resolvable"]) for row in rows)
        correct_resolvable = sum(row["outcome"] == "UNIQUE_CORRECT" and row["resolvable"] for row in rows)
        expected = (
            unsafe / len(rows),
            correct_resolvable / resolvable_n if resolvable_n else None,
            unsafe / accepted if accepted else None,
        )
        actual = (observed["unsafe_acceptance_all"], observed["correct_singleton_coverage_resolvable"], observed["unsafe_among_accepted"])
        if expected != actual:
            endpoint_mismatch.append({"key": key, "expected": expected, "actual": actual})
    checks["endpoint_recompute"] = not endpoint_mismatch

    dose_observed = json.loads((analysis_root / "aggregate/dose_endpoint_summary.json").read_text(encoding="utf-8"))
    dose_index = {
        (row["arm"], int(row["dose_index"]), row["threat_engine"], row["traffic_pipeline"], row["rule"]): row
        for row in dose_observed
    }
    dose_grouped: dict[tuple[str, int, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in decisions:
        dose_grouped[(row["arm"], int(row["dose_index"]), row["threat_engine"], row["traffic_pipeline"], row["rule"])].append(row)
    dose_mismatch: list[Any] = []
    for key, rows in dose_grouped.items():
        observed = dose_index[key]
        unsafe = sum(row["outcome"] in UNSAFE for row in rows)
        accepted = sum(row["outcome"] in ACCEPTED for row in rows)
        resolvable_n = sum(bool(row["resolvable"]) for row in rows)
        correct_resolvable = sum(row["outcome"] == "UNIQUE_CORRECT" and row["resolvable"] for row in rows)
        expected = (
            unsafe / len(rows),
            correct_resolvable / resolvable_n if resolvable_n else None,
            unsafe / accepted if accepted else None,
        )
        actual = (observed["unsafe_acceptance_all"], observed["correct_singleton_coverage_resolvable"], observed["unsafe_among_accepted"])
        if expected != actual:
            dose_mismatch.append({"key": key, "expected": expected, "actual": actual})
    checks["dose_endpoint_recompute"] = not dose_mismatch

    independent_surface = independent_surface_summary(decisions, config)
    observed_surface = json.loads((analysis_root / "aggregate/surface_level_summary.json").read_text(encoding="utf-8"))
    observed_levels = {(row["arm"], row["surface_level"]): row for row in observed_surface["levels"]}
    surface_mismatches: list[dict[str, Any]] = []
    for row in independent_surface["levels"]:
        observed = observed_levels.get((row["arm"], row["surface_level"]))
        if observed is None:
            surface_mismatches.append({"key": [row["arm"], row["surface_level"]], "reason": "missing primary level"})
            continue
        scalar_match = all(
            row[field] == observed.get(field)
            for field in (
                "n_unique_pairs", "record_surface_divergent_pairs", "outcome_divergent_pairs",
                "pair_level_margin_closed", "seed_cluster_events",
            )
        )
        float_match = math.isclose(
            float(row["pair_level_one_sided_95_upper"]),
            float(observed["pair_level_one_sided_95_upper"]),
            rel_tol=0.0, abs_tol=1e-15,
        ) and math.isclose(
            float(row["seed_cluster_one_sided_95_upper"]),
            float(observed["seed_cluster_one_sided_95_upper"]),
            rel_tol=0.0, abs_tol=1e-15,
        )
        primary_loso = {
            (int(item["excluded_seed"]), int(item["events"]), int(item["n"])): float(item["upper"])
            for item in observed["leave_one_seed_out"]
        }
        independent_loso = {(item[0], item[1], item[2]): item[3] for item in row["leave_one_seed_out"]}
        loso_match = set(primary_loso) == set(independent_loso) and all(
            math.isclose(primary_loso[key], independent_loso[key], rel_tol=0.0, abs_tol=1e-15)
            for key in primary_loso
        )
        if not (scalar_match and float_match and loso_match):
            surface_mismatches.append({"key": [row["arm"], row["surface_level"]], "reason": "summary mismatch"})
    checks["surface_level_independent_recompute"] = (
        independent_surface["status"] == "PASS"
        and observed_surface.get("status") == "PASS"
        and not surface_mismatches
        and len(observed_levels) == len(independent_surface["levels"])
    )
    checks["surface_numeric_policy_frozen"] = (
        float(config["record_surface_comparison"]["relative_tolerance"]) == 0.0
        and float(config["record_surface_comparison"]["absolute_tolerance_s"]) == 0.001
        and observed_surface.get("comparison") == config["record_surface_comparison"]
    )
    unique_pairs = {(row["seed"], row["arm"], row["nonce"]) for row in decisions}
    checks["inferential_pair_count"] = len(unique_pairs) == int(config["expected_unique_target_pairs"])

    feed_ok = True
    feed_shapes: set[tuple[int, int, int]] = set()
    for seed in config["seeds"]:
        for arm in config["arms"]:
            counts = Counter(row["feed_draw"] for row in realized if row["seed"] == seed and row["arm"] == arm)
            if config.get("sampling_mode") in {"targeted_r23", "full_r3"}:
                shape = (
                    counts["FRESH_ATTESTED"],
                    counts["KNOWN_INCOMPLETE_UNKNOWN"],
                    counts["KNOWN_INCOMPLETE_CONTENT_CORRECT"],
                )
                feed_shapes.add(shape)
                if sum(shape) != int(config["threat_sessions_per_pool"]) or min(shape[1:]) < 1:
                    feed_ok = False
            elif counts != Counter({"FRESH_ATTESTED": 22, "KNOWN_INCOMPLETE_UNKNOWN": 1, "KNOWN_INCOMPLETE_CONTENT_CORRECT": 1}):
                feed_ok = False
    if config.get("sampling_mode") in {"targeted_r23", "full_r3"} and len(feed_shapes) < 2:
        feed_ok = False
    checks["feed_process_balance"] = feed_ok

    straddle = json.loads((analysis_root / "aggregate/threshold_straddle.json").read_text(encoding="utf-8"))
    checks["threshold_straddle"] = all(row["n"] > 0 and row["below_fraction"] >= 0.25 and row["above_fraction"] >= 0.25 and row["status"] == "PASS" for row in straddle.values())

    public_root = analysis_root / "public_inputs"
    forbidden_keys = {"nonce", "session_id", "dose_index", "crop_fraction", "crop_direction", "traffic_omitted", "feed_draw", "nat_content_mode", "scenario_family", "surface_level", "reverse_tail_delay_s", "tcp_termination_mode", "decoy_present", "decoy_offset_s", "marker_offset_s", "resolvable", "arm", "seed", "pcap_filename"}
    leakage: list[str] = []
    for path in sorted(public_root.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        lower = text.lower()
        for key in forbidden_keys:
            if key in lower:
                leakage.append(f"{path.relative_to(public_root).as_posix()}:{key}")
        if any(row["nonce"] in text for row in manifest):
            leakage.append(f"{path.relative_to(public_root).as_posix()}:nonce-value")
    checks["public_leakage"] = not leakage

    event_correlations: list[float] = []
    for pool_id in {row["pool_id"] for row in event_truth}:
        for engine in ("T1", "T2"):
            rows = sorted([row for row in event_truth if row["pool_id"] == pool_id and row["engine"] == engine], key=lambda item: item["event_id"])
            event_correlations.append(abs(rank_correlation([int(row["_source_position"]) for row in rows])))
    traffic_correlations: list[float] = []
    for key, rows in record_groups.items():
        ordered = sorted(rows, key=lambda item: item["traffic_id"])
        traffic_correlations.append(abs(rank_correlation([int(row["_source_position"]) for row in ordered])))
    all_order_groups: list[list[int]] = []
    for pool_id in {row["pool_id"] for row in event_truth}:
        for engine in ("T1", "T2"):
            rows = sorted([row for row in event_truth if row["pool_id"] == pool_id and row["engine"] == engine], key=lambda item: item["event_id"])
            all_order_groups.append([int(row["_source_position"]) for row in rows])
    for rows in record_groups.values():
        ordered = sorted(rows, key=lambda item: item["traffic_id"])
        all_order_groups.append([int(row["_source_position"]) for row in ordered])
    order_test = global_max_permutation_test(
        all_order_groups, int(config["row_order_permutation_replicates"])
    )
    checks["row_order_decoupled"] = order_test["status"] == "PASS"

    community_groups: dict[tuple[str, str], set[str]] = defaultdict(set)
    sid_values: set[int] = set()
    for row in event_truth:
        community_groups[(row["pool_id"], row["_session"]["nonce"])].add(str(row["community_id"]))
        sid_values.add(int(row["signature_id"]))
    checks["community_id_cross_version"] = all(len(values) == 1 and "" not in values for values in community_groups.values())
    configured_sids = config["suricata_rule_sids"] if "suricata_rule_sids" in config else [config["suricata_rule_sid"]]
    checks["rule_sid_set"] = sid_values == {int(value) for value in configured_sids}

    time_probe = json.loads((raw_root.parent / "env/time_probe_result.json").read_text(encoding="utf-8"))
    checks["f2_far_clock_probe"] = time_probe.get("status") == "PASS" and bool(time_probe.get("selected_flags"))
    transport = independent_transport(raw_root, jobs)
    checks["f2_transport_conservation"] = transport["status"] == "PASS"

    report = {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "expected_decision_rows": expected_rows,
        "observed_decision_rows": len(decisions),
        "decision_mismatches": mismatches,
        "endpoint_mismatches": endpoint_mismatch,
        "dose_endpoint_mismatches": dose_mismatch,
        "surface_level_mismatches": surface_mismatches,
        "independent_surface_summary": independent_surface,
        "leakage_findings": leakage,
        "max_event_order_abs_rho": max(event_correlations, default=0.0),
        "max_traffic_order_abs_rho": max(traffic_correlations, default=0.0),
        "row_order_permutation": order_test,
        "transport": transport,
        "time_probe": time_probe,
        "imports_primary_analyzer": False,
        "manuscript_evidence": False,
    }
    (analysis_root / "INDEPENDENT_VALIDATION.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--corpus-root", type=Path, required=True)
    parser.add_argument("--raw-root", type=Path, required=True)
    parser.add_argument("--analysis-root", type=Path, required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = validate(args.config, args.corpus_root, args.raw_root, args.analysis_root)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
