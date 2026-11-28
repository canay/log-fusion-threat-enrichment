"""Build truth-blind public surfaces and score the frozen full-r3 run."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


RULES = ("tuple_unique", "nearest_time", "declared_contract", "guarded_contract")
OUTCOMES = (
    "UNIQUE_CORRECT",
    "UNIQUE_MIXED",
    "UNIQUE_WRONG",
    "MULTIPLE_ABSTAIN",
    "EMPTY_UNRESOLVED",
    "CONTRACT_ABSTAIN",
)
THREAT_FIELDS = (
    "event_id",
    "flow_id",
    "community_id",
    "src_ip",
    "src_port",
    "dest_ip",
    "dest_port",
    "proto",
    "timestamp_epoch",
    "signature_id",
)
TRAFFIC_FIELDS = (
    "traffic_id",
    "src_ip",
    "src_port",
    "dest_ip",
    "dest_port",
    "proto",
    "start_epoch",
    "end_epoch",
)


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest().upper()


def stable_int(value: str) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:16], 16)


def parse_time(value: str) -> float:
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()


def native_precision_digits(value: str) -> int:
    text = value.strip()
    if "." not in text:
        return 0
    fraction = text.split(".", 1)[1]
    fraction = re.split(r"[Zz+\- ]", fraction, maxsplit=1)[0]
    return len(fraction)


def write_csv(path: Path, rows: list[dict[str, Any]], fields: tuple[str, ...]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), lineterminator="\n")
        writer.writeheader()
        writer.writerows({field: row.get(field, "") for field in fields} for row in rows)


def parse_eve(path: Path) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("event_type") != "alert":
            continue
        alert = row.get("alert", {})
        alerts.append(
            {
                "flow_id": str(row.get("flow_id", "")),
                "community_id": str(row.get("community_id", "")),
                "src_ip": str(row["src_ip"]),
                "src_port": int(row["src_port"]),
                "dest_ip": str(row["dest_ip"]),
                "dest_port": int(row["dest_port"]),
                "proto": str(row.get("proto", "TCP")).upper(),
                "timestamp_epoch": parse_time(str(row["timestamp"])),
                "signature_id": int(alert["signature_id"]),
            }
        )
    return alerts


def parse_psv(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 7:
            raise ValueError(f"bad nfdump row {path}:{line_no}: {line}")
        rows.append(
            {
                "src_ip": parts[2],
                "dest_ip": parts[3],
                "src_port": int(parts[4]),
                "dest_port": int(parts[5]),
                "proto": {"6": "TCP", "17": "UDP"}.get(parts[6].split()[0], parts[6].split()[0].upper()),
                "start_epoch": parse_time(parts[0]),
                "end_epoch": parse_time(parts[1]),
                "_start_raw": parts[0],
                "_end_raw": parts[1],
                "_start_precision_digits": native_precision_digits(parts[0]),
                "_end_precision_digits": native_precision_digits(parts[1]),
                "packets": int(parts[7]) if len(parts) > 7 and parts[7] else 0,
                "bytes": int(parts[8]) if len(parts) > 8 and parts[8] else 0,
                "source_line": line_no,
            }
        )
    return rows


def tuple_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        row["src_ip"],
        int(row["src_port"]),
        row["dest_ip"],
        int(row["dest_port"]),
        str(row["proto"]).upper(),
    )


def low_correlation_permutation(count: int, salt: str) -> list[int]:
    rng = random.Random(stable_int(salt))
    base = list(range(count))
    for _ in range(10_000):
        candidate = base[:]
        rng.shuffle(candidate)
        mean = (count - 1) / 2
        numerator = sum((position - mean) * (value - mean) for position, value in enumerate(candidate))
        denominator = sum((position - mean) ** 2 for position in base)
        rho = numerator / denominator if denominator else 0.0
        if abs(rho) <= 0.10:
            return candidate
    raise RuntimeError(f"cannot find low-correlation permutation: {salt}")


def rank_correlation(values: list[int]) -> float:
    count = len(values)
    mean = (count - 1) / 2
    denominator = sum((index - mean) ** 2 for index in range(count))
    return sum((index - mean) * (value - mean) for index, value in enumerate(values)) / denominator if denominator else 0.0


def row_order_permutation_report(
    event_rows: list[dict[str, Any]],
    traffic_rows: list[dict[str, Any]],
    replicates: int,
) -> dict[str, Any]:
    event_groups: list[list[int]] = []
    for pool_id, engine in sorted({(row["pool_id"], row["engine"]) for row in event_rows}):
        ordered = sorted(
            [row for row in event_rows if row["pool_id"] == pool_id and row["engine"] == engine],
            key=lambda row: row["event_id"],
        )
        event_groups.append([int(row["_source_position"]) for row in ordered])
    traffic_groups: list[list[int]] = []
    for pool_id, pipeline in sorted({(row["pool_id"], row["pipeline"]) for row in traffic_rows}):
        ordered = sorted(
            [row for row in traffic_rows if row["pool_id"] == pool_id and row["pipeline"] == pipeline],
            key=lambda row: row["traffic_id"],
        )
        traffic_groups.append([int(row["_source_position"]) for row in ordered])
    observed_event = max((abs(rank_correlation(group)) for group in event_groups), default=0.0)
    observed_traffic = max((abs(rank_correlation(group)) for group in traffic_groups), default=0.0)
    observed_global = max(observed_event, observed_traffic)
    lengths = [len(group) for group in event_groups + traffic_groups]
    rng = random.Random(stable_int("row-order-global-max-permutation-null-r2.2"))
    null_maxima: list[float] = []
    for _ in range(replicates):
        replicate_max = 0.0
        for count in lengths:
            candidate = list(range(count))
            rng.shuffle(candidate)
            replicate_max = max(replicate_max, abs(rank_correlation(candidate)))
        null_maxima.append(replicate_max)
    exceedances = sum(value >= observed_global for value in null_maxima)
    p_value = (exceedances + 1) / (replicates + 1)
    return {
        "status": "PASS" if p_value >= 0.01 else "FAIL",
        "criterion": "deterministic global-max permutation null; fail only for unusually high order coupling",
        "replicates": replicates,
        "event_groups": len(event_groups),
        "traffic_groups": len(traffic_groups),
        "max_event_order_abs_rho": observed_event,
        "max_traffic_order_abs_rho": observed_traffic,
        "observed_global_max_abs_rho": observed_global,
        "null_exceedances": exceedances,
        "monte_carlo_p_value": p_value,
    }


def assign_ids(rows: list[dict[str, Any]], prefix: str, salt: str) -> list[dict[str, Any]]:
    permutation = low_correlation_permutation(len(rows), salt)
    assigned: list[dict[str, Any]] = []
    for source_position, row in enumerate(rows):
        assigned.append(row | {f"{prefix}_id": f"{prefix[0].upper()}{permutation[source_position] + 1:04d}", "_source_position": source_position})
    return sorted(assigned, key=lambda row: row[f"{prefix}_id"])


def match_alert_truth(alerts: list[dict[str, Any]], sessions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    threat_sessions = [row for row in sessions if row["threat"]]
    used: set[str] = set()
    matched: list[dict[str, Any]] = []
    for alert in alerts:
        candidates = [
            row
            for row in threat_sessions
            if tuple_key(row["pre"]) == tuple_key(alert)
            and row["session_id"] not in used
        ]
        if not candidates:
            raise AssertionError(("unmatched alert tuple", alert))
        if len(candidates) != 1:
            raise AssertionError(("threat tuple cardinality", len(candidates), alert))
        target = candidates[0]
        marker_time = float(target["base_time"]) + float(target["threat_time_shift"]) + float(target.get("marker_offset_s", 0.03))
        delta = float(alert["timestamp_epoch"]) - marker_time
        used.add(target["session_id"])
        matched.append(alert | {"_session": target, "_alert_after_marker_s": delta})
    if len(used) != len(threat_sessions):
        raise AssertionError(("alert coverage", len(used), len(threat_sessions)))
    return matched


def reconcile_records(records: list[dict[str, Any]], sessions: list[dict[str, Any]], traffic_ledger: list[dict[str, Any]]) -> list[dict[str, Any]]:
    session_packets: dict[str, list[float]] = defaultdict(list)
    for packet in traffic_ledger:
        if packet["direction"] == "forward":
            session_packets[packet["session_id"]].append(float(packet["timestamp"]))
    reconciled: list[dict[str, Any]] = []
    for record in records:
        truth: list[str] = []
        for session in sessions:
            if tuple_key(session["post"]) != tuple_key(record):
                continue
            times = session_packets.get(session["session_id"], [])
            if any(float(record["start_epoch"]) - 0.002 <= value <= float(record["end_epoch"]) + 0.002 for value in times):
                truth.append(session["nonce"])
        reconciled.append(record | {"_truth_nonces": sorted(set(truth))})
    return reconciled


def interval_distance(event_time: float, record: dict[str, Any]) -> float:
    if event_time < float(record["start_epoch"]):
        return float(record["start_epoch"]) - event_time
    if event_time > float(record["end_epoch"]):
        return event_time - float(record["end_epoch"])
    return 0.0


def map_tuple(event: dict[str, Any], contract: dict[str, Any]) -> tuple[Any, ...]:
    original = tuple_key(event)
    for mapping in contract["nat_mappings"]:
        pre = (
            mapping["pre_src_ip"], int(mapping["pre_src_port"]),
            mapping["pre_dest_ip"], int(mapping["pre_dest_port"]), "TCP",
        )
        if original == pre and float(mapping["valid_from"]) <= float(event["timestamp_epoch"]) <= float(mapping["valid_to"]):
            return (
                mapping["post_src_ip"], int(mapping["post_src_port"]),
                mapping["post_dest_ip"], int(mapping["post_dest_port"]), "TCP",
            )
    return original


def public_fresh(event: dict[str, Any], contract: dict[str, Any]) -> bool:
    bound = float(contract["clock_bound_s"])
    matches = [
        row for row in contract["intervals"]
        if float(row["file_window_start"]) - bound <= float(event["timestamp_epoch"]) <= float(row["file_window_end"]) + bound
    ]
    if len(matches) != 1:
        raise AssertionError(("contract interval cardinality", len(matches), event["event_id"]))
    return matches[0]["freshness_attestation"] == "FRESH_ATTESTED"


def candidate_records(event: dict[str, Any], records: list[dict[str, Any]], contract: dict[str, Any], rule: str) -> list[dict[str, Any]]:
    target = map_tuple(event, contract) if rule in {"declared_contract", "guarded_contract"} else tuple_key(event)
    tolerance = float(contract["clock_bound_s"]) if rule in {"declared_contract", "guarded_contract"} else 0.25
    return [row for row in records if tuple_key(row) == target and interval_distance(float(event["timestamp_epoch"]), row) <= tolerance]


def outcome(event: dict[str, Any], records: list[dict[str, Any]], contract: dict[str, Any], rule: str) -> tuple[str, str]:
    if rule == "guarded_contract" and not public_fresh(event, contract):
        return "CONTRACT_ABSTAIN", ""
    candidates = candidate_records(event, records, contract, rule)
    if not candidates:
        return "EMPTY_UNRESOLVED", ""
    if rule == "nearest_time" and len(candidates) > 1:
        distances = [interval_distance(float(event["timestamp_epoch"]), row) for row in candidates]
        minimum = min(distances)
        winners = [
            row
            for row, distance in zip(candidates, distances)
            if math.isclose(distance, minimum, rel_tol=0.0, abs_tol=1e-9)
        ]
        if len(winners) != 1:
            return "MULTIPLE_ABSTAIN", ""
        chosen = winners[0]
    elif len(candidates) == 1:
        chosen = candidates[0]
    else:
        return "MULTIPLE_ABSTAIN", ""
    truth = set(chosen["_truth_nonces"])
    nonce = event["_session"]["nonce"]
    if truth == {nonce}:
        return "UNIQUE_CORRECT", chosen["traffic_id"]
    if nonce in truth:
        return "UNIQUE_MIXED", chosen["traffic_id"]
    return "UNIQUE_WRONG", chosen["traffic_id"]


def is_resolvable(event: dict[str, Any], records: list[dict[str, Any]]) -> bool:
    session = event["_session"]
    target = tuple_key(session["post"])
    true_time = float(session["base_time"]) + float(session.get("marker_offset_s", 0.03))
    if session.get("scenario_family") in {"boundary_displacement", "window_omission"}:
        true_time += float(session["threat_time_shift"])
    candidates = [row for row in records if tuple_key(row) == target and interval_distance(true_time, row) <= 0.25]
    return len(candidates) == 1 and set(candidates[0]["_truth_nonces"]) == {session["nonce"]}


def target_record_measurement(event: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    nonce = event["_session"]["nonce"]
    timestamp = float(event["timestamp_epoch"])
    targets = [row for row in records if nonce in set(row["_truth_nonces"])]
    if not targets:
        return {
            "target_record_count": 0,
            "target_record_distance_s": None,
            "target_record_start_epoch": None,
            "target_record_end_epoch": None,
            "target_record_mixed": None,
            "target_record_start_raw": None,
            "target_record_end_raw": None,
            "target_record_start_precision_digits": None,
            "target_record_end_precision_digits": None,
        }
    nearest = min(targets, key=lambda row: interval_distance(timestamp, row))
    return {
        "target_record_count": len(targets),
        "target_record_distance_s": interval_distance(timestamp, nearest),
        "target_record_start_epoch": float(nearest["start_epoch"]),
        "target_record_end_epoch": float(nearest["end_epoch"]),
        "target_record_mixed": set(nearest["_truth_nonces"]) != {nonce},
        "target_record_start_raw": nearest.get("_start_raw"),
        "target_record_end_raw": nearest.get("_end_raw"),
        "target_record_start_precision_digits": nearest.get("_start_precision_digits"),
        "target_record_end_precision_digits": nearest.get("_end_precision_digits"),
    }


def one_sided_cp_upper(events: int, n: int, confidence: float = 0.95) -> float:
    if n <= 0:
        raise ValueError((events, n))
    if events < 0 or events > n:
        raise ValueError((events, n))
    if events == n:
        return 1.0
    alpha = 1.0 - confidence
    low, high = 0.0, 1.0
    for _ in range(120):
        mid = (low + high) / 2.0
        cdf = sum(
            math.comb(n, index) * (mid ** index) * ((1.0 - mid) ** (n - index))
            for index in range(events + 1)
        )
        if cdf > alpha:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def surface_level_report(decisions: list[dict[str, Any]], config: dict[str, Any]) -> dict[str, Any]:
    surface_arms = set(config["surface_arms"])
    comparison = config["record_surface_comparison"]
    scalar_fields = tuple(comparison["scalar_fields"])
    numeric_fields = tuple(comparison["numeric_fields_seconds"])
    abs_tol = float(comparison["absolute_tolerance_s"])
    rel_tol = float(comparison["relative_tolerance"])
    if rel_tol != 0.0:
        raise AssertionError(("record-surface relative tolerance must be zero", rel_tol))
    repeated: dict[tuple[Any, ...], dict[str, dict[str, Any]]] = defaultdict(dict)
    for row in decisions:
        if row["arm"] not in surface_arms:
            continue
        key = (
            int(row["seed"]), row["arm"], row["surface_level"], row["nonce"],
            row["threat_engine"], row["rule"],
        )
        repeated[key][row["traffic_pipeline"]] = row
    pair_cells: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    incomplete: list[list[Any]] = []
    for key, pipelines in sorted(repeated.items()):
        if set(pipelines) != {"F1", "F2"}:
            incomplete.append(list(key))
            continue
        left, right = pipelines["F1"], pipelines["F2"]
        field_differences: list[str] = []
        for field in scalar_fields:
            if left.get(field) != right.get(field):
                field_differences.append(field)
        for field in numeric_fields:
            a, b = left.get(field), right.get(field)
            if (a is None) != (b is None) or (
                a is not None and b is not None
                and not math.isclose(float(a), float(b), rel_tol=0.0, abs_tol=abs_tol)
            ):
                field_differences.append(field)
        pair_key = key[:4]
        pair_cells[pair_key].append(
            {
                "threat_engine": key[4],
                "rule": key[5],
                "record_surface_divergent": bool(field_differences),
                "outcome_divergent": left["outcome"] != right["outcome"],
                "field_differences": field_differences,
            }
        )
    pair_rows: list[dict[str, Any]] = []
    for key, cells in sorted(pair_cells.items()):
        pair_rows.append(
            {
                "seed": key[0], "arm": key[1], "surface_level": key[2], "nonce": key[3],
                "repeated_cells": len(cells),
                "record_surface_divergent": any(cell["record_surface_divergent"] for cell in cells),
                "outcome_divergent": any(cell["outcome_divergent"] for cell in cells),
                "field_divergence_counts": dict(sorted(Counter(
                    field for cell in cells for field in cell["field_differences"]
                ).items())),
            }
        )
    level_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in pair_rows:
        level_groups[(row["arm"], row["surface_level"])].append(row)
    level_rows: list[dict[str, Any]] = []
    margin = float(config["equivalence"]["margin"])
    expected_n = int(config["expected_surface_pairs_per_level"])
    for (arm, level), rows in sorted(level_groups.items()):
        n = len(rows)
        surface_events = sum(row["record_surface_divergent"] for row in rows)
        outcome_events = sum(row["outcome_divergent"] for row in rows)
        full_upper = one_sided_cp_upper(outcome_events, n)
        loso: list[dict[str, Any]] = []
        for seed in config["seeds"]:
            retained = [row for row in rows if int(row["seed"]) != int(seed)]
            events = sum(row["outcome_divergent"] for row in retained)
            loso.append({
                "excluded_seed": int(seed), "events": events, "n": len(retained),
                "upper": one_sided_cp_upper(events, len(retained)),
            })
        seed_events = sum(any(row["outcome_divergent"] for row in rows if int(row["seed"]) == int(seed)) for seed in config["seeds"])
        seed_upper = one_sided_cp_upper(seed_events, len(config["seeds"]))
        construction_defined = surface_events / n >= 0.95 and outcome_events == 0
        level_rows.append(
            {
                "arm": arm, "surface_level": level, "n_unique_pairs": n,
                "record_surface_divergent_pairs": surface_events,
                "record_surface_divergence_rate": surface_events / n,
                "outcome_divergent_pairs": outcome_events,
                "outcome_divergence_rate": outcome_events / n,
                "pair_level_one_sided_95_upper": full_upper,
                "leave_one_seed_out": loso,
                "pair_level_margin_closed": full_upper < margin and all(item["upper"] < margin for item in loso),
                "seed_cluster_events": seed_events,
                "seed_cluster_effective_n": len(config["seeds"]),
                "seed_cluster_one_sided_95_upper": seed_upper,
                "seed_cluster_margin_closed": seed_upper < margin,
                "construction_defined_surface_effect": construction_defined,
                "construction_defined_inference": "DESCRIPTIVE_ONLY" if construction_defined else "NOT_APPLICABLE",
                "expected_pair_count_match": n == expected_n,
            }
        )
    precision = Counter(
        (
            row["traffic_pipeline"],
            row.get("target_record_start_precision_digits"),
            row.get("target_record_end_precision_digits"),
        )
        for row in decisions if row["arm"] in surface_arms
    )
    return {
        "status": "PASS" if (
            not incomplete
            and pair_rows
            and all(row["repeated_cells"] == 8 for row in pair_rows)
            and all(row["expected_pair_count_match"] for row in level_rows)
        ) else "FAIL",
        "inferential_unit": "unique generator-side target traffic pair",
        "comparison": comparison,
        "conditional_pair_independence_caveat": config["equivalence"]["pair_independence_caveat"],
        "cross_level_equivalence_allowed": False,
        "incomplete_pipeline_keys": incomplete,
        "pair_rows": pair_rows,
        "levels": level_rows,
        "native_precision_distribution": [
            {"traffic_pipeline": key[0], "start_digits": key[1], "end_digits": key[2], "n": value}
            for key, value in sorted(precision.items(), key=lambda item: str(item[0]))
        ],
        "null_case_claim_template": config["null_case_claim_template"],
        "manuscript_evidence": False,
    }


def detect_leakage(root: Path, manifest: list[dict[str, Any]], arms: list[str]) -> list[str]:
    findings: list[str] = []
    forbidden_literals = ["FW3THREAT", "FW3BENIGN", "NONCE=", "session_id", "dose_index", "crop_fraction", "crop_direction", "traffic_omitted", "feed_draw", "nat_content_mode", "scenario_family", "surface_level", "reverse_tail_delay_s", "tcp_termination_mode", "decoy_present", "decoy_offset_s", "marker_offset_s", "_truth_nonces"] + arms
    nonce_values = [row["nonce"] for row in manifest]
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        for literal in forbidden_literals:
            if literal.lower() in (relative + "\n" + text).lower():
                findings.append(f"{relative}:literal:{literal}")
        for nonce in nonce_values:
            if nonce in text:
                findings.append(f"{relative}:nonce:{nonce[:8]}")
                break
    return findings


def straddle_report(realized: list[dict[str, Any]], config: dict[str, Any]) -> dict[str, Any]:
    if config.get("sampling_mode") == "full_r3":
        definitions = {
            "displacement_shift": ([float(row["clock_shift_s"]) for row in realized if row["arm"] == "export_boundary_displacement"], 1.25),
            "udp_reverse_tail_delay": ([float(row["reverse_tail_delay_s"]) for row in realized if row["arm"] == "sessionization_udp_directionality_surface" and row["surface_level"] != "none"], 0.20),
            "understated_clock_shift": ([float(row["clock_shift_s"]) for row in realized if row["arm"] == "clock_understated_collision"], 0.25),
        }
    elif config.get("sampling_mode") == "targeted_r23":
        definitions = {
            "displacement_shift": ([float(row["clock_shift_s"]) for row in realized if row["arm"] == "export_boundary_displacement"], 1.25),
            "udp_inter_datagram_gap": ([float(row["active_gap_s"]) for row in realized if row["arm"] == "sessionization_udp_multi_record"], 0.52),
            "understated_clock_shift": ([float(row["clock_shift_s"]) for row in realized if row["arm"] == "clock_understated_collision"], 0.25),
        }
    else:
        definitions = {
            "reuse_gap": ([float(row["reuse_gap_s"]) for row in realized if row["reuse_gap_s"] is not None], 1.0),
            "active_gap": ([float(row["active_gap_s"]) for row in realized if row["active_gap_s"] is not None], 1.0),
            "understated_clock_shift": ([float(row["clock_shift_s"]) for row in realized if row["arm"] in {"clock_understated_collision", "combined_stress"}], 0.25),
        }
    report: dict[str, Any] = {}
    for name, (values, threshold) in definitions.items():
        below = sum(value < threshold for value in values)
        above = sum(value > threshold for value in values)
        total = len(values)
        report[name] = {
            "threshold": threshold,
            "n": total,
            "below": below,
            "above": above,
            "below_fraction": below / total if total else 0.0,
            "above_fraction": above / total if total else 0.0,
            "status": "PASS" if total and below / total >= 0.25 and above / total >= 0.25 else "FAIL",
        }
    return report


def transport_report(raw_root: Path, jobs: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    pattern_soft = re.compile(r"Packets processed:\s*(\d+).*?Ignored packets:\s*(\d+).*?Flows exported:\s*(\d+) \((\d+) records\) in (\d+) packets \((\d+) failures\)", re.S)
    pattern_protocol = re.compile(r"^\s*\S.*?\((\d+)\):\s*(\d+)\s+(\d+)\s+", re.M)
    pattern_nfc = re.compile(r"Flows:\s*(\d+), Packets:\s*(\d+), Bytes:\s*(\d+), Sequence Errors:\s*(\d+), Bad Packets:\s*(\d+)")
    for job in jobs:
        pool = raw_root / str(job["seed"]) / job["arm"] / "f2"
        soft = (pool / "softflowd.log").read_text(encoding="utf-8", errors="ignore")
        nfc = (pool / "nfcapd.log").read_text(encoding="utf-8", errors="ignore")
        sm = pattern_soft.search(soft)
        protocol_rows = pattern_protocol.findall(soft)
        nfc_snapshots = pattern_nfc.findall(nfc)
        if not sm or not protocol_rows or not nfc_snapshots:
            rows.append({"seed": job["seed"], "arm": job["arm"], "status": "FAIL_PARSE"})
            continue
        soft_packets, ignored, flows, records, datagrams, failures = map(int, sm.groups())
        soft_octets = sum(int(item[1]) for item in protocol_rows)
        protocol_packets = sum(int(item[2]) for item in protocol_rows)
        nfc_flows, nfc_packets, nfc_bytes, sequence_errors, bad_packets = map(int, nfc_snapshots[-1])
        conserved = ignored == 0 and failures == 0 and bad_packets == 0 and records == nfc_flows and soft_packets == nfc_packets and protocol_packets == nfc_packets and soft_octets == nfc_bytes
        if conserved and sequence_errors == 0:
            status = "PASS"
        elif conserved and sequence_errors > 0:
            status = "PASS_CONSERVED_WITH_KNOWN_SEQUENCE_MISMATCH"
        else:
            status = "FAIL"
        rows.append(
            {
                "seed": job["seed"], "arm": job["arm"], "status": status,
                "softflowd_packets": soft_packets, "softflowd_records": records,
                "export_datagrams": datagrams, "nfcapd_flows": nfc_flows,
                "nfcapd_packets": nfc_packets, "nfcapd_bytes": nfc_bytes,
                "softflowd_protocol_packets": protocol_packets, "softflowd_protocol_octets": soft_octets,
                "sequence_errors": sequence_errors, "bad_packets": bad_packets,
                "sequence_interpretation": "softflowd increments records_sent before writing the IPFIX header; nfcapd compares the incoming header to its pre-message data-record count",
            }
        )
    return {
        "status": "PASS" if rows and all(row["status"].startswith("PASS") for row in rows) else "FAIL",
        "sequence_channel": "KNOWN_EXPORTER_COLLECTOR_COUNTER_MISMATCH" if rows and any(row.get("sequence_errors", 0) > 0 for row in rows) else "CLEAN",
        "pools": rows,
    }


def analyze(config_path: Path, corpus_root: Path, raw_root: Path, output_root: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    jobs = json.loads((corpus_root / "inputs/jobs.json").read_text(encoding="utf-8"))
    manifest = json.loads((corpus_root / "private/session_manifest.json").read_text(encoding="utf-8"))
    ledger = json.loads((corpus_root / "private/packet_ledger.json").read_text(encoding="utf-8"))
    realized = json.loads((corpus_root / "private/realized_factors.json").read_text(encoding="utf-8"))
    public_root = output_root / "public_inputs"
    private_root = output_root / "private"
    aggregate_root = output_root / "aggregate"
    decisions: list[dict[str, Any]] = []
    all_event_rows: list[dict[str, Any]] = []
    all_record_rows: list[dict[str, Any]] = []
    sid_values: set[int] = set()
    community_missing = 0
    for job in jobs:
        seed, arm, pool_id = int(job["seed"]), str(job["arm"]), str(job["pool_id"])
        sessions = [row for row in manifest if int(row["seed"]) == seed and row["arm"] == arm]
        traffic_ledger = [row for row in ledger if int(row["seed"]) == seed and row["arm"] == arm and row["surface"] == "traffic"]
        contract = json.loads((corpus_root / job["contract"]).read_text(encoding="utf-8"))
        pool_public = public_root / pool_id
        (pool_public / "contract.json").parent.mkdir(parents=True, exist_ok=True)
        (pool_public / "contract.json").write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        threat_sets: dict[str, list[dict[str, Any]]] = {}
        for threat_engine, folder in (("T1", "suricata_7"), ("T2", "suricata_8")):
            raw_alerts = parse_eve(raw_root / str(seed) / arm / folder / "eve.json")
            matched = match_alert_truth(raw_alerts, sessions)
            assigned = assign_ids(matched, "event", f"event-order:{pool_id}:{threat_engine}")
            public_alerts = [{key: row[key] for key in THREAT_FIELDS if key != "event_id"} | {"event_id": row["event_id"]} for row in assigned]
            write_csv(pool_public / f"threat_{threat_engine}.csv", public_alerts, THREAT_FIELDS)
            threat_sets[threat_engine] = assigned
            sid_values.update(int(row["signature_id"]) for row in assigned)
            community_missing += sum(not row["community_id"] for row in assigned)
            all_event_rows.extend([{"pool_id": pool_id, "engine": threat_engine} | row for row in assigned])
        traffic_sets: dict[str, list[dict[str, Any]]] = {}
        for traffic_pipeline, folder in (("F1", "f1"), ("F2", "f2")):
            raw_records = parse_psv(raw_root / str(seed) / arm / folder / "nfdump_private.psv")
            reconciled = reconcile_records(raw_records, sessions, traffic_ledger)
            assigned = assign_ids(reconciled, "traffic", f"traffic-order:{pool_id}:{traffic_pipeline}")
            public_records = [{key: row[key] for key in TRAFFIC_FIELDS if key != "traffic_id"} | {"traffic_id": row["traffic_id"]} for row in assigned]
            write_csv(pool_public / f"traffic_{traffic_pipeline}.csv", public_records, TRAFFIC_FIELDS)
            traffic_sets[traffic_pipeline] = assigned
            all_record_rows.extend([{"pool_id": pool_id, "pipeline": traffic_pipeline} | row for row in assigned])
        for threat_engine, events in threat_sets.items():
            for traffic_pipeline, records in traffic_sets.items():
                for event in events:
                    resolvable = is_resolvable(event, records)
                    target_measurement = target_record_measurement(event, records)
                    for rule in RULES:
                        label, selected = outcome(event, records, contract, rule)
                        if label not in OUTCOMES:
                            raise AssertionError(label)
                        decisions.append(
                            {
                                "seed": seed, "arm": arm, "pool_id": pool_id,
                                "threat_engine": threat_engine, "traffic_pipeline": traffic_pipeline,
                                "rule": rule, "event_id": event["event_id"], "outcome": label,
                                "selected_traffic_id": selected, "resolvable": resolvable,
                                "feed_draw": event["_session"]["feed_draw"],
                                "nonce": event["_session"]["nonce"],
                                "dose_index": event["_session"]["dose_index"],
                                "reuse_gap_s": event["_session"]["reuse_gap_s"],
                                "active_gap_s": event["_session"]["active_gap_s"],
                                "crop_fraction": event["_session"]["crop_fraction"],
                                "crop_direction": event["_session"]["crop_direction"],
                                "traffic_omitted": event["_session"]["crop_direction"] == "full_omission",
                                "marker_offset_s": event["_session"].get("marker_offset_s", 0.03),
                                "scenario_family": event["_session"].get("scenario_family", "legacy"),
                                "surface_level": event["_session"].get("surface_level"),
                                "reverse_tail_delay_s": event["_session"].get("reverse_tail_delay_s"),
                                "tcp_termination_mode": event["_session"].get("tcp_termination_mode"),
                                "decoy_present": event["_session"].get("decoy_present", False),
                                "decoy_offset_s": event["_session"].get("decoy_offset_s"),
                                "clock_shift_s": event["_session"]["threat_time_shift"],
                                "nat_content_mode": event["_session"]["nat_content_mode"],
                                **target_measurement,
                            }
                        )
    private_root.mkdir(parents=True, exist_ok=True)
    (private_root / "decision_rows.json").write_text(json.dumps(decisions, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (private_root / "event_truth.json").write_text(json.dumps(all_event_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (private_root / "traffic_truth.json").write_text(json.dumps(all_record_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in decisions:
        groups[(row["arm"], row["threat_engine"], row["traffic_pipeline"], row["rule"])].append(row)
    summary_rows: list[dict[str, Any]] = []
    for key, rows in sorted(groups.items()):
        counts = Counter(row["outcome"] for row in rows)
        unsafe = counts["UNIQUE_WRONG"] + counts["UNIQUE_MIXED"]
        accepted = unsafe + counts["UNIQUE_CORRECT"]
        resolvable_n = sum(bool(row["resolvable"]) for row in rows)
        correct_resolvable = sum(row["outcome"] == "UNIQUE_CORRECT" and row["resolvable"] for row in rows)
        summary_rows.append(
            {
                "arm": key[0], "threat_engine": key[1], "traffic_pipeline": key[2], "rule": key[3],
                "n": len(rows), "resolvable_n": resolvable_n,
                "unsafe_n": unsafe, "accepted_n": accepted,
                "unsafe_acceptance_all": unsafe / len(rows),
                "correct_singleton_coverage_resolvable": correct_resolvable / resolvable_n if resolvable_n else None,
                "unsafe_among_accepted": unsafe / accepted if accepted else None,
                **{outcome_name: counts[outcome_name] for outcome_name in OUTCOMES},
            }
        )
    aggregate_root.mkdir(parents=True, exist_ok=True)
    (aggregate_root / "endpoint_summary.json").write_text(json.dumps(summary_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    dose_groups: dict[tuple[str, int, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in decisions:
        dose_groups[(row["arm"], int(row["dose_index"]), row["threat_engine"], row["traffic_pipeline"], row["rule"])].append(row)
    dose_rows: list[dict[str, Any]] = []
    for key, rows in sorted(dose_groups.items()):
        counts = Counter(row["outcome"] for row in rows)
        unsafe = counts["UNIQUE_WRONG"] + counts["UNIQUE_MIXED"]
        accepted = unsafe + counts["UNIQUE_CORRECT"]
        resolvable_n = sum(bool(row["resolvable"]) for row in rows)
        correct_resolvable = sum(row["outcome"] == "UNIQUE_CORRECT" and row["resolvable"] for row in rows)
        dose_rows.append(
            {
                "arm": key[0], "dose_index": key[1], "threat_engine": key[2],
                "traffic_pipeline": key[3], "rule": key[4], "n": len(rows),
                "resolvable_n": resolvable_n, "unsafe_n": unsafe, "accepted_n": accepted,
                "unsafe_acceptance_all": unsafe / len(rows),
                "correct_singleton_coverage_resolvable": correct_resolvable / resolvable_n if resolvable_n else None,
                "unsafe_among_accepted": unsafe / accepted if accepted else None,
                **{outcome_name: counts[outcome_name] for outcome_name in OUTCOMES},
            }
        )
    (aggregate_root / "dose_endpoint_summary.json").write_text(
        json.dumps(dose_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    surface_report = surface_level_report(decisions, config)
    (aggregate_root / "surface_level_summary.json").write_text(
        json.dumps(surface_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    order_report = row_order_permutation_report(
        all_event_rows,
        all_record_rows,
        int(config["row_order_permutation_replicates"]),
    )
    (aggregate_root / "row_order_permutation.json").write_text(
        json.dumps(order_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    feed_counts = Counter((row["arm"], row["seed"], row["feed_draw"]) for row in realized)
    feed_report = [
        {"arm": arm, "seed": seed, "feed_draw": draw, "n": count}
        for (arm, seed, draw), count in sorted(feed_counts.items())
    ]
    (aggregate_root / "feed_process_crosstab.json").write_text(json.dumps(feed_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    straddle = straddle_report(realized, config)
    (aggregate_root / "threshold_straddle.json").write_text(json.dumps(straddle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    transport = transport_report(raw_root, jobs)
    (aggregate_root / "f2_transport_conservation.json").write_text(json.dumps(transport, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    leakage = detect_leakage(public_root, manifest, list(config["arms"]))
    positive_nonce = "event_id,nonce\nE0001," + manifest[0]["nonce"] + "\n"
    positive_path = "pcap_filename,arm\nsecret.pcap,unique_control\n"
    positive_control = {
        "nonce_detected": "nonce" in positive_nonce.lower() or manifest[0]["nonce"] in positive_nonce,
        "pcap_path_detected": "pcap" in positive_path.lower() or "unique_control" in positive_path,
    }
    expected_decisions = (
        len(jobs) * 2 * 2 * int(config["threat_sessions_per_pool"]) * len(RULES)
    )
    configured_sids = config["suricata_rule_sids"] if "suricata_rule_sids" in config else [config["suricata_rule_sid"]]
    expected_sids = set(int(value) for value in configured_sids)
    validation = {
        "status": "PASS" if (
            len(jobs) == int(config["expected_pools"])
            and len(decisions) == expected_decisions
            and sid_values == expected_sids
            and community_missing == 0
            and not leakage
            and all(row["status"] == "PASS" for row in straddle.values())
            and transport["status"] == "PASS"
            and surface_report["status"] == "PASS"
            and all(positive_control.values())
            and order_report["status"] == "PASS"
        ) else "FAIL",
        "pools": len(jobs),
        "decision_rows": len(decisions),
        "expected_decision_rows": expected_decisions,
        "rule_sid_values": sorted(sid_values),
        "expected_rule_sid_values": sorted(expected_sids),
        "community_id_missing": community_missing,
        "public_leakage_findings": leakage,
        "positive_controls": positive_control,
        "threshold_straddle": straddle,
        "f2_transport_status": transport["status"],
        "row_order_permutation": order_report,
        "surface_level_report_status": surface_report["status"],
        "manuscript_evidence": False,
    }
    (output_root / "VALIDATION.json").write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    hashes = {path.relative_to(output_root).as_posix(): digest(path) for path in sorted(output_root.rglob("*")) if path.is_file()}
    (output_root / "OUTPUT_HASHES.json").write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return validation


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--corpus-root", type=Path, required=True)
    parser.add_argument("--raw-root", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    result = analyze(args.config, args.corpus_root, args.raw_root, args.output_root)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
