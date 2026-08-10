#!/usr/bin/env python3
"""Stream AIT archives, audit schemas, and select Route A or locked Route B."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import heapq
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import time
import zipfile

import psutil


OPERATION_ID = "fw3-ret-comcom-03-ait-bounded-benchmark-20260810"
SCENARIOS = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
MAX_RUN_TREE_BYTES = 5 * 1024**3
MIN_FREE_DISK_BYTES = 20_000_000_000
ROUTE_A_MIN_TOTAL_UNIQUE = 100
ROUTE_A_MIN_SCENARIOS = 5
ROUTE_A_MIN_UNIQUE_PER_SCENARIO = 10
ROUTE_A_MIN_UNIQUE_SHARE = 0.50
ROUTE_B_TARGET_PER_SCENARIO = 2000
HEARTBEAT_SECONDS = 60


def now() -> str:
    return datetime.now().astimezone().isoformat()


def atomic_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, path)


def tree_size(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def check_limits(run_dir: Path) -> None:
    if tree_size(run_dir) > MAX_RUN_TREE_BYTES:
        raise RuntimeError("run tree exceeded 5 GiB")
    if shutil.disk_usage(run_dir).free < MIN_FREE_DISK_BYTES:
        raise RuntimeError("free disk fell below 20 GB")


def heartbeat(run_dir: Path, phase: str, message: str, **extra: object) -> None:
    path = run_dir / "logs" / "heartbeat.jsonl"
    payload = {"at": now(), "phase": phase, "message": message, **extra}
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")


def stable_uid(*parts: object) -> str:
    raw = "|".join(str(p) for p in parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_iso(value: str) -> float:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-5] + text[-5:-2] + ":" + text[-2:]
    return datetime.fromisoformat(text).timestamp()


def normalize_header(raw: str) -> str:
    name = re.sub(r"^#(?:\d+#)?", "", raw.strip())
    return re.sub(r":\d+$", "", name)


def nested_suricata_event(record: dict) -> dict | None:
    data = record.get("data")
    if not isinstance(data, dict):
        return None
    stack = [data]
    while stack:
        value = stack.pop()
        if not isinstance(value, dict):
            continue
        if value.get("event_type") == "alert" and isinstance(value.get("alert"), dict):
            return value
        stack.extend(child for child in value.values() if isinstance(child, dict))
    return None


def allocate_quotas(counts: list[int], target: int) -> list[int]:
    total = sum(counts)
    if total <= 0:
        counts = [1] * 24
        total = 24
    raw = [target * count / total for count in counts]
    quotas = [math.floor(value) for value in raw]
    remainder = target - sum(quotas)
    order = sorted(range(24), key=lambda h: (raw[h] - quotas[h], counts[h], -h), reverse=True)
    for hour in order[:remainder]:
        quotas[hour] += 1
    return quotas


def keep_lowest(heap: list, cap: int, hash_int: int, flow: dict) -> None:
    if cap <= 0:
        return
    entry = (-hash_int, flow["flow_uid"], flow)
    if len(heap) < cap:
        heapq.heappush(heap, entry)
    elif hash_int < -heap[0][0]:
        heapq.heapreplace(heap, entry)


def flow_from_row(scenario: str, member: str, row_number: int, row: dict[str, str]) -> dict | None:
    proto = "TCP" if member.startswith("tcp_") else "UDP"
    try:
        src_ip = row["c_ip"].strip()
        dst_ip = row["s_ip"].strip()
        src_port = int(float(row["c_port"]))
        dst_port = int(float(row["s_port"]))
        if proto == "TCP":
            start = float(row["first"]) / 1000.0
            end = float(row["last"]) / 1000.0
        else:
            c_first = float(row["c_first_abs"]) / 1000.0
            s_first_raw = float(row["s_first_abs"])
            s_first = s_first_raw / 1000.0 if s_first_raw > 0 else c_first
            c_end = c_first + float(row["c_durat"]) / 1000.0
            s_end = s_first + float(row["s_durat"]) / 1000.0
            start = min(c_first, s_first)
            end = max(c_end, s_end, start)
        if not src_ip or not dst_ip or start <= 0 or end < start:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    uid = stable_uid(scenario, member, row_number, proto, src_ip, src_port, dst_ip, dst_port, f"{start:.6f}", f"{end:.6f}")
    return {
        "scenario": scenario,
        "member": member,
        "row_number": row_number,
        "flow_uid": uid,
        "protocol": proto,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "flow_start": start,
        "flow_end": end,
    }


def write_jsonl_gz(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as text:
                for record in records:
                    text.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    os.replace(temp, path)


def main() -> int:
    run_dir = Path(__file__).resolve().parents[1]
    input_dir = run_dir / "data_inputs"
    out_dir = run_dir / "out"
    process = psutil.Process()
    peak_rss = process.memory_info().rss
    started = time.monotonic()
    last_heartbeat = started
    schema: dict = {
        "schema_version": 1,
        "operation_id": OPERATION_ID,
        "created_at": now(),
        "nds": {},
        "ads": {},
        "labels_csv": {},
    }
    labels_path = input_dir / "labels.csv"
    with labels_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        rows = list(reader)
    schema["labels_csv"] = {
        "header": rows[0] if rows else [],
        "data_rows": max(0, len(rows) - 1),
        "used_for_linkage_identity": False,
        "semantic_role": "attack-phase windows only",
    }
    alerts_by_scenario: dict[str, list[dict]] = {scenario: [] for scenario in SCENARIOS}
    ads_zip = zipfile.ZipFile(input_dir / "ait_ads.zip")
    for scenario in SCENARIOS:
        member = f"{scenario}_wazuh.json"
        profile = {
            "member": member,
            "total_wazuh_records": 0,
            "suricata_group_records": 0,
            "suricata_eve_alert_records": 0,
            "complete_directed_5tuple_records": 0,
            "incomplete_tuple_records": 0,
            "protocol_counts": {},
            "nested_key_union": [],
            "timestamp_min": None,
            "timestamp_max": None,
            "hour_counts": [0] * 24,
            "wazuh_used_for_linkage": False,
            "aminer_used_for_linkage": False,
        }
        key_union: set[str] = set()
        with ads_zip.open(member) as binary:
            text = io.TextIOWrapper(binary, encoding="utf-8", errors="strict")
            for line_number, line in enumerate(text, start=1):
                if not line.strip():
                    continue
                profile["total_wazuh_records"] += 1
                record = json.loads(line)
                groups = record.get("rule", {}).get("groups", [])
                if "suricata" not in groups:
                    continue
                profile["suricata_group_records"] += 1
                if record.get("location") != "/var/log/suricata/eve.json":
                    continue
                event = nested_suricata_event(record)
                if event is None:
                    continue
                profile["suricata_eve_alert_records"] += 1
                key_union.update(event.keys())
                try:
                    timestamp = parse_iso(str(event["timestamp"]))
                    proto = str(event["proto"]).upper()
                    src_ip = str(event["src_ip"]).strip()
                    dst_ip = str(event["dest_ip"]).strip()
                    src_port = int(event["src_port"])
                    dst_port = int(event["dest_port"])
                    if proto not in {"TCP", "UDP"} or not src_ip or not dst_ip:
                        raise ValueError("unsupported or incomplete tuple")
                except (KeyError, TypeError, ValueError):
                    profile["incomplete_tuple_records"] += 1
                    continue
                profile["complete_directed_5tuple_records"] += 1
                profile["protocol_counts"][proto] = profile["protocol_counts"].get(proto, 0) + 1
                profile["timestamp_min"] = timestamp if profile["timestamp_min"] is None else min(profile["timestamp_min"], timestamp)
                profile["timestamp_max"] = timestamp if profile["timestamp_max"] is None else max(profile["timestamp_max"], timestamp)
                hour = datetime.fromtimestamp(timestamp, timezone.utc).hour
                profile["hour_counts"][hour] += 1
                alert_uid = stable_uid(scenario, member, line_number, record.get("id", ""), f"{timestamp:.6f}")
                alerts_by_scenario[scenario].append(
                    {
                        "alert_uid": alert_uid,
                        "line_number": line_number,
                        "event_time": timestamp,
                        "protocol": proto,
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "suricata_flow_id": str(event.get("flow_id", "")),
                        "suricata_signature_id": str(event.get("alert", {}).get("signature_id", "")),
                    }
                )
                if time.monotonic() - last_heartbeat >= HEARTBEAT_SECONDS:
                    peak_rss = max(peak_rss, process.memory_info().rss)
                    heartbeat(run_dir, "schema_linkage_preflight", "ADS parse advancing", scenario=scenario, records=profile["total_wazuh_records"], rss=peak_rss)
                    check_limits(run_dir)
                    last_heartbeat = time.monotonic()
        profile["nested_key_union"] = sorted(key_union)
        schema["ads"][scenario] = profile
        heartbeat(run_dir, "schema_linkage_preflight", "ADS scenario parsed", scenario=scenario, alerts=len(alerts_by_scenario[scenario]))
    ads_zip.close()

    index_by_scenario: dict[str, dict] = {}
    candidate_counts: dict[str, list[int]] = {}
    reverse_counts: dict[str, list[int]] = {}
    first_candidates: dict[str, list[dict | None]] = {}
    quotas: dict[str, list[int]] = {}
    hour_heaps: dict[str, list[list]] = {}
    global_heaps: dict[str, list] = {}
    for scenario in SCENARIOS:
        alerts = alerts_by_scenario[scenario]
        by_key: dict[tuple, list[int]] = {}
        for index, alert in enumerate(alerts):
            key = (alert["protocol"], alert["src_ip"], alert["src_port"], alert["dst_ip"], alert["dst_port"])
            by_key.setdefault(key, []).append(index)
        index_by_scenario[scenario] = {}
        for key, indices in by_key.items():
            indices.sort(key=lambda idx: alerts[idx]["event_time"])
            index_by_scenario[scenario][key] = ([alerts[idx]["event_time"] for idx in indices], indices)
        candidate_counts[scenario] = [0] * len(alerts)
        reverse_counts[scenario] = [0] * len(alerts)
        first_candidates[scenario] = [None] * len(alerts)
        quotas[scenario] = allocate_quotas(schema["ads"][scenario]["hour_counts"], ROUTE_B_TARGET_PER_SCENARIO)
        hour_heaps[scenario] = [[] for _ in range(24)]
        global_heaps[scenario] = []

    for scenario in SCENARIOS:
        nds_path = input_dir / f"{scenario}_netflows.zip"
        nds_profile = {"archive": nds_path.name, "members": {}, "valid_flow_rows": 0, "invalid_flow_rows": 0, "time_min": None, "time_max": None}
        with zipfile.ZipFile(nds_path) as archive:
            for member in sorted(archive.namelist()):
                member_profile = {"header": [], "rows": 0, "valid_rows": 0, "invalid_rows": 0, "protocol": "TCP" if member.startswith("tcp_") else "UDP"}
                with archive.open(member) as binary:
                    text = io.TextIOWrapper(binary, encoding="utf-8-sig", errors="strict", newline="")
                    reader = csv.reader(text)
                    raw_header = next(reader)
                    header = [normalize_header(value) for value in raw_header]
                    member_profile["header"] = header
                    for row_number, values in enumerate(reader, start=2):
                        member_profile["rows"] += 1
                        if len(values) != len(header):
                            member_profile["invalid_rows"] += 1
                            nds_profile["invalid_flow_rows"] += 1
                            continue
                        flow = flow_from_row(scenario, member, row_number, dict(zip(header, values)))
                        if flow is None:
                            member_profile["invalid_rows"] += 1
                            nds_profile["invalid_flow_rows"] += 1
                            continue
                        member_profile["valid_rows"] += 1
                        nds_profile["valid_flow_rows"] += 1
                        nds_profile["time_min"] = flow["flow_start"] if nds_profile["time_min"] is None else min(nds_profile["time_min"], flow["flow_start"])
                        nds_profile["time_max"] = flow["flow_end"] if nds_profile["time_max"] is None else max(nds_profile["time_max"], flow["flow_end"])
                        key = (flow["protocol"], flow["src_ip"], flow["src_port"], flow["dst_ip"], flow["dst_port"])
                        indexed = index_by_scenario[scenario].get(key)
                        if indexed:
                            times, indices = indexed
                            left = bisect_left(times, flow["flow_start"])
                            right = bisect_right(times, flow["flow_end"])
                            for position in range(left, right):
                                alert_index = indices[position]
                                candidate_counts[scenario][alert_index] += 1
                                if candidate_counts[scenario][alert_index] == 1:
                                    first_candidates[scenario][alert_index] = flow.copy()
                                else:
                                    first_candidates[scenario][alert_index] = None
                        reverse_key = (flow["protocol"], flow["dst_ip"], flow["dst_port"], flow["src_ip"], flow["src_port"])
                        reverse_indexed = index_by_scenario[scenario].get(reverse_key)
                        if reverse_indexed:
                            times, indices = reverse_indexed
                            left = bisect_left(times, flow["flow_start"])
                            right = bisect_right(times, flow["flow_end"])
                            for position in range(left, right):
                                reverse_counts[scenario][indices[position]] += 1
                        hour = datetime.fromtimestamp(flow["flow_start"], timezone.utc).hour
                        hash_int = int(flow["flow_uid"], 16)
                        keep_lowest(hour_heaps[scenario][hour], quotas[scenario][hour], hash_int, flow)
                        keep_lowest(global_heaps[scenario], ROUTE_B_TARGET_PER_SCENARIO, hash_int, flow)
                        if time.monotonic() - last_heartbeat >= HEARTBEAT_SECONDS:
                            peak_rss = max(peak_rss, process.memory_info().rss)
                            heartbeat(run_dir, "schema_linkage_preflight", "NDS parse advancing", scenario=scenario, member=member, rows=member_profile["rows"], rss=peak_rss)
                            check_limits(run_dir)
                            last_heartbeat = time.monotonic()
                nds_profile["members"][member] = member_profile
        schema["nds"][scenario] = nds_profile
        heartbeat(run_dir, "schema_linkage_preflight", "NDS scenario parsed", scenario=scenario, rows=nds_profile["valid_flow_rows"])

    direct_reference_pairs: list[dict] = []
    direct_summary: dict[str, dict] = {}
    route_b_pairs: list[dict] = []
    route_b_summary: dict[str, dict] = {}
    for scenario in SCENARIOS:
        counts = candidate_counts[scenario]
        rev = reverse_counts[scenario]
        zero = sum(value == 0 for value in counts)
        unique = sum(value == 1 for value in counts)
        ambiguous = sum(value > 1 for value in counts)
        direct_summary[scenario] = {
            "complete_suricata_alerts": len(counts),
            "zero_candidate": zero,
            "unique_exact": unique,
            "ambiguous_exact": ambiguous,
            "candidate_producing": unique + ambiguous,
            "unique_share_among_candidate_producing": unique / (unique + ambiguous) if unique + ambiguous else 0.0,
            "reverse_unique": sum(value == 1 for value in rev),
            "reverse_ambiguous": sum(value > 1 for value in rev),
            "max_candidate_count": max(counts, default=0),
            "mean_candidate_count": sum(counts) / len(counts) if counts else 0.0,
        }
        for index, count in enumerate(counts):
            if count != 1:
                continue
            alert = alerts_by_scenario[scenario][index]
            flow = first_candidates[scenario][index]
            if flow is None:
                raise RuntimeError("unique candidate lost its flow record")
            direct_reference_pairs.append(
                {
                    "scenario": scenario,
                    "event_uid": alert["alert_uid"],
                    "event_time": alert["event_time"],
                    "protocol": alert["protocol"],
                    "src_ip": alert["src_ip"],
                    "src_port": alert["src_port"],
                    "dst_ip": alert["dst_ip"],
                    "dst_port": alert["dst_port"],
                    "suricata_flow_id": alert["suricata_flow_id"],
                    "suricata_signature_id": alert["suricata_signature_id"],
                    "flow_uid": flow["flow_uid"],
                    "flow_start": flow["flow_start"],
                    "flow_end": flow["flow_end"],
                    "source_route": "direct_unique_exact",
                }
            )
        selected: dict[str, dict] = {}
        for hour_heap in hour_heaps[scenario]:
            for _, _, flow in hour_heap:
                selected[flow["flow_uid"]] = flow
        if len(selected) < ROUTE_B_TARGET_PER_SCENARIO:
            for _, _, flow in sorted(global_heaps[scenario], reverse=True):
                selected.setdefault(flow["flow_uid"], flow)
                if len(selected) >= ROUTE_B_TARGET_PER_SCENARIO:
                    break
        flows = sorted(selected.values(), key=lambda flow: flow["flow_uid"])[:ROUTE_B_TARGET_PER_SCENARIO]
        for flow in flows:
            event_time = (flow["flow_start"] + flow["flow_end"]) / 2.0
            route_b_pairs.append(
                {
                    "scenario": scenario,
                    "event_uid": stable_uid("paired-view-event", flow["flow_uid"]),
                    "event_time": event_time,
                    "protocol": flow["protocol"],
                    "src_ip": flow["src_ip"],
                    "src_port": flow["src_port"],
                    "dst_ip": flow["dst_ip"],
                    "dst_port": flow["dst_port"],
                    "suricata_flow_id": "",
                    "suricata_signature_id": "",
                    "flow_uid": flow["flow_uid"],
                    "flow_start": flow["flow_start"],
                    "flow_end": flow["flow_end"],
                    "source_route": "public-flow-grounded-controlled-paired-view-simulation",
                }
            )
        observed_hours = [0] * 24
        for flow in flows:
            observed_hours[datetime.fromtimestamp(flow["flow_start"], timezone.utc).hour] += 1
        route_b_summary[scenario] = {
            "selected_pairs": len(flows),
            "target_pairs": ROUTE_B_TARGET_PER_SCENARIO,
            "ads_hour_quota": quotas[scenario],
            "selected_flow_hour_counts": observed_hours,
            "attack_phase_labels_used": False,
            "nds_attack_labels_used": False,
        }

    total_unique = sum(item["unique_exact"] for item in direct_summary.values())
    total_ambiguous = sum(item["ambiguous_exact"] for item in direct_summary.values())
    passing_scenarios = sum(item["unique_exact"] >= ROUTE_A_MIN_UNIQUE_PER_SCENARIO for item in direct_summary.values())
    unique_share = total_unique / (total_unique + total_ambiguous) if total_unique + total_ambiguous else 0.0
    all_nds_schema = all(
        set(profile["members"]) == {"tcp_complete.csv", "tcp_nocomplete.csv", "udp_complete.csv"}
        and profile["valid_flow_rows"] > 0
        for profile in schema["nds"].values()
    )
    all_ads_schema = all(profile["complete_directed_5tuple_records"] > 0 for profile in schema["ads"].values())
    route_a_checks = {
        "all_eight_nds_schemas_parseable": all_nds_schema,
        "all_eight_ads_suricata_schemas_parseable": all_ads_schema,
        "total_unique_at_least_100": total_unique >= ROUTE_A_MIN_TOTAL_UNIQUE,
        "at_least_five_scenarios_with_ten_unique": passing_scenarios >= ROUTE_A_MIN_SCENARIOS,
        "unique_share_at_least_0_50": unique_share >= ROUTE_A_MIN_UNIQUE_SHARE,
    }
    route_a_pass = all(route_a_checks.values())
    route_b_checks = {
        "at_least_five_scenarios_with_ten_pairs": sum(item["selected_pairs"] >= 10 for item in route_b_summary.values()) >= 5,
        "total_at_least_100": sum(item["selected_pairs"] for item in route_b_summary.values()) >= 100,
        "all_pairs_have_tuple_time": all(pair["src_ip"] and pair["dst_ip"] and pair["flow_end"] >= pair["flow_start"] for pair in route_b_pairs),
    }
    route_b_pass = all(route_b_checks.values())
    if route_a_pass:
        route = "A_DIRECT_UNIQUE_EXACT"
        reference_pairs = direct_reference_pairs
        scientific_label = "externally sourced controlled/testbed benchmark"
    elif route_b_pass:
        route = "B_PUBLIC_FLOW_GROUNDED_CONTROLLED_PAIRED_VIEW_SIMULATION"
        reference_pairs = route_b_pairs
        scientific_label = "public-flow-grounded controlled paired-view simulation"
    else:
        route = "FEASIBILITY_FAIL"
        reference_pairs = []
        scientific_label = "technical feasibility fail"
    write_jsonl_gz(out_dir / "reference_pairs.jsonl.gz", reference_pairs)
    schema["common_normalized_fields"] = ["scenario", "event_time", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "flow_start", "flow_end", "flow_uid"]
    schema["timezone_normalization"] = "Suricata nested ISO +0000 and NDS epoch milliseconds normalized to UTC epoch seconds"
    schema["flow_id_feasibility"] = "AIT-ADS Suricata has flow_id; AIT-NDS has no common flow_id, so reference identity uses unique exact tuple/time only"
    schema["attack_phase_linkage_separation"] = "labels.csv not loaded into linkage construction"
    atomic_json(out_dir / "schema_report.json", schema)
    feasibility = {
        "schema_version": 1,
        "operation_id": OPERATION_ID,
        "created_at": now(),
        "route": route,
        "scientific_label": scientific_label,
        "route_a_checks": route_a_checks,
        "route_a_pass": route_a_pass,
        "route_a_summary_by_scenario": direct_summary,
        "route_a_total_unique": total_unique,
        "route_a_total_ambiguous": total_ambiguous,
        "route_a_unique_share": unique_share,
        "route_b_checks": route_b_checks,
        "route_b_pass": route_b_pass,
        "route_b_summary_by_scenario": route_b_summary,
        "selected_reference_pairs": len(reference_pairs),
        "direct_reference_pairs_available": len(direct_reference_pairs),
        "reverse_direction_used_for_reference": False,
        "bulk_extraction_performed": False,
        "attack_phase_labels_used_for_identity": False,
        "wazuh_or_aminer_used_as_threat_input": False,
        "verified_suricata_eve_only": True,
    }
    atomic_json(out_dir / "feasibility_report.json", feasibility)
    peak_rss = max(peak_rss, process.memory_info().rss)
    completion = {
        "schema_version": 1,
        "operation_id": OPERATION_ID,
        "completed_at": now(),
        "status": "COMPLETED" if route != "FEASIBILITY_FAIL" else "FEASIBILITY_FAIL",
        "route": route,
        "reference_pairs": len(reference_pairs),
        "runtime_seconds": time.monotonic() - started,
        "peak_rss_bytes": peak_rss,
        "run_tree_bytes": tree_size(run_dir),
        "disk_free_bytes": shutil.disk_usage(run_dir).free,
    }
    atomic_json(run_dir / "checkpoints" / "linkage_preflight_complete.json", completion)
    heartbeat(run_dir, "schema_linkage_preflight", "completed", route=route, reference_pairs=len(reference_pairs), peak_rss=peak_rss)
    print(json.dumps({**completion, "route_a_checks": route_a_checks, "route_b_checks": route_b_checks}, indent=2, sort_keys=True))
    return 0 if route != "FEASIBILITY_FAIL" else 3


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        run_dir = Path(__file__).resolve().parents[1]
        failure = {"at": now(), "operation_id": OPERATION_ID, "phase": "schema_linkage_preflight", "status": "TECHNICAL_FAIL", "error_type": type(exc).__name__, "error": str(exc)}
        atomic_json(run_dir / "checkpoints" / "linkage_preflight_failure.json", failure)
        heartbeat(run_dir, "schema_linkage_preflight", "failed", error=str(exc))
        print(json.dumps(failure, indent=2), file=sys.stderr)
        raise
