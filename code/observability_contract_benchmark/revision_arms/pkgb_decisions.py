"""Decisions, witness rules and exact truth labels of the package B protocol (MC-20261115-R1-PACKAGE-B, locked
v10: 0.7, 2.6, 2.7, 3.6, 6.6). Used by the E1 run controller and by the secondary analysis of E2.




Two arithmetic regimes, kept apart as 0.7 requires:
- FROZEN ENGINE: the unchanged functions `parse_psv`, `parse_eve`, `assign_ids`, `write_csv` and `outcome` of the
  frozen analyzer (sha256 F8B80421..., asserted, imported by path). They are called exactly as 2.7 fixes: every record
  gets an EMPTY truth-nonce set and every event an EMPTY nonce, so a decision is computed from public inputs only and
  only its canonical class is kept. `reconcile_records` and `match_alert_truth` are never called.
- EXACT: everything this module decides itself (format checks, selected-record resolution, witness thresholds,
  decision comparison, membership and truth labels) uses the emitted decimal text and integer arithmetic: exporter
  times as integer milliseconds, capture times as integer microseconds from the pcap record header. No float is
  compared anywhere in this half.
Truth files are read only through the caller's gate (S9); this module itself opens no private file.
"""

from __future__ import annotations

import csv
import importlib.util
import re
import struct
import sys
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Sequence

import pkgb_compare as pc

ANALYZER_SHA256 = "F8B80421E22D2FD4AE4F31D79945E1BF9B48A7F5DE29A245D65D12F05CDE120F"
ANALYZER_REL = "in/r3pkg/src/analyze_full_r3.py"
RULES = ("tuple_unique", "nearest_time", "declared_contract", "guarded_contract")
OUTCOMES = ("UNIQUE_CORRECT", "UNIQUE_MIXED", "UNIQUE_WRONG", "MULTIPLE_ABSTAIN", "EMPTY_UNRESOLVED", "CONTRACT_ABSTAIN")
ACCEPTED = "accepted"
CANONICAL = {"UNIQUE_CORRECT": ACCEPTED, "UNIQUE_MIXED": ACCEPTED, "UNIQUE_WRONG": ACCEPTED,
             "MULTIPLE_ABSTAIN": "MULTIPLE_ABSTAIN", "EMPTY_UNRESOLVED": "EMPTY_UNRESOLVED",
             "CONTRACT_ABSTAIN": "CONTRACT_ABSTAIN"}
DECISION_CLASSES = (ACCEPTED, "EMPTY_UNRESOLVED", "MULTIPLE_ABSTAIN", "CONTRACT_ABSTAIN")
DECISION_FIELDS = ("seed", "arm", "traffic_pipeline", "threat_engine", "rule", "event_id", "decision_class",
                   "selected_traffic_id")
ENGINES, PIPELINES = ("T1", "T2"), ("F1", "F2")
WITNESS_RULES = ("duration_filter", "count_check")  # post hoc rules of the audit, thresholds fixed in 2.7
WITNESS_DURATION_MS = 320  # rejects when end - start >= 0.320 s; equality counts as rejection
WITNESS_COUNT = 10  # rejects when the raw forward packet counter is >= 10
MEMBERSHIP_MARGIN_US = 2000  # the paper's rule: a forward packet in [a_r - 2 ms, b_r + 2 ms]
THREAT_COMPARE_FIELDS = ("event_id", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "timestamp_epoch",
                         "community_id")  # 6.6; Suricata's per-process flow_id is excluded
_TIME_OK = re.compile(r"^[0-9]+\.[0-9]{3}$")
_TIME_SHORT = re.compile(r"^[0-9]+(\.[0-9]{0,2})?$")
_DIGITS = re.compile(r"^[0-9]+$")
_MODULE_NAME = "fw3_frozen_analyze_full_r3"


# ------------------------------------------------------------------------------------------------ frozen engine
def load_analyzer(frozen_run: Path) -> Any:
    """Import the frozen analyzer by path after asserting its SHA-256 (0.2, 2.7)."""
    path = Path(frozen_run) / ANALYZER_REL
    actual = pc.sha256_bytes(path.read_bytes())
    if actual != ANALYZER_SHA256:
        raise AssertionError(("frozen analyzer SHA-256 mismatch", str(path), actual))
    cached = sys.modules.get(_MODULE_NAME)
    if cached is not None and getattr(cached, "__file__", None) == str(path):
        return cached
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = module
    spec.loader.exec_module(module)
    if tuple(module.RULES) != RULES or tuple(module.OUTCOMES) != OUTCOMES:
        raise AssertionError("the frozen analyzer's vocabularies differ from 2.7")
    return module


def traffic_table(analyzer: Any, psv_path: Path, pool_id: str, pipeline: str) -> list[dict[str, Any]]:
    """Public traffic table of one pool and pipeline: frozen parse_psv and assign_ids with the frozen salt (analyzer
    lines 673-675). Each record carries an empty truth-nonce set, a value that holds no truth (2.7)."""
    records = [row | {"_truth_nonces": []} for row in analyzer.parse_psv(Path(psv_path))]
    return analyzer.assign_ids(records, "traffic", f"traffic-order:{pool_id}:{pipeline}")


def write_traffic_csv(analyzer: Any, path: Path, table: Sequence[dict[str, Any]]) -> None:
    public = [{key: row[key] for key in analyzer.TRAFFIC_FIELDS if key != "traffic_id"} | {"traffic_id": row["traffic_id"]}
              for row in table]
    analyzer.write_csv(Path(path), public, analyzer.TRAFFIC_FIELDS)  # the frozen writer, same header and text


def threat_table_from_eve(analyzer: Any, eve_path: Path, pool_id: str, engine: str) -> list[dict[str, Any]]:
    """Public threat table from today's engine output: frozen parse_eve and assign_ids with the frozen salt (line
    664), without match_alert_truth. Each event carries an empty nonce (2.7)."""
    alerts = [row | {"_session": {"nonce": ""}} for row in analyzer.parse_eve(Path(eve_path))]
    return analyzer.assign_ids(alerts, "event", f"event-order:{pool_id}:{engine}")


def write_threat_csv(analyzer: Any, path: Path, table: Sequence[dict[str, Any]]) -> None:
    public = [{key: row[key] for key in analyzer.THREAT_FIELDS if key != "event_id"} | {"event_id": row["event_id"]}
              for row in table]
    analyzer.write_csv(Path(path), public, analyzer.THREAT_FIELDS)


def read_csv(path: Path) -> list[dict[str, str]]:
    with Path(path).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def threat_table_from_csv(path: Path) -> list[dict[str, Any]]:
    """A frozen public threat table as events for `outcome()`: the fields it reads, typed as parse_eve types them.
    The timestamp text is the frozen float's shortest decimal, so float(text) returns the frozen value."""
    events = []
    for row in read_csv(path):
        events.append({"event_id": row["event_id"], "flow_id": row["flow_id"], "community_id": row["community_id"],
                       "src_ip": row["src_ip"], "src_port": int(row["src_port"]), "dest_ip": row["dest_ip"],
                       "dest_port": int(row["dest_port"]), "proto": row["proto"].upper(),
                       "timestamp_epoch": float(row["timestamp_epoch"]), "signature_id": int(row["signature_id"]),
                       "_session": {"nonce": ""}})
    return sorted(events, key=lambda event: event["event_id"])


def compare_threat_tables(today: Sequence[dict[str, str]], frozen: Sequence[dict[str, str]]) -> dict[str, Any]:
    """6.6: today's public threat table against the frozen one, field by field (event identifier, event tuple,
    timestamp, Community ID), row by row in event-identifier order, as text."""
    left = sorted(today, key=lambda row: row["event_id"])
    right = sorted(frozen, key=lambda row: row["event_id"])
    differences = []
    for index in range(max(len(left), len(right))):
        a = left[index] if index < len(left) else None
        b = right[index] if index < len(right) else None
        fields = list(THREAT_COMPARE_FIELDS) if a is None or b is None else [f for f in THREAT_COMPARE_FIELDS if a[f] != b[f]]
        if fields:
            differences.append({"row": index, "event_id_today": a and a["event_id"], "event_id_frozen": b and b["event_id"],
                                "fields": fields})
    return {"rows_today": len(left), "rows_frozen": len(right), "equal": not differences, "differences": differences,
            "fields_compared": list(THREAT_COMPARE_FIELDS)}


def decide_pool(analyzer: Any, seed: int, arm: str, events: dict[str, Sequence[dict[str, Any]]],
                records: dict[str, Sequence[dict[str, Any]]], contract: dict[str, Any]) -> list[dict[str, Any]]:
    """The four rules on one pool's public inputs, in the frozen loop order (analyzer lines 680-686). Only the
    canonical decision class and the selected identifier are kept; the label returned by `outcome()` is discarded
    because it was computed against empty truth and is not a truth label."""
    rows: list[dict[str, Any]] = []
    for engine in (name for name in ENGINES if name in events):
        for pipeline in (name for name in PIPELINES if name in records):  # a pipeline without output yields no row
            for event in events[engine]:
                for rule in analyzer.RULES:
                    label, selected = analyzer.outcome(event, list(records[pipeline]), contract, rule)
                    if label not in OUTCOMES:
                        raise AssertionError(label)
                    decision_class = CANONICAL[label]
                    if (decision_class == ACCEPTED) != bool(selected):
                        raise AssertionError(("class and identifier disagree", label, selected))
                    rows.append({"seed": int(seed), "arm": arm, "traffic_pipeline": pipeline, "threat_engine": engine,
                                 "rule": rule, "event_id": event["event_id"], "decision_class": decision_class,
                                 "selected_traffic_id": selected})
    return rows


def decision_defects(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """2.7: a row whose class lies outside the vocabulary, or whose selected identifier is empty for `accepted` or
    not empty for an abstention, or whose fields are not exactly the eight, is a structural input defect."""
    defects = []
    for index, row in enumerate(rows):
        reason = None
        if tuple(sorted(row)) != tuple(sorted(DECISION_FIELDS)):
            reason = "fields are not exactly the eight of 2.7"
        elif row["decision_class"] not in DECISION_CLASSES:
            reason = "class outside the vocabulary"
        elif (row["decision_class"] == ACCEPTED) != bool(row["selected_traffic_id"]):
            reason = "contradictory identifier"
        elif row["rule"] not in RULES:
            reason = "rule outside the vocabulary"
        if reason:
            defects.append({"row": index, "reason": reason})
    return defects


# ---------------------------------------------------------------------------------------------- exact arithmetic
def time_format(text: str) -> str:
    """0.7, format before precision: `ok` for decimal seconds with exactly three digits after the point,
    `unavailable precision` for fewer or none, `unexpected format` for anything else."""
    stripped = text.strip()
    if _TIME_OK.match(stripped):
        return "ok"
    return "unavailable precision" if _TIME_SHORT.match(stripped) else "unexpected format"


def milliseconds(text: str) -> int:
    """An exporter time in the frozen format as integer milliseconds, exactly (0.7)."""
    stripped = text.strip()
    if not _TIME_OK.match(stripped):
        raise ValueError(f"time text is not in the frozen format: {text!r}")
    whole, fraction = stripped.split(".")
    return int(whole) * 1000 + int(fraction)


def resolve_selected(table: dict[str, dict[str, str]], psv_rows: Sequence[str], traffic_id: str) -> dict[str, Any]:
    """2.7: the exporter-output row to which the public traffic table row of an identifier resolves: equal
    five-tuple under the analyzer's normalization, and start and end equal as exact decimals. Exactly one such row,
    otherwise unresolved."""
    entry = table.get(traffic_id)
    if entry is None:
        return {"resolved": False, "reason": "identifier not in the public traffic table"}
    key = (entry["src_ip"], int(entry["src_port"]), entry["dest_ip"], int(entry["dest_port"]), entry["proto"].upper())
    try:
        start, end = Decimal(entry["start_epoch"]), Decimal(entry["end_epoch"])
    except ArithmeticError:
        return {"resolved": False, "reason": "table time is not a decimal"}
    matches = []
    for row in psv_rows:
        parts = pc.split_fields(row)
        if time_format(parts[0]) != "ok" or time_format(parts[1]) != "ok":
            continue
        if pc.normalized_key(row) == key and Decimal(parts[0].strip()) == start and Decimal(parts[1].strip()) == end:
            matches.append(row)
    if len(matches) != 1:
        return {"resolved": False, "reason": f"{len(matches)} exporter rows match the table row"}
    parts = pc.split_fields(matches[0])
    return {"resolved": True, "row": matches[0], "identity": [parts[2], parts[3], parts[4], parts[5], parts[6], parts[0], parts[1]],
            "start_ms": milliseconds(parts[0]), "end_ms": milliseconds(parts[1]), "ipkt_text": parts[7]}


def witness_decisions(declared: dict[str, Any], resolution: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """The two post hoc witness rules on the declared contract's selected record (2.7). Without a selected record a
    rule is `not_applicable` and carries the declared contract's decision class."""
    out: dict[str, dict[str, Any]] = {}
    if declared["decision_class"] != ACCEPTED:
        for rule in WITNESS_RULES:
            out[rule] = {"witness_class": "not_applicable", "carried_class": declared["decision_class"], "post_hoc": True}
        return out
    if not resolution or not resolution.get("resolved"):
        for rule in WITNESS_RULES:
            out[rule] = {"witness_class": None, "defect": "declared-contract selected record unresolved", "post_hoc": True}
        return out
    duration = resolution["end_ms"] - resolution["start_ms"]
    out["duration_filter"] = {"witness_class": "rejected" if duration >= WITNESS_DURATION_MS else ACCEPTED,
                              "duration_ms": duration, "threshold_ms": WITNESS_DURATION_MS, "post_hoc": True}
    counter = resolution["ipkt_text"].strip()
    if _DIGITS.match(counter):
        out["count_check"] = {"witness_class": "rejected" if int(counter) >= WITNESS_COUNT else ACCEPTED,
                              "forward_packets": int(counter), "threshold": WITNESS_COUNT, "post_hoc": True}
    else:
        out["count_check"] = {"witness_class": None, "defect": "packet counter is not decimal digits", "post_hoc": True}
    return out


def unit_key(row: dict[str, Any]) -> tuple[int, str, str, str, str]:
    return (int(row["seed"]), row["traffic_pipeline"], row["threat_engine"], row["rule"], row["event_id"])


def compare_decisions(variant_rows: Sequence[dict[str, Any]], frozen_rows: Sequence[dict[str, Any]],
                      resolve_variant: Any, resolve_frozen: Any) -> dict[str, Any]:
    """2.7 decision comparison of the four rules. `resolve_*` map a decision row to its resolution (see
    resolve_selected). Units failing the population check are structural input defects and enter no equality count;
    abstentions are decisions and stay in every denominator."""
    by_variant: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    by_frozen: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in variant_rows:
        by_variant[unit_key(row)].append(row)
    for row in frozen_rows:
        by_frozen[unit_key(row)].append(row)
    units, defects = [], []
    for key in sorted(set(by_variant) | set(by_frozen)):
        left, right = by_variant.get(key, []), by_frozen.get(key, [])
        base = {"seed": key[0], "traffic_pipeline": key[1], "threat_engine": key[2], "rule": key[3], "event_id": key[4]}
        if len(left) != 1 or len(right) != 1:
            defects.append(base | {"reason": f"unit occurs {len(left)} time(s) in the variant and {len(right)} in the frozen rows"})
            continue
        a, b = left[0], right[0]
        if a["decision_class"] not in DECISION_CLASSES or b["decision_class"] not in DECISION_CLASSES:
            defects.append(base | {"reason": "class outside the vocabulary"})
            continue
        record = base | {"variant_class": a["decision_class"], "frozen_class": b["decision_class"]}
        if a["decision_class"] == ACCEPTED or b["decision_class"] == ACCEPTED:
            ra = resolve_variant(a) if a["decision_class"] == ACCEPTED else None
            rb = resolve_frozen(b) if b["decision_class"] == ACCEPTED else None
            if (ra is not None and not ra["resolved"]) or (rb is not None and not rb["resolved"]):
                defects.append(base | {"reason": "unresolved selected record",
                                       "variant": ra and ra.get("reason"), "frozen": rb and rb.get("reason")})
                continue
            record["variant_identity"] = ra["identity"] if ra else None
            record["frozen_identity"] = rb["identity"] if rb else None
        record["equal"] = (a["decision_class"] == b["decision_class"]
                           and record.get("variant_identity") == record.get("frozen_identity"))
        units.append(record)
    return {"units": units, "defects": defects, "units_equal": sum(u["equal"] for u in units),
            "units_differing": sum(not u["equal"] for u in units)}


# ------------------------------------------------------------------------------------------- exact membership
def pcap_times_us(pcap_bytes: bytes, offsets: Iterable[int]) -> dict[int, int]:
    """Capture time of the record at each file offset, in integer microseconds, from the pcap record header (0.7)."""
    magic = pcap_bytes[:4]
    if magic == bytes.fromhex("d4c3b2a1"):
        endian = "<"
    elif magic == bytes.fromhex("a1b2c3d4"):
        endian = ">"
    else:
        raise ValueError("the capture is not a microsecond pcap file")
    times = {}
    for offset in offsets:
        seconds, micros, included, _original = struct.unpack_from(endian + "IIII", pcap_bytes, offset)
        if micros >= 1_000_000 or offset + 16 + included > len(pcap_bytes):
            raise ValueError(f"no pcap record header at offset {offset}")
        times[offset] = seconds * 1_000_000 + micros
    return times


def session_packets(ledger_rows: Sequence[dict[str, Any]], pcap_bytes: bytes) -> dict[str, list[int]]:
    """Forward-packet capture times (integer microseconds) per session of one pool's traffic surface. The ledger
    names each packet's file offset; the time itself is read from the capture, never from the ledger's float, which
    is only asserted to agree with it."""
    times = pcap_times_us(pcap_bytes, [int(row["pcap_file_offset"]) for row in ledger_rows])
    packets: dict[str, list[int]] = defaultdict(list)
    for row in ledger_rows:
        exact = times[int(row["pcap_file_offset"])]
        if abs(float(row["timestamp"]) * 1_000_000 - exact) > 1.0:
            raise ValueError(("ledger and capture disagree on a packet time", row["session_id"], row["packet_index"]))
        if row["direction"] == "forward":
            packets[row["session_id"]].append(exact)
    return packets


def session_key(flow: dict[str, Any]) -> tuple[str, int, str, int, str]:
    return (flow["src_ip"], int(flow["src_port"]), flow["dest_ip"], int(flow["dest_port"]), str(flow["proto"]).upper())


def membership(resolution: dict[str, Any], sessions: Sequence[dict[str, Any]], packets: dict[str, list[int]]) -> list[str]:
    """T(r) of the paper's rule (main.tex line 201) in exact arithmetic: the nonces of the sessions whose
    post-translation tuple equals the record's key and that have at least one forward packet in
    [a_r - 2 ms, b_r + 2 ms], both ends included."""
    key = pc.normalized_key(resolution["row"])
    low = resolution["start_ms"] * 1000 - MEMBERSHIP_MARGIN_US
    high = resolution["end_ms"] * 1000 + MEMBERSHIP_MARGIN_US
    members = {session["nonce"] for session in sessions
               if session["key"] == key and any(low <= moment <= high for moment in packets.get(session["session_id"], []))}
    return sorted(members)


def exact_label(decision_class: str, members: Sequence[str] | None, intended_nonce: str) -> str | None:
    """The truth label of an acceptance, as the paper's outcome classes define it; an abstention has none."""
    if decision_class != ACCEPTED:
        return None
    if list(members) == [intended_nonce]:
        return "UNIQUE_CORRECT"
    return "UNIQUE_MIXED" if intended_nonce in members else "UNIQUE_WRONG"


def label_table(rows: Sequence[dict[str, Any]], resolve: Any, sessions: Sequence[dict[str, Any]],
                packets: dict[str, list[int]], intended: dict[tuple[str, str], str], variant: str,
                history: dict[tuple, str] | None = None) -> dict[str, Any]:
    """One derived exact-label table (2.7, 3.6). `intended` maps (engine, event_id) to the intended session's
    nonce. `history`, for frozen decisions only, carries the frozen-engine label of the same unit, reported beside
    the exact one and named with its arithmetic."""
    table, defects = [], []
    for row in rows:
        entry = {name: row[name] for name in DECISION_FIELDS}
        nonce = intended.get((row["threat_engine"], row["event_id"]))
        if nonce is None:
            defects.append({"unit": list(unit_key(row)), "reason": "no intended session for the event"})
            continue
        members = None
        if row["decision_class"] == ACCEPTED:
            resolution = resolve(row)
            if not resolution["resolved"]:
                defects.append({"unit": list(unit_key(row)), "reason": "unresolved selected record"})
                continue
            members = membership(resolution, sessions, packets)
        entry["exact_label"] = exact_label(row["decision_class"], members, nonce)
        entry["member_sessions"] = None if members is None else len(members)
        entry["label_arithmetic"] = "exact"
        if history is not None:
            entry["frozen_engine_label"] = history.get(unit_key(row))
            entry["frozen_engine_label_arithmetic"] = "frozen-engine"
        table.append(entry)
    counts = Counter((row["rule"], row["exact_label"] or row["decision_class"]) for row in table)
    return {"variant": variant, "label_arithmetic": "exact", "membership_rule": "post-translation tuple equal to the "
            "record key and at least one forward packet in [start - 2 ms, end + 2 ms], integer arithmetic",
            "rows": table, "defects": defects,
            "counts": [{"rule": rule, "label_or_class": label, "n": n} for (rule, label), n in sorted(counts.items())]}
