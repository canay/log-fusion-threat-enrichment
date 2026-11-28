"""Step-0 public field inventory (protocol 0.10) for MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3.

Reads, for every pool, the column names and value domains of the public traffic
tables (F1, F2), the public threat tables (T1, T2) and the contract document,
answers Q1-Q9 mechanically, and derives the branch each referencing protocol
item must take. No private file is read. Q9 reads only the archive layout and
the harness job list (capture file names), never packet content.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

RUN = Path(sys.argv[1]).resolve()
PUBLIC = RUN / "in" / "r3analysis" / "public_inputs"
CORPUS = RUN / "in" / "corpus"
OUT = RUN / "step0" / "public_field_inventory.json"

# Column-name rules, fixed before reading: a question is answered "yes" for a
# pipeline only if a column whose name matches the rule exists in EVERY pool's
# table of that pipeline and carries at least one non-empty value.
RULES = {
    "Q1_packet_count": re.compile(r"(^|_)(pkts?|packets?|packet_count|in_pkts|out_pkts)($|_)", re.I),
    "Q2_byte_count": re.compile(r"(^|_)(byt|bytes?|octets?|in_bytes|out_bytes|ibyt|obyt)($|_)", re.I),
    "Q3_tcp_flag_mask": re.compile(r"flag", re.I),
    "Q4_connection_start_count_or_flag_sequence": re.compile(r"(syn|conn_start|connection_start|flag_seq|packet_flags)", re.I),
    "Q5_flow_end_reason": re.compile(r"(end_?reason|flowendreason|ie_?136)", re.I),
}
CONTRACT_RULES = {
    "Q6_declared_timeouts": re.compile(r"(timeout|active|inactive|maxlife|lifetime)", re.I),
    "Q7_declared_mtu": re.compile(r"(mtu|max_packet|maximum_packet|snaplen)", re.I),
}
BLACKLIST = ("nonce", "session", "truth", "membership", "mixed", "hidden", "arm", "hazard", "stratum")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def walk_keys(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{prefix}{k}", v
            yield from walk_keys(v, f"{prefix}{k}.")
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_keys(item, f"{prefix}[].")


def main() -> int:
    pools = sorted(p for p in PUBLIC.iterdir() if p.is_dir())
    assert len(pools) == 144, len(pools)
    tables = {"traffic_F1": "F1", "traffic_F2": "F2", "threat_T1": "T1", "threat_T2": "T2"}
    columns = defaultdict(Counter)
    nonempty = defaultdict(Counter)
    proto_values = defaultdict(Counter)
    row_counts = defaultdict(list)
    contract_keys = Counter()
    contract_scalar = defaultdict(Counter)
    file_hashes = {}
    for pool in pools:
        for stem in tables:
            path = pool / f"{stem}.csv"
            file_hashes[f"{pool.name}/{stem}.csv"] = sha(path)
            with path.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                cols = tuple(reader.fieldnames or ())
                columns[stem][cols] += 1
                n = 0
                for row in reader:
                    n += 1
                    for c in cols:
                        if (row.get(c) or "").strip():
                            nonempty[stem][c] += 1
                    proto_values[stem][row.get("proto", "")] += 1
                row_counts[stem].append(n)
        cpath = pool / "contract.json"
        file_hashes[f"{pool.name}/contract.json"] = sha(cpath)
        contract = json.loads(cpath.read_text(encoding="utf-8"))
        for key, value in walk_keys(contract):
            contract_keys[key] += 1
            if not isinstance(value, (dict, list)) and not key.endswith(("_ip", "_port", "valid_from", "valid_to", "interval_id", "map_id", "pool_id", "file_window_start", "file_window_end", "complete_through")):
                contract_scalar[key][str(value)] += 1

    def table_answer(stem: str, rule: re.Pattern) -> dict:
        schemas = list(columns[stem])
        matched_per_schema = [[c for c in cols if rule.search(c)] for cols in schemas]
        every_pool = len(schemas) == 1 and bool(matched_per_schema[0]) and sum(columns[stem].values()) == 144
        nonempty_ok = every_pool and all(nonempty[stem][c] > 0 for c in matched_per_schema[0])
        return {"answer": "yes" if nonempty_ok else "no", "matched_columns": sorted({c for m in matched_per_schema for c in m})}

    answers = {}
    for q, rule in RULES.items():
        answers[q] = {pl: table_answer(stem, rule) for stem, pl in (("traffic_F1", "F1"), ("traffic_F2", "F2"))}
    for q, rule in CONTRACT_RULES.items():
        matched = sorted(k for k in contract_keys if rule.search(k.split(".")[-1]))
        answers[q] = {"answer": "yes" if matched else "no", "matched_contract_keys": matched}
    q8 = {}
    for stem, eng in (("threat_T1", "T1"), ("threat_T2", "T2")):
        cols = list(columns[stem])
        has = len(cols) == 1 and "community_id" in cols[0]
        rows = sum(row_counts[stem])
        q8[eng] = {"answer": "yes" if has and nonempty[stem]["community_id"] == rows else ("partial" if has else "no"),
                   "rows": rows, "nonempty_community_id": nonempty[stem]["community_id"]}
    answers["Q8_threat_community_id"] = q8
    jobs = json.loads((CORPUS / "inputs" / "jobs.json").read_text(encoding="utf-8"))
    roles_ok = all(str(j.get("threat_pcap", "")).endswith("/threat.pcap") and str(j.get("traffic_pcap", "")).endswith("/traffic.pcap")
                   and (CORPUS / j["threat_pcap"]).is_file() and (CORPUS / j["traffic_pcap"]).is_file() for j in jobs)
    answers["Q9_capture_roles_distinguishable"] = {
        "answer": "yes" if roles_ok and len(jobs) == 144 else "no",
        "basis": "archive layout inputs/pcap/<seed>/<arm>/{threat.pcap,traffic.pcap} and harness job fields threat_pcap / traffic_pcap (file names only; no packet content read)",
        "pools_with_both_roles": sum(1 for j in jobs if (CORPUS / j["threat_pcap"]).is_file() and (CORPUS / j["traffic_pcap"]).is_file()),
    }

    def yes(q, pl=None):
        a = answers[q] if pl is None else answers[q][pl]
        return a["answer"] == "yes"

    branches = {}
    for pl in ("F1", "F2"):
        q4 = yes("Q4_connection_start_count_or_flag_sequence", pl)
        signals = {
            "D1": q4,
            "D2": yes("Q1_packet_count", pl) and yes("Q6_declared_timeouts"),
            "D3": yes("Q5_flow_end_reason", pl) and yes("Q6_declared_timeouts"),
            "D4": yes("Q1_packet_count", pl) and yes("Q2_byte_count", pl),
        }
        branches[pl] = {
            "L3": "available (branch alpha or beta)" if q4 else "unavailable (branch gamma: Q4 no; the exporter-stage second-SYN termination of Spacek et al. is not emulated)",
            "D_signals_applicable": signals,
            "D": "available" if any(signals.values()) else "unavailable",
            "L1_fields": "five fields (gamma1-gamma5 computable from tuples, timestamps, intervals and declared NAT mappings)",
        }
    d_unavailable_both = all(branches[pl]["D"] == "unavailable" for pl in ("F1", "F2"))
    derived = {
        "per_pipeline": branches,
        "H2": "protocol_only (D unavailable in both pipelines; the frozen public surface carries none of the four candidate signals)" if d_unavailable_both else "evaluated",
        "L4_exported_hash_check": "run (Q8 yes): exported community_id compared with the recomputed hash of k(e); linking uses the recomputed hash of nu(e)" if all(v["answer"] == "yes" for v in q8.values()) else "skipped",
        "A2_capture_roles": "traffic-side capture used for records" if yes("Q9_capture_roles_distinguishable") else "role unresolved: both captures processed, full agreement precluded",
        "A1_6_family_at_step0": [c for c, ok in (("L1", True), ("L2", True), ("L3", not all("unavailable" in branches[p]["L3"] for p in ("F1", "F2"))), ("L4", True), ("L5", True)) if ok],
    }
    blacklist_hits = sorted({c for stem in tables for cols in columns[stem] for c in cols for b in BLACKLIST if b in c.lower()}
                            | {k for k in contract_keys for b in BLACKLIST if b in k.lower()})
    inventory = {
        "schema_version": 1,
        "change_id": "MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3",
        "protocol_item": "0.10",
        "protocol_sha256": "FB4B7DFB80E2EED4495346BA5E744ED3209EAFD5B3A0829CD891D8850AB2345C",
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "pools": len(pools),
        "tables": {stem: {"schemas": [{"columns": list(cols), "pools": n} for cols, n in columns[stem].items()],
                          "rows_total": sum(row_counts[stem]), "rows_min": min(row_counts[stem]), "rows_max": max(row_counts[stem]),
                          "proto_values": dict(proto_values[stem])} for stem in tables},
        "contract_keys": dict(sorted(contract_keys.items())),
        "contract_scalar_domains": {k: dict(v) for k, v in sorted(contract_scalar.items())},
        "answers": answers,
        "derived_branches": derived,
        "column_name_blacklist": list(BLACKLIST),
        "column_name_blacklist_hits_in_public_inputs": blacklist_hits,
        "public_input_file_count": len(file_hashes),
        "public_input_files_sha256": file_hashes,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(inventory, indent=2, sort_keys=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"answers": {k: (v["answer"] if "answer" in v else {kk: vv["answer"] for kk, vv in v.items()}) for k, v in answers.items()},
                      "derived": {k: v for k, v in derived.items() if k != "per_pipeline"},
                      "D": {pl: branches[pl]["D"] for pl in branches}, "L3": {pl: branches[pl]["L3"][:11] for pl in branches},
                      "blacklist_hits": blacklist_hits, "sha256": sha(OUT)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
