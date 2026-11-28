"""Arm A2: ledger-file-independent membership recomputation from packet nonces (protocol A2.0-A2.4).

  derive   A2.0 precondition, feasibility step (reuse-gap pool, seed 20260901), full pass over the
           288 traffic-side captures and both pipelines' exported records; outputs frozen and hashed
           BEFORE any ledger-derived file is opened
  compare  after the freeze: categories (i)-(v) against the ledger-derived membership, label A2.4
Scope (A2.1, verbatim): a capture-based, ledger-file-independent re-derivation. It shares the capture
clock, the directed-tuple convention, the forward-direction rule, and the +/-2 ms interval rule with the
original derivation; it removes the dependence on the ledger file, not on those conventions.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import socket
import struct
import sys
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from pathlib import Path

import r1common as C

A2 = C.OUT / "a2"
NOTE = C.RUN / "step0" / "A2_implementation_note.md"
NONCE_RE = re.compile(rb"^(FW3THREAT2|FW3THREAT|FW3BENIGN)\|NONCE=([0-9A-F]{32})\|PAD=0000000000000000$")
INTERVAL_TOL = 0.002
CONTINUITY = 1.000
FEASIBILITY_POOL = (20260901, "reuse_gap")
SESSIONS_PER_POOL = 48


def read_pcap(path: Path) -> list[dict]:
    data = path.read_bytes()
    magic = struct.unpack("<I", data[:4])[0]
    assert magic == 0xA1B2C3D4, hex(magic)
    linktype = struct.unpack("<I", data[20:24])[0]
    assert linktype == 1, linktype
    off, idx, out = 24, 0, []
    while off < len(data):
        sec, usec, incl, _orig = struct.unpack("<IIII", data[off:off + 16])
        frame = data[off + 16: off + 16 + incl]
        off += 16 + incl
        idx += 1
        assert struct.unpack("!H", frame[12:14])[0] == 0x0800
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        l4 = ip[ihl:]
        if proto == 6:
            sport, dport = struct.unpack("!HH", l4[:4])
            payload = l4[(l4[12] >> 4) * 4:]
            pname = "TCP"
        elif proto == 17:
            sport, dport = struct.unpack("!HH", l4[:4])
            payload = l4[8:]
            pname = "UDP"
        else:
            raise AssertionError(proto)
        m = NONCE_RE.match(payload)
        out.append({"index": idx, "t": sec + usec / 1_000_000, "key": (src, sport, dst, dport, pname),
                    "payload_len": len(payload), "nonce": m.group(2).decode("ascii") if m else None})
    return out


def undirected(key: tuple) -> tuple:
    return min(key, C.reverse_tuple(key))


def classify_packets(packets: list[dict]) -> None:
    """decoded / inferred / unresolved per A2.2 (1,000 ms continuity window; inferred is not session evidence)."""
    decoded = defaultdict(list)
    for p in packets:
        if p["nonce"]:
            decoded[undirected(p["key"])].append((p["t"], p["nonce"]))
    for v in decoded.values():
        v.sort()
    for p in packets:
        if p["nonce"]:
            p["class"], p["inferred_nonce"] = "decoded", None
            continue
        if p["payload_len"] > 0:
            p["class"], p["inferred_nonce"] = "unresolved", None
            continue
        cands = decoded.get(undirected(p["key"]), [])
        times = [t for t, _ in cands]
        lo, hi = bisect_left(times, p["t"] - CONTINUITY), bisect_right(times, p["t"] + CONTINUITY)
        window = cands[lo:hi]
        if not window:
            p["class"], p["inferred_nonce"] = "unresolved", None
            continue
        if len({n for _, n in window}) > 1:
            p["class"], p["inferred_nonce"] = "unresolved", None
            continue
        p["class"], p["inferred_nonce"] = "inferred", window[0][1]


def stage_derive() -> None:
    assert NOTE.is_file(), "A2.0 implementation note missing: A2 does not run (kill rule 6)"
    note_sha = C.sha256_file(NOTE)
    jobs = C.read_json(C.CORPUS / "inputs" / "jobs.json")
    by_seed_arm = {(int(j["seed"]), j["arm"]): j for j in jobs}
    # ---- feasibility (A2.2): reuse-gap pool of seed 20260901, chosen from public design knowledge
    fj = by_seed_arm[FEASIBILITY_POOL]
    fpk = read_pcap(C.CORPUS / fj["traffic_pcap"])
    pool = C.load_pool(fj["pool_id"])
    rec_keys = {C.A.tuple_key(r) for pl in C.PIPELINES for r in pool["traffic"][pl]}
    payload_fwd = [p for p in fpk if p["payload_len"] > 0 and p["key"] in rec_keys]
    all_decode = all(p["nonce"] for p in payload_fwd)
    distinct = len({p["nonce"] for p in fpk if p["nonce"]})
    if not all_decode or distinct < SESSIONS_PER_POOL:
        verdict = "infeasible"
    elif distinct > SESSIONS_PER_POOL:
        verdict = "infeasible (more nonces than sessions; A2.0 (b) states one nonce per session)"
    else:
        verdict = "feasible"
    feas = {"pool": {"seed": FEASIBILITY_POOL[0], "arm": FEASIBILITY_POOL[1], "pool_id": fj["pool_id"]}, "packets": len(fpk),
            "payload_bearing_forward_packets": len(payload_fwd), "all_decode": all_decode, "distinct_decoded_nonces": distinct,
            "expected_sessions": SESSIONS_PER_POOL, "verdict": verdict}
    C.write_json_atomic(A2 / "feasibility.json", feas)
    if verdict != "feasible":
        C.write_json_atomic(A2 / "label.json", {"label": "infeasible", "feasibility": feas})
        print(json.dumps(feas))
        return
    # ---- full pass
    record_rows, packet_rows = [], []
    for j in sorted(jobs, key=lambda j: (int(j["seed"]), j["arm"])):
        pool = C.load_pool(j["pool_id"])
        pk = read_pcap(C.CORPUS / j["traffic_pcap"])
        classify_packets(pk)
        by_key = defaultdict(list)
        for p in pk:
            by_key[p["key"]].append(p)
        for v in by_key.values():
            v.sort(key=lambda p: p["t"])
        for pipeline in C.PIPELINES:
            assign = Counter()
            for r in pool["traffic"][pipeline]:
                k = C.A.tuple_key(r)
                a, b = float(r["start_epoch"]), float(r["end_epoch"])
                plist = [p for p in by_key.get(k, []) if a - INTERVAL_TOL <= p["t"] <= b + INTERVAL_TOL]
                for p in plist:
                    assign[p["index"]] += 1
                cls = Counter(p["class"] for p in plist)
                t_prime = sorted({p["nonce"] for p in plist if p["class"] == "decoded"})
                record_rows.append({"pool_id": j["pool_id"], "seed": int(j["seed"]), "arm": j["arm"], "pipeline": pipeline,
                                    "traffic_id": r["traffic_id"], "key": list(k), "start_epoch": a, "end_epoch": b,
                                    "capture_forward_packets": len(plist), "decoded": cls["decoded"], "inferred": cls["inferred"],
                                    "unresolved": cls["unresolved"], "t_prime": t_prime,
                                    "packet_indices": [p["index"] for p in plist],
                                    "inferred_nonces": sorted({p["inferred_nonce"] for p in plist if p["class"] == "inferred"})})
            for p in pk:
                packet_rows.append({"pool_id": j["pool_id"], "pipeline": pipeline, "packet_index": p["index"], "records_containing": assign[p["index"]],
                                    "class": p["class"]})
    hashes = {
        "records": C.write_json_atomic(A2 / "derived_records.json", record_rows),
        "packets": C.write_json_atomic(A2 / "derived_packets.json", packet_rows),
    }
    C.write_json_atomic(A2 / "freeze.json", {"protocol_item": "A2.2 freezing: derivation outputs hashed before the ledger-derived membership is opened",
                                            "a2_note_sha256": note_sha, "outputs_sha256": hashes, "frozen_at": C.now_iso(),
                                            "records": len(record_rows), "packet_assignments": len(packet_rows)})
    print(json.dumps({"feasibility": verdict, "record_count": len(record_rows), "packet_rows": len(packet_rows),
                      "records_sha256": hashes["records"], "packets_sha256": hashes["packets"]}))


def stage_compare() -> None:
    import r1_truth as T
    # the ledger-derived membership covers confirmatory pools: opened only after every A1 decision file is hashed (0.4)
    if not T._confirmatory_unlocked():
        raise SystemExit("A2 compare runs after out/a1/decision_hashes.json (protocol 0.4)")
    fz = C.read_json(A2 / "freeze.json")
    for name, digest in fz["outputs_sha256"].items():
        path = A2 / ("derived_records.json" if name == "records" else "derived_packets.json")
        assert C.sha256_file(path) == digest, f"derived output changed after freeze: {name}"
    records = C.read_json(A2 / "derived_records.json")
    packets = C.read_json(A2 / "derived_packets.json")
    truth = {(r["pool_id"], r["pipeline"], r["traffic_id"]): r for r in C.read_json(T.TRUTH / "traffic_truth.json")}  # after the freeze
    jobs = {str(j["pool_id"]): j for j in C.read_json(C.CORPUS / "inputs" / "jobs.json")}
    # exporter counters (EV-6): each stage's own record file, matched by exact tuple and start/end values
    exporter = {}
    for pid, j in jobs.items():
        for pipeline, folder in (("F1", "f1"), ("F2", "f2")):
            rows = C.A.parse_psv(C.RUN / "in" / "r3run" / "raw" / str(j["seed"]) / j["arm"] / folder / "nfdump_private.psv")
            idx = defaultdict(list)
            for r in rows:
                idx[(C.A.tuple_key(r), r["start_epoch"], r["end_epoch"])].append(r["packets"])
            exporter[(pid, pipeline)] = idx
    cat_i, cat_ii, cat_iv = Counter(), Counter(), Counter()
    by_arm = defaultdict(Counter)
    disagreements = []
    mixed_tprime = mixed_frozen = 0
    unmatched_exporter = 0
    for r in records:
        t = set(truth[(r["pool_id"], r["pipeline"], r["traffic_id"])]["_truth_nonces"])
        tp = set(r["t_prime"])
        if tp == t:
            c = "equal"
        elif tp < t:
            c = "t_prime_strictly_contained"
        elif tp > t:
            c = "t_prime_strictly_contains"
        elif tp & t:
            c = "partial_intersection"
        else:
            c = "disjoint"
        cat_i[c] += 1
        by_arm[(r["arm"], r["pipeline"])][c] += 1
        card = "equal" if len(tp) == len(t) else ("t_prime_larger" if len(tp) > len(t) else "t_prime_smaller")
        cat_ii[card] += 1
        mixed_tprime += len(tp) > 1
        mixed_frozen += len(t) > 1
        if (len(tp) > 1) != (len(t) > 1):
            cat_ii["mixed_flag_differs"] += 1
        ex = exporter[(r["pool_id"], r["pipeline"])].get((tuple(r["key"]), r["start_epoch"], r["end_epoch"]))
        if not ex or len(ex) != 1:
            unmatched_exporter += 1
            civ = "exporter_record_not_uniquely_matched"
        else:
            civ = "equal" if r["capture_forward_packets"] == ex[0] else ("capture_greater" if r["capture_forward_packets"] > ex[0] else "capture_smaller")
        cat_iv[civ] += 1
        if c != "equal" or civ != "equal" or r["inferred"] or r["unresolved"]:
            if len(disagreements) < 50000:
                disagreements.append({"pool_id": r["pool_id"], "arm": r["arm"], "pipeline": r["pipeline"], "traffic_id": r["traffic_id"],
                                      "membership": c, "count_check": civ, "inferred": r["inferred"], "unresolved": r["unresolved"],
                                      "t_size": len(t), "t_prime_size": len(tp)})
    per_packet = Counter((p["pipeline"], "0" if p["records_containing"] == 0 else ("1" if p["records_containing"] == 1 else ">=2")) for p in packets)
    pkt_class = Counter((p["pipeline"], p["class"]) for p in packets)
    n_packets_per_pipeline = {pl: sum(v for (q, _), v in per_packet.items() if q == pl) for pl in C.PIPELINES}
    total_inferred = sum(r["inferred"] for r in records)
    total_unresolved = sum(r["unresolved"] for r in records)
    full = (cat_i["equal"] == len(records) and all(per_packet[(pl, "1")] == n_packets_per_pipeline[pl] for pl in C.PIPELINES)
            and cat_iv["equal"] == len(records) and total_inferred == 0 and total_unresolved == 0)
    label = "full agreement" if full else "partial"
    out = {"label": label, "scope_sentence": __doc__.split("Scope (A2.1, verbatim): ")[1].strip(),
           "records": len(records), "i_membership": dict(cat_i), "ii_cardinality": dict(cat_ii),
           "ii_mixed_records_t_prime": mixed_tprime, "ii_mixed_records_frozen": mixed_frozen,
           "iii_packets_per_pipeline": {f"{k[0]}|{k[1]}": v for k, v in sorted(per_packet.items())}, "packets_per_pipeline": n_packets_per_pipeline,
           "iv_capture_vs_exporter_counter": dict(cat_iv), "iv_exporter_records_not_uniquely_matched": unmatched_exporter,
           "v_packet_classes": {f"{k[0]}|{k[1]}": v for k, v in sorted(pkt_class.items())},
           "v_record_inferred_total": total_inferred, "v_record_unresolved_total": total_unresolved,
           "by_arm_pipeline_membership": {f"{k[0]}|{k[1]}": dict(v) for k, v in sorted(by_arm.items())},
           "role_unresolved_pools": 0, "freeze_sha256": C.sha256_file(A2 / "freeze.json"), "written_at": C.now_iso()}
    C.write_json_atomic(A2 / "label.json", out)
    C.write_csv_atomic(A2 / "disagreements.csv", disagreements, ["pool_id", "arm", "pipeline", "traffic_id", "membership", "count_check", "inferred", "unresolved", "t_size", "t_prime_size"])
    print(json.dumps({k: out[k] for k in ("label", "records", "i_membership", "iv_capture_vs_exporter_counter", "ii_mixed_records_t_prime", "ii_mixed_records_frozen", "packets_per_pipeline")}, indent=1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["derive", "compare"])
    args = ap.parse_args(argv)
    stage_derive() if args.stage == "derive" else stage_compare()
    return 0


if __name__ == "__main__":
    sys.exit(main())
