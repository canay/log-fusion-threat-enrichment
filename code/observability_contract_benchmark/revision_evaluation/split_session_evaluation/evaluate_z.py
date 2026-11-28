"""Independent exact-arithmetic evaluator. Input source is read as text, never run.

Phases: derive (public inputs and a pre-truth freeze), inspect-private (schema
inspection after that freeze), compute (Z), finalize (final immutable manifest).
All writes are constrained to this evaluation's directory. No network or imports
from input directories are used.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal
from fractions import Fraction
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
RUN = "<runs>/matched_coverage_comparison/"
CORPUS = RUN + "in/corpus/"
PSV_LIST = "<audit-records>/package_b_protocol/recount_inputs/psv.sha256"
SOURCE = RUN + "in/r3pkg/src/generate_full_r3.py"
CONFIG = RUN + "in/r3pkg/configs/full_r3_execution_relaunch2.json"
JOBS = CORPUS + "inputs/jobs.json"
CHECKS = CORPUS + "inputs/packet_checks.json"
LEDGER = CORPUS + "private/packet_ledger.json"
SESSIONS = CORPUS + "private/session_manifest.json"
PACKET_HASH = "70E4270EEE020F5DCEDE05C0AB6D98F7AB7BA2E4533C0DB2763E6773E1EAA84A"
EXPECTED = {
    SOURCE: "BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8",
    CONFIG: "912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0",
    JOBS: "50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D",
    CHECKS: "69B975CD263D3490EC5566D255753A018C93679AB84C327D21EB21F85C2EE0D5",
    PSV_LIST: "F48A885D93E1D4DC335A71C0D49DE43D8B8792BE4968215A6D525CAC3BE12241",
    LEDGER: "B8C209CA63E7A64DE22F856ADBD18728067F761F7ED872CD24C3361F097B91C5",
    SESSIONS: "87DDF2A5A79A5C701207D3AC7A771D8B8A0EBDD6764C12EC88CB76E2213876B8",
}
NOTE = "out/z/A2_implementation_note.md"
DERIVATION = "out/z/capture_derivation.json"
ITEMS = "out/z/Z_items.json"
SUMMARY = "out/z/RESULTS_SUMMARY.md"
MANIFEST = "RUN_MANIFEST.json"
CODE = "src/evaluate_z.py"
TOLERANCE = Fraction(2, 1000)


def sha(data):
    return hashlib.sha256(data).hexdigest().upper()


def rational(value):
    return f"{value.numerator}/{value.denominator}"


def json_read(data):
    return json.loads(data, parse_float=Decimal)


def own_path(relative):
    path = (HERE / relative).resolve()
    if not path.is_relative_to(HERE):
        raise ValueError("Write outside evaluation directory")
    return path


def write_text(relative, text):
    path = own_path(relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_json(relative, obj, pretty=False):
    write_text(relative, json.dumps(obj, ensure_ascii=True, sort_keys=True,
                                  indent=2 if pretty else None,
                                  separators=None if pretty else (",", ":")) + "\n")


def read_own(relative):
    return json_read(own_path(relative).read_bytes())


class Inputs:
    def __init__(self, prior=()):
        self.verified = {row["path"]: row for row in prior}
        self.failures = []

    def read(self, relative, expected=None):
        expected = (expected or EXPECTED[relative]).upper()
        path = ROOT / relative
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            self.failures.append({"path": relative, "reason": "missing", "expected_sha256": expected})
            self.abort()
        actual = sha(data)
        if actual != expected:
            self.failures.append({"path": relative, "reason": "hash differs", "expected_sha256": expected, "actual_sha256": actual})
            self.abort()
        self.verified[relative] = {"path": relative, "sha256": actual, "bytes": str(len(data)), "verified_before_use": True}
        return data

    def abort(self):
        write_json("out/z/input_integrity_failure.json", {"failures": self.failures}, True)
        raise RuntimeError("Input integrity failure; see output diagnostic")

    def rows(self):
        return [self.verified[k] for k in sorted(self.verified)]


def time_field(text, field):
    clean = text.strip()
    if re.fullmatch(r"[0-9]+\.[0-9]{3}", clean):
        exact = Fraction(Decimal(clean))
        assert (exact * 1000).denominator == 1
        return exact, None
    unavailable = bool(re.fullmatch(r"[0-9]+(?:\.[0-9]{1,2})?", clean))
    return None, {"field": field, "text": text,
                  "format_class": "unavailable precision" if unavailable else "unexpected format",
                  "reason": "unavailable precision" if unavailable else "structural defect"}


def reverse_key(key):
    return (key[2], key[3], key[0], key[1], key[4])


def key_from_dict(row):
    protocol = {"TCP": "6", "UDP": "17"}.get(str(row["proto"]), str(row["proto"]))
    return (row["src_ip"], str(row["src_port"]), row["dest_ip"], str(row["dest_port"]), protocol)


def parse_records(data, relative, pipeline):
    records = []
    for number, line in enumerate(data.decode("ascii").splitlines(), 1):
        fields = line.split("|")
        rid = f"{pipeline}:{number}"
        record = {"record_id": rid, "line_number": str(number), "input_path": relative,
                  "field_count": str(len(fields)), "issues": []}
        if len(fields) != 12:
            record.update(key=None, start=None, end=None)
            record["issues"].append({"field": "row", "reason": "structural defect", "detail": "field count is not 12", "text": line})
        else:
            clean = [x.strip() for x in fields]
            key = (clean[2], clean[4], clean[3], clean[5], clean[6])
            record["key"] = list(key)
            try:
                ipaddress.ip_address(key[0])
                ipaddress.ip_address(key[2])
                if not all(re.fullmatch(r"[0-9]+", x) for x in (key[1], key[3], key[4])):
                    raise ValueError("nondecimal port/protocol")
                if not (0 <= int(key[1]) <= 65535 and 0 <= int(key[3]) <= 65535 and int(key[4]) in (6, 17)):
                    raise ValueError("port/protocol outside supported capture format")
            except ValueError as error:
                record["issues"].append({"field": "key", "reason": "structural defect", "detail": str(error)})
            for field, raw in (("start", fields[0]), ("end", fields[1])):
                value, issue = time_field(raw, field)
                record[field + "_text"] = raw
                record[field] = None if value is None else rational(value)
                if issue:
                    record["issues"].append(issue)
        record["status"] = "unevaluable" if record["issues"] else "evaluable"
        records.append(record)
    return records


def parse_capture(data):
    if data[:4] == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif data[:4] == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError("Capture is not microsecond-resolution classic pcap")
    major, minor, _, _, _, link = struct.unpack_from(endian + "HHIIII", data, 4)
    if (major, minor, link) != (2, 4, 1):
        raise ValueError("Unexpected pcap version or link layer")
    offset = 24
    packets = []
    while offset < len(data):
        position = offset
        sec, usec, captured, original = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if usec >= 1000000 or captured != original or offset + captured > len(data):
            raise ValueError("Invalid or truncated pcap record")
        frame = data[offset:offset + captured]
        offset += captured
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            raise ValueError("Unexpected Ethernet type or truncated IPv4")
        ip = frame[14:]
        ihl = (ip[0] & 15) * 4
        total = struct.unpack_from("!H", ip, 2)[0]
        fragment = struct.unpack_from("!H", ip, 6)[0]
        protocol = ip[9]
        if ip[0] >> 4 != 4 or ihl < 20 or total > len(ip) or fragment & 0x3FFF:
            raise ValueError("Invalid, truncated, or fragmented IPv4")
        transport = ip[ihl:total]
        sport, dport = struct.unpack_from("!HH", transport)
        if protocol == 6:
            header = (transport[12] >> 4) * 4
            if header < 20 or header > len(transport):
                raise ValueError("Invalid TCP header")
            payload = transport[header:]
        elif protocol == 17:
            udp_len = struct.unpack_from("!H", transport, 4)[0]
            if udp_len != len(transport) or udp_len < 8:
                raise ValueError("Invalid UDP length")
            payload = transport[8:]
        else:
            raise ValueError("Unexpected transport protocol")
        key = [str(ipaddress.ip_address(ip[12:16])), str(sport),
               str(ipaddress.ip_address(ip[16:20])), str(dport), str(protocol)]
        nonce_match = re.fullmatch(rb"(?:FW3THREAT2|FW3THREAT|FW3BENIGN)\|NONCE=([0-9A-F]{32})\|PAD=0000000000000000", payload)
        nonce = nonce_match[1].decode("ascii") if nonce_match else None
        packets.append({"capture_index": str(len(packets) + 1), "pcap_file_offset": str(position),
                        "timestamp": rational(Fraction(sec) + Fraction(usec, 1000000)),
                        "key": key, "frame_sha256": sha(frame), "frame_length": str(len(frame)),
                        "ip_length": str(total), "payload_length": str(len(payload)),
                        "classification": "decoded" if nonce else "unresolved", "nonce": nonce,
                        "record_assignments": {"F1": [], "F2": []},
                        "unevaluable_record_candidates": {"F1": [], "F2": []}})
    if offset != len(data):
        raise ValueError("Capture trailing bytes")
    return packets


def classify_packets(packets):
    decoded = defaultdict(list)
    for packet in packets:
        if packet["classification"] == "decoded":
            decoded[tuple(packet["key"])].append(packet)
    for packet in packets:
        if packet["classification"] == "decoded":
            continue
        if packet["payload_length"] != "0":
            packet["classification_reason"] = "payload-bearing packet without well-formed nonce"
            continue
        key = tuple(packet["key"])
        time = Fraction(packet["timestamp"])
        candidates = [p for k in {key, reverse_key(key)} for p in decoded[k]
                      if abs(Fraction(p["timestamp"]) - time) <= 1]
        nonces = {p["nonce"] for p in candidates}
        if len(nonces) == 1:
            closest = min(candidates, key=lambda p: (abs(Fraction(p["timestamp"]) - time), int(p["capture_index"])))
            packet.update(classification="inferred", nonce=closest["nonce"],
                          inference_source_capture_index=closest["capture_index"])
        else:
            packet["classification_reason"] = "several different nonces within inclusive continuity window" if nonces else "no decoded packet within inclusive continuity window"


def associate_records(records, packets, pipeline):
    by_key = defaultdict(list)
    for packet in packets:
        by_key[tuple(packet["key"])].append(packet)
    for record in records:
        if record["issues"]:
            record.update(capture_packet_count="unevaluable", packet_indices=None,
                          decoded_count="unevaluable", inferred_count="unevaluable",
                          unresolved_count="unevaluable", decoded_nonces=None)
            candidates = packets if record["key"] is None else by_key[tuple(record["key"])]
            for packet in candidates:
                packet["unevaluable_record_candidates"][pipeline].append(record["record_id"])
            continue
        lo = Fraction(record["start"]) - TOLERANCE
        hi = Fraction(record["end"]) + TOLERANCE
        members = [p for p in by_key[tuple(record["key"])] if lo <= Fraction(p["timestamp"]) <= hi]
        counts = Counter(p["classification"] for p in members)
        record.update(packet_indices=[p["capture_index"] for p in members], capture_packet_count=str(len(members)),
                      decoded_count=str(counts["decoded"]), inferred_count=str(counts["inferred"]),
                      unresolved_count=str(counts["unresolved"]),
                      decoded_nonces=sorted({p["nonce"] for p in members if p["classification"] == "decoded"}))
        for packet in members:
            packet["record_assignments"][pipeline].append(record["record_id"])


def file_inventory():
    return [{"path": path.relative_to(HERE).as_posix(), "sha256": sha(path.read_bytes()), "bytes": str(path.stat().st_size)}
            for path in sorted(HERE.rglob("*")) if path.is_file()
            and path.relative_to(HERE).parts[0] in ("src", "out")]


def ensure_no_temporary_files():
    path = own_path("tmp")
    if path.exists():
        if any(path.iterdir()):
            raise RuntimeError("Temporary files must be deleted before manifest")
        path.rmdir()


def check_identity(name, left, right, scope=None):
    equal = str(left) == str(right)
    return {"identity": name, "scope": scope, "left": str(left), "right": str(right),
            "status": "passed" if equal else "failed", "failed": not equal,
            "reason": None if equal else "identity does not hold"}


def frozen_manifest():
    manifest = read_own(MANIFEST)
    if manifest["status"] == "frozen":
        raise RuntimeError("Outputs already frozen; no recomputation allowed")
    for row in manifest["pre_private_truth_freeze"]["files"]:
        if sha(own_path(row["path"]).read_bytes()) != row["sha256"]:
            raise RuntimeError("Pre-truth output hash changed")
    return manifest


def derive():
    if own_path(MANIFEST).exists():
        raise RuntimeError("A manifest already exists; do not replace the pre-truth freeze")
    inputs = Inputs()
    source = inputs.read(SOURCE).decode("utf-8")
    # The following note is independently written from the verified generator text.
    if 'marker + b"|NONCE=" + session.nonce.encode("ascii")' not in source:
        raise RuntimeError("Generator no longer supports the authored nonce description")
    note = f"""# A2 implementation note

(a) The transport payload has `MARKER|NONCE=<nonce>|PAD=0000000000000000`.
The nonce starts at zero-based payload byte 16 after `FW3THREAT` or
`FW3BENIGN`, or byte 17 after `FW3THREAT2` (UDP threat marker). Its length is
32 ASCII uppercase hexadecimal characters. The transport payload starts
after the Ethernet, IPv4 and TCP/UDP headers; offsets above are relative to
that payload. Source: `{SOURCE}`, `packet_template`, lines 137–138;
`build_sessions`, lines 358–359; `sha256_bytes`, lines 54–55.

(b) There is one nonce per generator session: the first 32 uppercase
hexadecimal SHA-256 characters of ASCII `nonce:<seed>:<arm>:<local>`.
It is self-contained per session, not a per-packet identifier. Source:
`build_sessions`, lines 355–359 and 491–495.

(c) Not every packet carries the nonce, and not every payload-bearing packet
does. The nonce is present in the marker TCP data packet or marker UDP
datagram. Payload-less TCP packets, later TCP burst payloads, and other UDP
payloads do not carry it. Capture cropping can remove the marker. Source:
`packet_template`, lines 144–157, 177–187, 205–219 and 261–268.
"""
    write_text(NOTE, note)
    note_hash = sha(own_path(NOTE).read_bytes())
    jobs = json_read(inputs.read(JOBS))
    config = json_read(inputs.read(CONFIG))
    checks = json_read(inputs.read(CHECKS))
    check_index = {}
    for row in checks:
        key = (row["seed"], row["arm"], row["surface"])
        if key in check_index:
            raise ValueError("Duplicate capture hash record")
        check_index[key] = row
    psv_hashes = {}
    for line in inputs.read(PSV_LIST).decode("ascii").splitlines():
        digest, relative = line.split(None, 1)
        if relative in psv_hashes:
            raise ValueError("Duplicate exporter path")
        psv_hashes[relative] = digest
    job_keys = [(j["seed"], j["arm"]) for j in jobs]
    if len(set(job_keys)) != len(job_keys):
        raise ValueError("Duplicate pool")
    ids = defaultdict(list)
    for seed, arm in job_keys:
        ids[sha(f"pool:{seed}:{arm}".encode("ascii"))[:20]].append((seed, arm))
    pool_join_issues = []
    for job in jobs:
        candidates = ids.get(job["pool_id"], [])
        if candidates != [(job["seed"], job["arm"])]:
            pool_join_issues.append({"seed": str(job["seed"]), "arm": job["arm"], "pool_id": job["pool_id"],
                                     "reason": "structural defect", "candidates": candidates})
    expected_psvs = {RUN + f"in/r3run/raw/{j['seed']}/{j['arm']}/{p}/nfdump_private.psv"
                     for j in jobs for p in ("f1", "f2")}
    if set(psv_hashes) != expected_psvs:
        raise ValueError("Exporter hash-list paths differ from job-derived allow-list")

    feasibility_job = next(j for j in jobs if j["seed"] == 20260901 and j["arm"] == "reuse_gap")
    ordered_jobs = [feasibility_job] + [j for j in jobs if j is not feasibility_job]
    pools = []
    identities = []
    feasibility = None
    for job in ordered_jobs:
        seed, arm = job["seed"], job["arm"]
        expected_capture = f"inputs/pcap/{seed}/{arm}/traffic.pcap"
        if job["traffic_pcap"] != expected_capture:
            raise ValueError("Job traffic role/path does not match allowed capture path")
        capture_path = CORPUS + expected_capture
        capture_check = check_index[(seed, arm, "traffic")]
        packets = parse_capture(inputs.read(capture_path, capture_check["pcap_sha256"]))
        classify_packets(packets)
        if job is feasibility_job:
            undecoded = [p["capture_index"] for p in packets if int(p["payload_length"]) > 0 and p["classification"] != "decoded"]
            nonces = {p["nonce"] for p in packets if p["classification"] == "decoded"}
            feasibility = {"seed": str(seed), "arm": arm, "status": "passed" if not undecoded and len(nonces) == 48 else "infeasible",
                           "payload_bearing_packets_not_decoded": undecoded, "distinct_decoded_nonces": str(len(nonces)),
                           "required_distinct_nonces": "48", "scope": "all payload-bearing packets of the traffic capture; stricter than forward-only prerequisite"}
            if feasibility["status"] != "passed":
                write_json("out/z/derivation_infeasible.json", feasibility, True)
                raise RuntimeError("Capture derivation prerequisite infeasible")
        pipeline_records = {}
        for pipeline in ("F1", "F2"):
            relative = RUN + f"in/r3run/raw/{seed}/{arm}/{pipeline.lower()}/nfdump_private.psv"
            records = parse_records(inputs.read(relative, psv_hashes[relative]), relative, pipeline)
            associate_records(records, packets, pipeline)
            pipeline_records[pipeline] = records
            scope = {"seed": str(seed), "arm": arm, "pipeline": pipeline}
            valid = [r for r in records if not r["issues"]]
            identities.append(check_identity("record format classes partition all exporter lines", len(valid) + sum(bool(r["issues"]) for r in records), len(records), scope))
            identities.append(check_identity("decoded + inferred + unresolved equals assigned capture packets, for every evaluable record",
                                             sum(int(r["decoded_count"]) + int(r["inferred_count"]) + int(r["unresolved_count"]) for r in valid),
                                             sum(int(r["capture_packet_count"]) for r in valid), scope))
            identities.append(check_identity("record-to-packet and packet-to-record incidence totals agree",
                                             sum(len(r["packet_indices"]) for r in valid),
                                             sum(len(p["record_assignments"][pipeline]) for p in packets), scope))
            for record in valid:
                assert sum(int(record[c + "_count"]) for c in ("decoded", "inferred", "unresolved")) == len(record["packet_indices"])
                assert all(record["record_id"] in packets[int(i) - 1]["record_assignments"][pipeline] for i in record["packet_indices"])
        identities.append(check_identity("capture packet headers equal generator packet-check count", len(packets), capture_check["packet_count"], {"seed": str(seed), "arm": arm}))
        pools.append({"seed": str(seed), "arm": arm, "pool_id": job["pool_id"], "capture_path": capture_path,
                      "packets": packets, "records": pipeline_records})
    identities.append(check_identity("job pools equal configured pool population", len(pools), config["expected_pools"]))
    identities.append(check_identity("exporter inputs cover both pipelines of every pool", len(expected_psvs), 2 * len(pools)))
    derivation = {"purpose": "Mandatory pre-private-truth derivation supporting Z only", "definition_reference": "P2 copied A2.0 and A2.2; P3",
                  "note_sha256_at_derivation_start": note_hash,
                  "packet_index_base": "1", "time_representation": "exact rational seconds p/q",
                  "packet_lists": "Each record's packet_indices refers to its pool's complete packet table, including timestamps, directed keys and classifications.",
                  "feasibility": feasibility, "pool_join_issues": pool_join_issues,
                  "input_integrity_failures": inputs.failures, "inputs": inputs.rows(),
                  "identities": identities, "pools": sorted(pools, key=lambda p: (p["seed"], p["arm"]))}
    write_json(DERIVATION, derivation)
    ensure_no_temporary_files()
    frozen_files = [{"path": p, "sha256": sha(own_path(p).read_bytes())} for p in (NOTE, DERIVATION)]
    manifest = {"schema_version": "1", "quantities": ["Z"], "status": "capture_derivation_frozen_before_private_truth",
                "packet_sha256_supplied_by_user": PACKET_HASH, "inputs": inputs.rows(), "files": file_inventory(),
                "pre_private_truth_freeze": {"private_truth_opened": False, "files": frozen_files,
                                             "code_sha256": sha(own_path(CODE).read_bytes())},
                "temporary_files_remaining": False}
    write_json(MANIFEST, manifest, True)
    print("Pre-private-truth derivation written and hashed in RUN_MANIFEST.json.")


def inspect_private():
    manifest = frozen_manifest()
    inputs = Inputs(manifest["inputs"])
    for relative in (SESSIONS, LEDGER):
        obj = json_read(inputs.read(relative))
        print(relative, "type", type(obj).__name__, "rows", len(obj))
        for row in obj[:2]:
            print(json.dumps(row, indent=2, default=str))


def rule_tests():
    """Focused tests of precision, inclusive boundaries and nonce evidence rules."""
    results = []
    for text, expected in [("1.003", "valid"), (" 1.003 ", "valid"), ("1.03", "unavailable precision"),
                           ("1", "unavailable precision"), ("1.0030", "structural defect"),
                           ("1e3", "structural defect"), ("NaN", "structural defect")]:
        value, issue = time_field(text, "start")
        actual = issue["reason"] if issue else "valid"
        result = check_identity("synthetic exporter precision classification: " + repr(text), actual, expected)
        results.append(result)
        if not issue:
            results.append(check_identity("synthetic exporter decimal preserved exactly: " + repr(text), rational(value), "1003/1000"))
    key = ["192.0.2.1", "1000", "192.0.2.2", "2000", "6"]
    packets = []
    for index, micros in enumerate((997999, 998000, 1000000, 1002000, 1002001), 1):
        packets.append({"capture_index": str(index), "key": key, "timestamp": rational(Fraction(micros, 1000000)),
                        "classification": "decoded" if index == 3 else "inferred", "nonce": "A" * 32 if index == 3 else "B" * 32,
                        "record_assignments": {"F1": [], "F2": []}, "unevaluable_record_candidates": {"F1": [], "F2": []}})
    record = {"record_id": "F1:1", "key": key, "start": "1/1", "end": "1/1", "issues": []}
    associate_records([record], packets, "F1")
    results.append(check_identity("synthetic inclusive +/-2 ms membership excludes points one microsecond outside", record["packet_indices"], ["2", "3", "4"]))
    results.append(check_identity("synthetic inferred nonces do not enter capture-derived nonce set", record["decoded_nonces"], ["A" * 32]))
    def nonce_packet(index, time, nonce=None, length="0"):
        return {"capture_index": str(index), "key": key, "timestamp": time, "payload_length": length,
                "classification": "decoded" if nonce else "unresolved", "nonce": nonce}
    group = [nonce_packet(1, "0/1", "A" * 32, "68"), nonce_packet(2, "1/1"),
             nonce_packet(3, "1000001/1000000"), nonce_packet(4, "1/2", length="10")]
    classify_packets(group)
    results.append(check_identity("synthetic one-second inference boundary is inclusive", group[1]["classification"], "inferred"))
    results.append(check_identity("synthetic inference beyond one second is unresolved", group[2]["classification"], "unresolved"))
    results.append(check_identity("synthetic nonce-free payload cannot be inferred", group[3]["classification"], "unresolved"))
    group = [nonce_packet(1, "0/1", "A" * 32, "68"), nonce_packet(2, "1/2"),
             nonce_packet(3, "1/1", "B" * 32, "68")]
    classify_packets(group)
    results.append(check_identity("synthetic competing nonces make a payload-less packet unresolved", group[1]["classification"], "unresolved"))
    return results


def compute():
    manifest = frozen_manifest()
    derivation = read_own(DERIVATION)
    inputs = Inputs(derivation["inputs"])
    session_rows = json_read(inputs.read(SESSIONS))
    ledger_rows = json_read(inputs.read(LEDGER))
    pools = {(p["seed"], p["arm"]): p for p in derivation["pools"]}
    session_groups = defaultdict(list)
    ledger_groups = defaultdict(list)
    global_issues = []
    for number, row in enumerate(session_rows, 1):
        pool_key = (str(row["seed"]), row["arm"])
        if pool_key not in pools:
            global_issues.append({"input_path": SESSIONS, "row_number": str(number), "reason": "structural defect", "detail": "session references no job pool"})
        session_groups[pool_key].append((number, row))
    for number, row in enumerate(ledger_rows, 1):
        # Retain JSON decimal times as exact fractions, although Z uses capture times.
        row["exact_ledger_timestamp"] = Fraction(row["timestamp"])
        pool_key = (str(row["seed"]), row["arm"])
        if pool_key not in pools:
            global_issues.append({"input_path": LEDGER, "row_number": str(number), "reason": "structural defect", "detail": "packet references no job pool"})
        if row["surface"] not in ("traffic", "threat"):
            global_issues.append({"input_path": LEDGER, "row_number": str(number), "reason": "structural defect", "detail": "unrecognized surface"})
        ledger_groups[pool_key].append((number, row))
    identities = list(derivation["identities"]) + rule_tests()
    cells = defaultdict(list)
    pool_diagnostics = []
    all_session_ids = set()
    for pool_key, pool in sorted(pools.items()):
        seed, arm = pool_key
        scope = {"seed": seed, "arm": arm}
        issues = list(global_issues)
        issues.extend(x for x in derivation["pool_join_issues"] if (x["seed"], x["arm"]) == pool_key)
        grouped_sessions = defaultdict(list)
        for number, row in session_groups[pool_key]:
            grouped_sessions[row["session_id"]].append((number, row))
        for sid, rows in grouped_sessions.items():
            if len(rows) != 1:
                issues.append({"input_path": SESSIONS, "session_id": sid, "row_numbers": [str(n) for n, _ in rows],
                               "reason": "structural defect", "detail": "non-unique session identifier within pool"})
        session_map = {sid: rows[0][1] for sid, rows in grouped_sessions.items()}
        ledger_ids = {r["session_id"] for _, r in ledger_groups[pool_key]}
        if ledger_ids != set(session_map):
            issues.append({"reason": "structural defect", "detail": "ledger/session manifest population mismatch",
                           "ledger_only_ids": sorted(ledger_ids - set(session_map)),
                           "manifest_only_ids": sorted(set(session_map) - ledger_ids)})
        for sid in set(session_map) | ledger_ids:
            all_session_ids.add((seed, arm, sid))
        identities.append(check_identity("ledger and session-manifest session populations are identical", len(ledger_ids ^ set(session_map)), 0, scope))
        traffic = defaultdict(list)
        for number, row in ledger_groups[pool_key]:
            if row["surface"] == "traffic":
                traffic[str(row["packet_index"])].append((number, row))
        packets = {p["capture_index"]: p for p in pool["packets"]}
        if set(traffic) != set(packets):
            issues.append({"reason": "structural defect", "detail": "traffic ledger/capture packet-index population mismatch",
                           "ledger_only_indices": sorted(set(traffic) - set(packets), key=int),
                           "capture_only_indices": sorted(set(packets) - set(traffic), key=int)})
        forward_packets = defaultdict(list)
        forward_owner = {}
        for index, packet in packets.items():
            rows = traffic.get(index, [])
            if len(rows) != 1:
                issues.append({"reason": "structural defect", "detail": "traffic capture packet must resolve to exactly one ledger row",
                               "capture_index": index, "ledger_row_numbers": [str(n) for n, _ in rows]})
                continue
            number, row = rows[0]
            sid = row["session_id"]
            session = session_map.get(sid)
            if session is None or row["direction"] not in ("forward", "reverse"):
                issues.append({"reason": "structural defect", "input_path": LEDGER, "row_number": str(number),
                               "detail": "unknown session or invalid packet direction", "session_id": sid})
                continue
            forward_key = key_from_dict(session["post"])
            directed_key = forward_key if row["direction"] == "forward" else reverse_key(forward_key)
            checks = {
                "frame SHA-256": packet["frame_sha256"] == row["frame_sha256"].upper(),
                "pcap file offset": int(packet["pcap_file_offset"]) == row["pcap_file_offset"],
                "frame length": int(packet["frame_length"]) == row["frame_len"],
                "IP length": int(packet["ip_length"]) == row["ip_len"],
                "directed post-translation tuple": tuple(packet["key"]) == directed_key,
            }
            if not all(checks.values()):
                issues.append({"reason": "structural defect", "input_path": LEDGER, "row_number": str(number),
                               "capture_index": index, "session_id": sid,
                               "detail": "ledger-to-capture join validation failed", "failed_fields": [k for k, v in checks.items() if not v]})
                continue
            if row["direction"] == "forward":
                forward_packets[sid].append(packet)
                forward_owner[index] = sid
        identities.append(check_identity("traffic ledger packet indices and capture packet indices are identical", len(set(traffic) ^ set(packets)), 0, scope))
        identities.append(check_identity("every traffic packet has exactly one ledger row", sum(len(rows) == 1 for rows in traffic.values()), len(packets), scope))
        identity_issue = check_identity("all required packet and session joins validate", len(issues), 0, scope)
        identities.append(identity_issue)
        pool_diagnostics.append({**scope, "pool_id": pool["pool_id"], "join_issues": issues,
                                 "ledger_rows_by_surface": {surface: str(sum(r["surface"] == surface for _, r in ledger_groups[pool_key])) for surface in ("traffic", "threat")},
                                 "packet_scope": "Only traffic-surface forward packets establish Z memberships; threat-surface and reverse packets are outside that definition. All generator sessions remain in the population.",
                                 "reverse_traffic_packet_indices": [p["capture_index"] for p in pool["packets"]
                                                                    if len(traffic.get(p["capture_index"], [])) == 1 and traffic[p["capture_index"]][0][1]["direction"] == "reverse"]})

        for pipeline, records in pool["records"].items():
            witnesses = defaultdict(dict)
            unknown_by_session = defaultdict(list)
            for record in records:
                if record["issues"]:
                    for sid, session in session_map.items():
                        if record["key"] is None or tuple(record["key"]) == key_from_dict(session["post"]):
                            unknown_by_session[sid].append({"record_id": record["record_id"], "input_path": record["input_path"], "issues": record["issues"]})
                    continue
                for index in record["packet_indices"]:
                    sid = forward_owner.get(index)
                    if sid is not None and tuple(record["key"]) == key_from_dict(session_map[sid]["post"]):
                        witnesses[sid].setdefault(record["record_id"], []).append(index)
            session_items = []
            crosscheck_mismatches = []
            for sid in sorted(set(session_map) | ledger_ids):
                session = session_map.get(sid)
                session_issues = list(issues)
                session_issues.extend(unknown_by_session[sid])
                record_ids = sorted(witnesses[sid], key=lambda r: int(r.split(":")[1]))
                item = {"seed": seed, "arm": arm, "session_id": sid,
                        "forward_key": list(key_from_dict(session["post"])) if session else None,
                        "status": "unevaluable" if session_issues else "evaluable",
                        "record_count": "unevaluable" if session_issues else str(len(record_ids)),
                        "membership_records": [{"record_id": rid, "forward_capture_indices": sorted(witnesses[sid][rid], key=int)} for rid in record_ids],
                        "issues": session_issues}
                session_items.append(item)
                if session_issues:
                    continue
                # Independent path: session-centric integer microseconds, using all
                # of that session's forward capture packets, not the frozen relation.
                direct = set()
                capture_us = []
                for packet in forward_packets[sid]:
                    us = Fraction(packet["timestamp"]) * 1000000
                    assert us.denominator == 1
                    capture_us.append(us.numerator)
                for record in records:
                    if record["issues"] or tuple(record["key"]) != key_from_dict(session["post"]):
                        continue
                    start_us, end_us = Fraction(record["start"]) * 1000000, Fraction(record["end"]) * 1000000
                    assert start_us.denominator == end_us.denominator == 1
                    if any(start_us.numerator - 2000 <= t <= end_us.numerator + 2000 for t in capture_us):
                        direct.add(record["record_id"])
                if direct != set(record_ids):
                    crosscheck_mismatches.append({"session_id": sid, "relation_record_ids": record_ids,
                                                 "direct_record_ids": sorted(direct)})
            pool_scope = {**scope, "pipeline": pipeline}
            if any(x["status"] == "unevaluable" for x in session_items):
                identities.append({"identity": "fraction relation and direct integer-microsecond membership agree for every session", "scope": pool_scope,
                                   "status": "unevaluable", "failed": True, "reason": "membership decisions are unevaluable",
                                   "registered_population_size": str(len(session_items)),
                                   "items": [x for x in session_items if x["status"] == "unevaluable"]})
            else:
                identities.append(check_identity("fraction relation and direct integer-microsecond membership agree for every session", len(crosscheck_mismatches), 0, pool_scope))
            cells[(arm, pipeline)].append({"seed": seed, "pool_id": pool["pool_id"],
                                           "registered_population_size": str(len(session_items)),
                                           "sessions": session_items, "crosscheck_mismatches": crosscheck_mismatches})
    values = []
    for (arm, pipeline), pool_values in sorted(cells.items()):
        session_items = [x for p in pool_values for x in p["sessions"]]
        unknown = [x for x in session_items if x["status"] == "unevaluable"]
        listed = [x for x in session_items if x["status"] == "evaluable" and int(x["record_count"]) >= 2]
        reasons = set()
        for item in unknown:
            for issue in item["issues"]:
                if "reason" in issue:
                    reasons.add(issue["reason"])
                for field in issue.get("issues", []):
                    reasons.add(field["reason"])
        cell = {"arm": arm, "pipeline": pipeline, "status": "unevaluable" if unknown else "evaluable",
                "value": "unevaluable" if unknown else str(len(listed)),
                "registered_population_size": str(len(session_items)),
                "sessions": None if unknown else listed,
                "unevaluable_items": unknown, "failed": bool(unknown), "failure_reasons": sorted(reasons),
                "pool_details": pool_values}
        scoped_failed = [i for i in identities if i["failed"] and (i.get("scope") is None or
                         i["scope"].get("arm") == arm and i["scope"].get("pipeline", pipeline) == pipeline)]
        if scoped_failed:
            cell["failed"] = True
            cell["failure_reasons"].append("one or more scoped validation identities did not pass")
        values.append(cell)
        scope = {"arm": arm, "pipeline": pipeline}
        identities.append(check_identity("cell population equals sum of pool populations", len(session_items), sum(int(p["registered_population_size"]) for p in pool_values), scope))
        if unknown:
            identities.append({"identity": "Z session list length equals sum of qualifying pool session counts", "scope": scope,
                               "status": "unevaluable", "failed": True, "reason": "unevaluable membership decisions",
                               "registered_population_size": str(len(session_items)), "items": unknown})
        else:
            n_below = sum(int(x["record_count"]) < 2 for x in session_items)
            identities.append(check_identity("sessions below threshold plus sessions at/above threshold partition the full population", n_below + len(listed), len(session_items), scope))
            identities.append(check_identity("Z equals length of the complete reported session list", cell["value"], len(cell["sessions"]), scope))
            identities.append(check_identity("Z equals sum of pool-level qualifying session counts", cell["value"], sum(sum(int(x["record_count"]) >= 2 for x in p["sessions"]) for p in pool_values), scope))
            identities.append(check_identity("listed sessions are distinct within arm/pipeline", len({(x["seed"], x["session_id"]) for x in listed}), len(listed), scope))
    for pipeline in ("F1", "F2"):
        identities.append(check_identity("pipeline population equals all generator sessions across pools", sum(int(c["registered_population_size"]) for c in values if c["pipeline"] == pipeline), len(all_session_ids), {"pipeline": pipeline}))
    identities.append(check_identity("output cell coverage equals arms times pipelines", len(values), len({p["arm"] for p in pools.values()}) * 2))
    format_issues = [{"seed": p["seed"], "arm": p["arm"], "pipeline": pipeline,
                      "record_id": r["record_id"], "input_path": r["input_path"], "issues": r["issues"]}
                     for p in pools.values() for pipeline, records in p["records"].items() for r in records if r["issues"]]
    result = {"Z": {"identifier": "Z", "definition_reference": "P5 Z; P4 Pool, Record, Session, Membership T(r), Unevaluable decision; P3 exact arithmetic",
                     "definition": "Number of generator sessions with forward traffic-capture packets in at least two records of their forward post-translation key within one pool and pipeline; interval endpoints expanded by exactly 2 ms, inclusive.",
                     "value": values, "inputs": inputs.rows(), "code_path": HERE.relative_to(ROOT).as_posix() + "/" + CODE,
                     "supporting_files": [{"path": row["path"], "sha256": row["sha256"]} for row in manifest["pre_private_truth_freeze"]["files"]],
                     "failed": any(c["failed"] for c in values) or any(i["failed"] for i in identities),
                     "failure_reasons": sorted({r for c in values for r in c["failure_reasons"]} |
                                               ({"validation identity failed or unevaluable"} if any(i["failed"] for i in identities) else set())),
                     "input_integrity_failures": inputs.failures, "exporter_format_issues": format_issues,
                     "exporter_format_confirmation": "Every line checked for 12 pipe-separated fields; source/destination address and port positions and numeric protocol validated; both time fields checked against decimal digits, point and exactly three fractional digits before use. Protocol labels in the session manifest are mapped to IP protocol numbers TCP=6 and UDP=17.",
                     "arithmetic": "Exporter decimals parsed with Decimal then Fraction; capture timestamps constructed from integer seconds/microseconds; all membership comparisons exact. A separate integer-microsecond path cross-checks each session. No binary float time arithmetic or rounding.",
                     "population_policy": "All sessions of the ledger and session manifest are retained, including sessions with no forward traffic packets. Session identifiers are scoped by pool. No nonce inference is used for ledger membership.",
                     "pool_diagnostics": pool_diagnostics, "identities": identities}}
    write_json(ITEMS, result)
    write_summary(read_own(ITEMS))
    print("Z output and JSON-derived summary written; final freeze pending validation.")


def write_summary(result):
    z = result["Z"]
    rows = ["# Z results", "", "Z counts sessions whose forward traffic packets establish membership in at least two records of their forward key in one pool/pipeline.", "",
            "| Arm | Pipeline | Z | Session population | Status |", "|---|---|---:|---:|---|"]
    for cell in z["value"]:
        rows.append(f"| {cell['arm']} | {cell['pipeline']} | {cell['value']} | {cell['registered_population_size']} | {'failed' if cell['failed'] else cell['status']} |")
    rows.extend(["", "Complete qualifying-session lists, record identifiers, forward packet witnesses, full session populations, input hashes and validation identities are in `Z_items.json`.",
                 "", "Capture-derived packet/record relations and nonce sets were written and hashed in the run manifest before private truth was opened. They remain unchanged. Z uses ledger session identities with exact capture timestamps.",
                 "", f"Validation identities: {sum(i['status'] == 'passed' for i in z['identities'])} passed; {sum(i['status'] == 'failed' for i in z['identities'])} failed; {sum(i['status'] == 'unevaluable' for i in z['identities'])} unevaluable.",
                 f"Input integrity failures: {len(z['input_integrity_failures'])}. Exporter format issues: {len(z['exporter_format_issues'])}.",
                 "Unevaluable or undefined Z cells: " + (", ".join(c['arm'] + "/" + c['pipeline'] for c in z['value'] if c['status'] in ('unevaluable', 'undefined')) or "none") + ".",
                 "Failed flag for Z: " + str(z['failed']).lower() + ".", ""])
    write_text(SUMMARY, "\n".join(rows))


def finalize():
    manifest = frozen_manifest()
    result = read_own(ITEMS)
    if list(result) != ["Z"]:
        raise ValueError("Output must contain exactly Z")
    # Recheck the JSON's own count/list and population identities, not an external value.
    for cell in result["Z"]["value"]:
        population = [s for p in cell["pool_details"] for s in p["sessions"]]
        if len(population) != int(cell["registered_population_size"]):
            raise ValueError("Final population identity failed")
        if cell["status"] == "evaluable":
            qualified = [s for s in population if int(s["record_count"]) >= 2]
            if qualified != cell["sessions"] or len(qualified) != int(cell["value"]):
                raise ValueError("Final Z/list identity failed")
            for session in population:
                if int(session["record_count"]) != len(session["membership_records"]):
                    raise ValueError("Final session membership count failed")
                if any(not r["forward_capture_indices"] for r in session["membership_records"]):
                    raise ValueError("Membership lacks a forward packet witness")
    summary_bytes = own_path(SUMMARY).read_bytes()
    write_summary(result)
    if own_path(SUMMARY).read_bytes() != summary_bytes:
        raise ValueError("Summary was not generated consistently from JSON")
    snapshot = own_path("src/capture_phase_frozen.py")
    if sha(snapshot.read_bytes()) != manifest["pre_private_truth_freeze"]["code_sha256"]:
        raise ValueError("Pre-truth derivation code snapshot mismatch")
    ensure_no_temporary_files()
    manifest.update(status="frozen", inputs=result["Z"]["inputs"], files=file_inventory(),
                    failed=result["Z"]["failed"], failure_reasons=result["Z"]["failure_reasons"],
                    output_schema="Exactly one quantity entry: Z",
                    validation="JSON population, Z/list, membership witness and generated-summary consistency checked before final freeze",
                    temporary_files_remaining=False)
    manifest["pre_private_truth_freeze"]["preserved_code_snapshot"] = "src/capture_phase_frozen.py"
    manifest["manifest_hash_policy"] = "This manifest lists every code and output file except itself; its SHA-256 is supplied in the final response because a manifest cannot contain its own SHA-256."
    write_json(MANIFEST, manifest, True)
    print("Outputs frozen.")
    for row in manifest["files"]:
        print(row["path"], row["sha256"])
    print(MANIFEST, sha(own_path(MANIFEST).read_bytes()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("derive", "inspect-private", "compute", "finalize"))
    args = parser.parse_args()
    {"derive": derive, "inspect-private": inspect_private, "compute": compute, "finalize": finalize}[args.phase]()
