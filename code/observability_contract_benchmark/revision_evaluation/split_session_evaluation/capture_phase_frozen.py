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
    return {"identity": name, "scope": scope, "left": str(left), "right": str(right),
            "status": "passed" if left == right else "failed", "failed": left != right,
            "reason": None if left == right else "identity does not hold"}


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


def compute():
    raise NotImplementedError("Private schema inspection must follow the pre-truth freeze first")


def finalize():
    raise NotImplementedError("Compute and validate Z before finalizing")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("derive", "inspect-private", "compute", "finalize"))
    args = parser.parse_args()
    {"derive": derive, "inspect-private": inspect_private, "compute": compute, "finalize": finalize}[args.phase]()
