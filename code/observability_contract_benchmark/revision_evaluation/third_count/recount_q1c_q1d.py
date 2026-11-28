#!/usr/bin/env python3
"""Independent recount of the quantities Q1c and Q1d of the recount packet
(packet SHA-256 70E4270EEE020F5DCEDE05C0AB6D98F7AB7BA2E4533C0DB2763E6773E1EAA84A).

Rules followed by this code
* Every input is read by its exact path (P2); nothing is listed or searched.
  Each file is hashed and then parsed from the very bytes that were hashed.
* No code of the input folders is run or imported; the generator source was
  read as text only (by the author of this script).
* Exact arithmetic only (P3): exporter times -> decimal.Decimal -> integer
  milliseconds or fractions.Fraction; capture times -> Fraction(sec) +
  Fraction(usec, 10**6); JSON numbers of the private truth -> decimal.Decimal.
  No binary floating point enters any time, difference or threshold decision.
* The only write location is the output folder (out/recount/R_items.json).

Run from anywhere:  python -B -I <this file>
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import struct
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from decimal import Decimal, ROUND_HALF_EVEN, localcontext
from fractions import Fraction
from pathlib import Path

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
ROOT = Path(r"<project>")
OUT_REL = "<runs>/third_count"
OUT = ROOT / OUT_REL
CODE_REL = OUT_REL + "/src/recount_q1c_q1d.py"
RESULT_REL = OUT_REL + "/out/recount/R_items.json"
RUN = "<runs>/matched_coverage_comparison"
PACKET_SHA256 = "70E4270EEE020F5DCEDE05C0AB6D98F7AB7BA2E4533C0DB2763E6773E1EAA84A"

THRESHOLD_MS = 320          # Q1c / Q1d: duration >= 320 ms (equality counts / rejects)
WINDOW_MS = 2               # P4 membership: a_r - 2 ms <= t <= b_r + 2 ms
LIST_LIMIT = 50             # P5: list items behind a non-zero count when <= 50 entries
DISPLAY_PLACES = 4          # display rounding of shares (ROUND_HALF_EVEN), exact value beside

SINGLE_INPUTS = {
    "generator_source": (RUN + "/in/r3pkg/src/generate_full_r3.py",
                         "BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8"),
    "job_list": (RUN + "/in/corpus/inputs/jobs.json",
                 "50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D"),
    "packet_checks": (RUN + "/in/corpus/inputs/packet_checks.json",
                      "69B975CD263D3490EC5566D255753A018C93679AB84C327D21EB21F85C2EE0D5"),
    "packet_ledger": (RUN + "/in/corpus/private/packet_ledger.json",
                      "B8C209CA63E7A64DE22F856ADBD18728067F761F7ED872CD24C3361F097B91C5"),
    "session_manifest": (RUN + "/in/corpus/private/session_manifest.json",
                         "87DDF2A5A79A5C701207D3AC7A771D8B8A0EBDD6764C12EC88CB76E2213876B8"),
    "decisions": (RUN + "/out/a1/results/decisions_evaluated.csv",
                  "0A8DBCF294F9FC154D2ACEC64AE43B63A69AFC072A24D77410096F9A525D2A10"),
    "psv_list": ("<audit-records>/package_b_protocol/recount_inputs/psv.sha256",
                 "F48A885D93E1D4DC335A71C0D49DE43D8B8792BE4968215A6D525CAC3BE12241"),
    "public_tables_list": ("<audit-records>/package_b_protocol/recount_inputs/public_tables.sha256",
                           "486FD8CE3D3117F72A2641BA74E2827DD512D7D68DA718FC8756E1ACF09FEA46"),
    "raw_hashes_frozen_run": (RUN + "/in/r3run/RAW_HASHES.sha256",
                              "3FAC2D0F7BFC90139F9A58AF679FEA8187696E3F0CF2F3E557965284C7197CE5"),
    "input_manifest_frozen_run": (RUN + "/inputs/INPUT_MANIFEST.sha256",
                                  "169082F545AE516BEB2485BF9B541E326505FCA52ECF0AE6D2B62F252DE340EC"),
}

PIPELINES = ("F1", "F2")
ENGINES = ("T1", "T2")
UNIQUE_OUTCOMES = ("UNIQUE_CORRECT", "UNIQUE_MIXED", "UNIQUE_WRONG")
UNSAFE_OUTCOMES = ("UNIQUE_MIXED", "UNIQUE_WRONG")
DECISIONS_HEADER = ["arm", "seed", "split", "pipeline", "engine", "comparator", "D", "event_id", "outcome",
                    "decision", "sub_reason", "selected_traffic_id", "score", "resolvable", "pool_id"]
TABLE_HEADER = ["traffic_id", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "start_epoch", "end_epoch"]
# IP protocol numbers written by the generator: frame() packs protocol 6 (TCP),
# udp_frame() packs protocol 17 (UDP); its Tuple5.proto names them "TCP" / "UDP".
PROTO_NUMBER_TO_NAME = {6: "TCP", 17: "UDP"}

RE_TIME_OK = re.compile(r"[0-9]+\.[0-9]{3}")
RE_TIME_LOW_PRECISION = re.compile(r"[0-9]+(?:\.[0-9]{0,2})?")
RE_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]*)?")
RE_DIGITS = re.compile(r"[0-9]+")
RE_HASH_LINE = re.compile(r"([0-9A-Fa-f]{64}) [ *](.+)")

INTEGRITY: list[dict] = []


# --------------------------------------------------------------------------
# Generic helpers
# --------------------------------------------------------------------------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def load_checked(rel: str, expected: str | None, group: str, basis: str) -> bytes | None:
    """Read a file by exact path, hash it and record the comparison."""
    path = ROOT / rel
    record = {"group": group, "path": rel, "expected_sha256": expected.upper() if expected else None,
              "expected_from": basis}
    if not path.is_file():
        record.update(actual_sha256=None, status="missing")
        INTEGRITY.append(record)
        return None
    data = path.read_bytes()
    actual = sha256_hex(data)
    if expected is None:
        status = "no expected value in its list or record"
    else:
        status = "match" if actual == expected.upper() else "differs"
    record.update(actual_sha256=actual, status=status, size_bytes=len(data))
    INTEGRITY.append(record)
    return data


def parse_hash_list(data: bytes) -> tuple[list[tuple[str, str]], list[str]]:
    entries: list[tuple[str, str]] = []
    malformed: list[str] = []
    for line in data.decode("utf-8").splitlines():
        if not line.strip():
            continue
        match = RE_HASH_LINE.fullmatch(line)
        if match is None:
            malformed.append(line)
            continue
        entries.append((match.group(1).upper(), match.group(2)))
    return entries, malformed


def pool_id_of(seed: int, arm: str) -> str:
    # P4 / generator source lines 54-55 and 566: first 20 chars of upper-case hex SHA-256 of "pool:<seed>:<arm>"
    return hashlib.sha256(f"pool:{seed}:{arm}".encode("ascii")).hexdigest().upper()[:20]


def frac_text(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def display_half_even(value: Fraction, places: int = DISPLAY_PLACES) -> str:
    """Display rounding only: decimal.ROUND_HALF_EVEN to `places` decimals, computed without
    any intermediate rounding (integer quotient and remainder decide the tie)."""
    if value < 0:
        raise ValueError("display_half_even expects a non-negative share")
    quotient, remainder = divmod(value.numerator * 10 ** places, value.denominator)
    exact_low = Decimal(quotient).scaleb(-places)
    with localcontext() as ctx:
        ctx.prec = 200
        ctx.rounding = ROUND_HALF_EVEN
        # Decimal(quotient + remainder/denominator) is exact to far more than `places` digits here;
        # quantize applies ROUND_HALF_EVEN.  Cross-checked against the integer rule below.
        approx = (Decimal(value.numerator) / Decimal(value.denominator)).quantize(
            Decimal(1).scaleb(-places), rounding=ROUND_HALF_EVEN)
    twice = 2 * remainder
    if twice > value.denominator or (twice == value.denominator and quotient % 2 == 1):
        quotient += 1
    result = Decimal(quotient).scaleb(-places)
    if result != approx:
        raise AssertionError(("display rounding disagreement", value, result, approx, exact_low))
    return format(result, f".{places}f")


def share(numerator: int, denominator: int) -> dict:
    if denominator == 0:
        return {"status": "undefined", "set_size": 0, "numerator": numerator, "denominator": 0}
    value = Fraction(numerator, denominator)
    return {"status": "value", "numerator": numerator, "denominator": denominator,
            "exact": frac_text(value),
            "display": display_half_even(value) + f" (ROUND_HALF_EVEN, {DISPLAY_PLACES} decimals; exact {frac_text(value)})"}


def time_status(text: str) -> tuple[str, int | None]:
    """P3 exporter time format: digits '.' exactly three digits -> integer milliseconds."""
    stripped = text.strip(" ")
    if RE_TIME_OK.fullmatch(stripped):
        millis = Decimal(stripped) * 1000
        if millis != millis.to_integral_value():
            raise AssertionError(("non-integral milliseconds from a 3-decimal field", text))
        return "ok", int(millis)
    if RE_TIME_LOW_PRECISION.fullmatch(stripped):
        return "unavailable precision", None
    return "unexpected format", None


def decimal_value(text: str) -> Fraction | None:
    stripped = text.strip(" ")
    if RE_DECIMAL.fullmatch(stripped):
        return Fraction(Decimal(stripped))
    return None


def parse_ipv4(text: str) -> str | None:
    stripped = text.strip(" ")
    try:
        address = ipaddress.IPv4Address(stripped)
    except ValueError:
        return None
    return str(address) if str(address) == stripped else None


def parse_port(text: str) -> int | None:
    stripped = text.strip(" ")
    if RE_DIGITS.fullmatch(stripped) and int(stripped) <= 65535:
        return int(stripped)
    return None


def parse_proto(text: str) -> str | None:
    stripped = text.strip(" ")
    if RE_DIGITS.fullmatch(stripped):
        number = int(stripped)
        return PROTO_NUMBER_TO_NAME.get(number, f"IP_PROTOCOL_{number}")
    if stripped.upper() in ("TCP", "UDP"):
        return stripped.upper()
    return None


def reason_of_time_status(status: str) -> str:
    return "unavailable precision" if status == "unavailable precision" else "structural defect"


def items_or_note(items: list, total: int | None = None) -> dict:
    count = len(items) if total is None else total
    if count == 0:
        return {"count": 0}
    if count <= LIST_LIMIT:
        return {"count": count, "items": items}
    return {"count": count, "items": "not listed (more than 50 entries)"}


# --------------------------------------------------------------------------
# 1. Single inputs and hash lists
# --------------------------------------------------------------------------
single_bytes: dict[str, bytes | None] = {}
for name, (rel, expected) in SINGLE_INPUTS.items():
    single_bytes[name] = load_checked(rel, expected, name, "packet P2 / prompt integrity value")
missing_single = [name for name, data in single_bytes.items() if data is None]
if missing_single:
    raise SystemExit(f"missing single inputs: {missing_single}")

# --------------------------------------------------------------------------
# 2. Job list -> pools, pool identifiers
# --------------------------------------------------------------------------
jobs = json.loads(single_bytes["job_list"].decode("utf-8"), parse_float=Decimal)
POOLS: list[tuple[int, str]] = []
ARMS: list[str] = []
job_by_pool: dict[tuple[int, str], dict] = {}
job_problems: list[dict] = []
for job in jobs:
    seed, arm = job["seed"], job["arm"]
    if not isinstance(seed, int) or not isinstance(arm, str):
        job_problems.append({"job": str(job), "problem": "seed or arm of unexpected type"})
        continue
    pool = (seed, arm)
    if pool in job_by_pool:
        job_problems.append({"pool": [seed, arm], "problem": "pool listed twice in the job list"})
        continue
    job_by_pool[pool] = job
    POOLS.append(pool)
    if arm not in ARMS:
        ARMS.append(arm)
SEEDS = sorted({seed for seed, _ in POOLS})
POOL_ID = {pool: pool_id_of(*pool) for pool in POOLS}
pools_of_pool_id: dict[str, list[tuple[int, str]]] = defaultdict(list)
for pool, pid in POOL_ID.items():
    pools_of_pool_id[pid].append(pool)
pool_id_collisions = {pid: [list(p) for p in pools] for pid, pools in pools_of_pool_id.items() if len(pools) != 1}
job_pool_id_mismatch = [
    {"seed": pool[0], "arm": pool[1], "job_list_pool_id": job_by_pool[pool].get("pool_id"), "computed": POOL_ID[pool]}
    for pool in POOLS if job_by_pool[pool].get("pool_id") != POOL_ID[pool]
]
expected_traffic_role = {
    pool: f"inputs/pcap/{pool[0]}/{pool[1]}/traffic.pcap" for pool in POOLS
}
traffic_role_problems = [
    {"seed": pool[0], "arm": pool[1], "traffic_pcap": job_by_pool[pool].get("traffic_pcap")}
    for pool in POOLS if job_by_pool[pool].get("traffic_pcap") != expected_traffic_role[pool]
]

# --------------------------------------------------------------------------
# 3. Traffic captures (checked against packet_checks.json), parsed
# --------------------------------------------------------------------------
packet_checks = json.loads(single_bytes["packet_checks"].decode("utf-8"), parse_float=Decimal)
checks_index: dict[tuple, list[dict]] = defaultdict(list)
for entry in packet_checks:
    checks_index[(entry.get("seed"), entry.get("arm"), entry.get("surface"))].append(entry)


def parse_pcap(data: bytes) -> tuple[dict, list[tuple[int, int, int, bytes]], list[str]]:
    problems: list[str] = []
    header = {}
    if len(data) < 24:
        return header, [], ["file shorter than a pcap global header"]
    magic = data[:4]
    if magic != b"\xd4\xc3\xb2\xa1":
        return header, [], [f"unexpected pcap magic {magic.hex()} (expected little-endian microsecond pcap)"]
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from("<HHiIII", data, 4)
    header = {"version": f"{major}.{minor}", "snaplen": snaplen, "linktype": linktype,
              "timestamp_resolution": "microseconds (magic a1b2c3d4)"}
    records: list[tuple[int, int, int, bytes]] = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            problems.append(f"truncated record header at offset {offset}")
            break
        sec, usec, included, original = struct.unpack_from("<IIII", data, offset)
        frame = data[offset + 16: offset + 16 + included]
        if len(frame) != included:
            problems.append(f"truncated record at offset {offset}")
            break
        if included != original:
            problems.append(f"record at offset {offset}: included length {included} != original {original}")
        if usec >= 1_000_000:
            problems.append(f"record at offset {offset}: microseconds field {usec} >= 10**6")
        records.append((offset, sec, usec, frame))
        offset += 16 + included
    return header, records, problems


def frame_tuple(frame: bytes) -> tuple | None:
    if len(frame) < 34 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        return None
    ihl = (frame[14] & 0x0F) * 4
    proto = frame[23]
    src = str(ipaddress.IPv4Address(frame[26:30]))
    dst = str(ipaddress.IPv4Address(frame[30:34]))
    l4 = 14 + ihl
    if proto not in (6, 17) or len(frame) < l4 + 4:
        return (src, None, dst, None, PROTO_NUMBER_TO_NAME.get(proto, f"IP_PROTOCOL_{proto}"))
    sport, dport = struct.unpack_from("!HH", frame, l4)
    return (src, sport, dst, dport, PROTO_NUMBER_TO_NAME[proto])


capture_records: dict[tuple[int, str], list[tuple[int, int, int, bytes]]] = {}
capture_problems: list[dict] = []
capture_headers: dict[str, int] = Counter()
for pool in POOLS:
    seed, arm = pool
    entries = checks_index.get((seed, arm, "traffic"), [])
    expected = entries[0]["pcap_sha256"] if len(entries) == 1 else None
    if len(entries) != 1:
        capture_problems.append({"seed": seed, "arm": arm, "problem": f"packet_checks.json has {len(entries)} traffic entries"})
    rel = f"{RUN}/in/corpus/{job_by_pool[pool]['traffic_pcap']}"
    template_rel = f"{RUN}/in/corpus/inputs/pcap/{seed}/{arm}/traffic.pcap"
    if rel != template_rel:
        capture_problems.append({"seed": seed, "arm": arm, "problem": "job-list traffic capture path differs from the P2 template",
                                 "job_path": rel, "template_path": template_rel})
    data = load_checked(rel, expected, "traffic_capture", RUN + "/in/corpus/inputs/packet_checks.json")
    if data is None:
        capture_records[pool] = []
        continue
    header, records, problems = parse_pcap(data)
    capture_headers[json.dumps(header, sort_keys=True)] += 1
    for problem in problems:
        capture_problems.append({"seed": seed, "arm": arm, "problem": problem})
    if len(entries) == 1 and entries[0].get("packet_count") != len(records):
        capture_problems.append({"seed": seed, "arm": arm, "problem": "packet count differs from packet_checks.json",
                                 "parsed": len(records), "recorded": entries[0].get("packet_count")})
    capture_records[pool] = records

# --------------------------------------------------------------------------
# 4. Exporter records (psv) checked against the project-root list
# --------------------------------------------------------------------------
psv_list_rel = SINGLE_INPUTS["psv_list"][0]
psv_entries, psv_list_malformed = parse_hash_list(single_bytes["psv_list"])
psv_expected: dict[str, list[str]] = defaultdict(list)
for digest, path in psv_entries:
    psv_expected[path].append(digest)


class PsvRecord:
    __slots__ = ("pool", "pipeline", "line", "raw", "field_count", "start_txt", "end_txt", "start_status",
                 "end_status", "start_ms", "end_ms", "start_val", "end_val", "key_txt", "key", "key_problem",
                 "members", "unevaluable", "duration_ms")

    def as_item(self, with_members: bool = True) -> dict:
        item = {"seed": self.pool[0], "pipeline": self.pipeline, "psv_line": self.line,
                "key_emitted": list(self.key_txt) if self.key_txt else None,
                "start": self.start_txt, "end": self.end_txt}
        if self.duration_ms is not None:
            item["duration_ms"] = self.duration_ms
        if with_members and self.members is not None:
            item["members"] = list(self.members)
        if self.unevaluable:
            item["unevaluable_reasons"] = [{"reason": r, "detail": d} for r, d in self.unevaluable]
        return item


def parse_psv(pool: tuple[int, str], pipeline: str, data: bytes) -> tuple[list[PsvRecord], list[str]]:
    problems: list[str] = []
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        text = data.decode("ascii", errors="replace")
        problems.append("non-ASCII bytes present (replaced; affected lines fail the format checks)")
    if "\r" in text:
        problems.append("carriage return present")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    records: list[PsvRecord] = []
    for number, line in enumerate(lines, start=1):
        record = PsvRecord()
        record.pool, record.pipeline, record.line, record.raw = pool, pipeline, number, line
        record.members = None
        record.unevaluable = []
        record.duration_ms = None
        fields = line.split("|")
        record.field_count = len(fields)
        if len(fields) != 12:
            record.start_txt = record.end_txt = None
            record.start_status = record.end_status = "unexpected format"
            record.start_ms = record.end_ms = None
            record.start_val = record.end_val = None
            record.key_txt = record.key = None
            record.key_problem = f"field count {len(fields)} (expected 12)"
            record.unevaluable.append(("structural defect", f"field count {len(fields)} (expected 12)"))
            records.append(record)
            continue
        # frozen order: %tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl
        record.start_txt, record.end_txt = fields[0].strip(" "), fields[1].strip(" ")
        record.start_status, record.start_ms = time_status(fields[0])
        record.end_status, record.end_ms = time_status(fields[1])
        record.start_val, record.end_val = decimal_value(fields[0]), decimal_value(fields[1])
        sa, da, sp, dp, pr = (fields[2].strip(" "), fields[3].strip(" "), fields[4].strip(" "),
                              fields[5].strip(" "), fields[6].strip(" "))
        record.key_txt = (sa, sp, da, dp, pr)
        parsed = (parse_ipv4(sa), parse_port(sp), parse_ipv4(da), parse_port(dp), parse_proto(pr))
        if any(part is None for part in parsed):
            record.key = None
            record.key_problem = "key field of unexpected format"
            record.unevaluable.append(("structural defect", "key field of unexpected format"))
        else:
            record.key = parsed
            record.key_problem = None
        for label, status in (("start", record.start_status), ("end", record.end_status)):
            if status != "ok":
                record.unevaluable.append((reason_of_time_status(status), f"{label} field: {status}"))
        if record.start_status == "ok" and record.end_status == "ok":
            record.duration_ms = record.end_ms - record.start_ms
        records.append(record)
    return records, problems


PSV: dict[tuple[tuple[int, str], str], list[PsvRecord]] = {}
psv_problems: list[dict] = []
psv_paths_expected: set[str] = set()
for pool in POOLS:
    seed, arm = pool
    for pipeline in PIPELINES:
        rel = f"{RUN}/in/r3run/raw/{seed}/{arm}/{pipeline.lower()}/nfdump_private.psv"
        psv_paths_expected.add(rel)
        digests = psv_expected.get(rel, [])
        if len(digests) != 1:
            psv_problems.append({"path": rel, "problem": f"{len(digests)} entries in the project-root list"})
        data = load_checked(rel, digests[0] if len(digests) == 1 else None, "exporter_records", psv_list_rel)
        if data is None:
            PSV[(pool, pipeline)] = []
            continue
        records, problems = parse_psv(pool, pipeline, data)
        for problem in problems:
            psv_problems.append({"path": rel, "problem": problem})
        PSV[(pool, pipeline)] = records
psv_list_extra = sorted(set(psv_expected) - psv_paths_expected)

# --------------------------------------------------------------------------
# 5. Public traffic tables checked against the project-root list
# --------------------------------------------------------------------------
tables_list_rel = SINGLE_INPUTS["public_tables_list"][0]
table_entries, tables_list_malformed = parse_hash_list(single_bytes["public_tables_list"])
table_expected: dict[str, list[str]] = defaultdict(list)
for digest, path in table_entries:
    table_expected[path].append(digest)


class TableRow:
    __slots__ = ("line", "traffic_id", "key", "start_txt", "end_txt", "start_val", "end_val", "problems")


def parse_table(data: bytes) -> tuple[dict[str, list[TableRow]], list[str], int]:
    problems: list[str] = []
    text = data.decode("utf-8")
    reader = csv.reader(io.StringIO(text, newline=""))
    rows = list(reader)
    if not rows or rows[0] != TABLE_HEADER:
        problems.append(f"header differs: {rows[0] if rows else None}")
    by_id: dict[str, list[TableRow]] = defaultdict(list)
    count = 0
    for number, cells in enumerate(rows[1:], start=2):
        row = TableRow()
        row.line = number
        row.problems = []
        count += 1
        if len(cells) != 8:
            row.traffic_id = cells[0] if cells else ""
            row.key = None
            row.start_txt = row.end_txt = None
            row.start_val = row.end_val = None
            row.problems.append(f"{len(cells)} cells (expected 8)")
            by_id[row.traffic_id].append(row)
            continue
        row.traffic_id = cells[0]
        parsed = (parse_ipv4(cells[1]), parse_port(cells[2]), parse_ipv4(cells[3]), parse_port(cells[4]),
                  parse_proto(cells[5]))
        row.key = None if any(part is None for part in parsed) else parsed
        if row.key is None:
            row.problems.append("key cell of unexpected format")
        row.start_txt, row.end_txt = cells[6], cells[7]
        row.start_val, row.end_val = decimal_value(cells[6]), decimal_value(cells[7])
        if row.start_val is None or row.end_val is None:
            row.problems.append("time cell not a decimal number")
        by_id[row.traffic_id].append(row)
    return by_id, problems, count


TABLES: dict[tuple[tuple[int, str], str], dict[str, list[TableRow]]] = {}
TABLE_ROWCOUNT: dict[tuple[tuple[int, str], str], int] = {}
table_problems: list[dict] = []
table_paths_expected: set[str] = set()
for pool in POOLS:
    for pipeline in PIPELINES:
        rel = f"{RUN}/in/r3analysis/public_inputs/{POOL_ID[pool]}/traffic_{pipeline}.csv"
        table_paths_expected.add(rel)
        digests = table_expected.get(rel, [])
        if len(digests) != 1:
            table_problems.append({"path": rel, "problem": f"{len(digests)} entries in the project-root list"})
        data = load_checked(rel, digests[0] if len(digests) == 1 else None, "public_traffic_table", tables_list_rel)
        if data is None:
            TABLES[(pool, pipeline)] = {}
            TABLE_ROWCOUNT[(pool, pipeline)] = 0
            continue
        by_id, problems, count = parse_table(data)
        for problem in problems:
            table_problems.append({"path": rel, "problem": problem})
        TABLES[(pool, pipeline)] = by_id
        TABLE_ROWCOUNT[(pool, pipeline)] = count
table_list_extra = sorted(set(table_expected) - table_paths_expected)

# --------------------------------------------------------------------------
# 6. Confirm the project-root lists against the frozen run's lists (provenance)
# --------------------------------------------------------------------------
raw_entries, raw_malformed = parse_hash_list(single_bytes["raw_hashes_frozen_run"])
raw_psv: dict[str, str] = {}
for digest, path in raw_entries:
    if path.endswith("/nfdump_private.psv") and "/raw/" in path:
        raw_psv[RUN + "/in/r3run/raw/" + path.split("/raw/", 1)[1]] = digest
root_psv = {path: digests[0] for path, digests in psv_expected.items() if len(digests) == 1}
manifest_entries, manifest_malformed = parse_hash_list(single_bytes["input_manifest_frozen_run"])
manifest_tables: dict[str, str] = {}
for digest, path in manifest_entries:
    if re.fullmatch(r"in/r3analysis/public_inputs/[^/]+/traffic_F[12]\.csv", path):
        manifest_tables[RUN + "/" + path] = digest
root_tables = {path: digests[0] for path, digests in table_expected.items() if len(digests) == 1}
list_confirmations = {
    "psv_list_vs_RAW_HASHES": {
        "project_root_list": psv_list_rel, "frozen_run_list": SINGLE_INPUTS["raw_hashes_frozen_run"][0],
        "project_root_entries": len(psv_entries), "frozen_run_psv_entries": len(raw_psv),
        "equal": root_psv == raw_psv,
        "differences": sorted(set(root_psv.items()) ^ set(raw_psv.items())),
        "malformed_lines": len(psv_list_malformed) + len(raw_malformed),
    },
    "public_tables_list_vs_INPUT_MANIFEST": {
        "project_root_list": tables_list_rel, "frozen_run_list": SINGLE_INPUTS["input_manifest_frozen_run"][0],
        "project_root_entries": len(table_entries), "frozen_run_table_entries": len(manifest_tables),
        "equal": root_tables == manifest_tables,
        "differences": sorted(set(root_tables.items()) ^ set(manifest_tables.items())),
        "malformed_lines": len(tables_list_malformed) + len(manifest_malformed),
    },
}

# --------------------------------------------------------------------------
# 7. Private truth: sessions (post-translation tuples) and their forward packets
#    in the traffic capture (capture times via the ledger's packet_index)
# --------------------------------------------------------------------------
sessions = json.loads(single_bytes["session_manifest"].decode("utf-8"), parse_float=Decimal)
SESSION_POST: dict[tuple[int, str], dict[str, tuple]] = defaultdict(dict)
POST_INDEX: dict[tuple[int, str], dict[tuple, list[str]]] = defaultdict(lambda: defaultdict(list))
session_problems: list[dict] = []
for row in sessions:
    pool = (row.get("seed"), row.get("arm"))
    if pool not in job_by_pool:
        session_problems.append({"session_id": row.get("session_id"), "problem": "row names no pool of the job list"})
        continue
    sid = row.get("session_id")
    post = row.get("post") or {}
    try:
        post_key = (str(ipaddress.IPv4Address(post["src_ip"])), int(post["src_port"]),
                    str(ipaddress.IPv4Address(post["dest_ip"])), int(post["dest_port"]), str(post["proto"]).upper())
    except (KeyError, ValueError, TypeError):
        session_problems.append({"seed": pool[0], "arm": pool[1], "session_id": sid, "problem": "post tuple unreadable"})
        continue
    if sid in SESSION_POST[pool]:
        session_problems.append({"seed": pool[0], "arm": pool[1], "session_id": sid, "problem": "session_id twice in pool"})
        continue
    SESSION_POST[pool][sid] = post_key
    POST_INDEX[pool][post_key].append(sid)

ledger = json.loads(single_bytes["packet_ledger"].decode("utf-8"), parse_float=Decimal)
FWD_TIMES: dict[tuple[int, str], dict[str, list[Fraction]]] = defaultdict(lambda: defaultdict(list))
BAD_FORWARD_KEYS: dict[tuple[int, str], dict[tuple, list[str]]] = defaultdict(lambda: defaultdict(list))
link_stats = Counter()
link_problems: list[dict] = []
capture_index_use: dict[tuple[int, str], Counter] = defaultdict(Counter)
for row in ledger:
    surface = row.get("surface")
    if surface != "traffic":
        link_stats["ledger rows on the threat surface (not used)" if surface == "threat" else "ledger rows with unknown surface"] += 1
        continue
    pool = (row.get("seed"), row.get("arm"))
    sid = row.get("session_id")
    direction = row.get("direction")
    problems = []
    if pool not in job_by_pool:
        link_problems.append({"session_id": sid, "problem": "ledger row names no pool"})
        continue
    post_key = SESSION_POST[pool].get(sid)
    if post_key is None:
        problems.append("session_id not in the session manifest of the pool")
    records = capture_records.get(pool, [])
    index = row.get("packet_index")
    capture_time = None
    if not isinstance(index, int) or not 1 <= index <= len(records):
        problems.append(f"packet_index {index} outside the traffic capture")
    else:
        offset, sec, usec, frame = records[index - 1]
        capture_index_use[pool][index] += 1
        if offset != row.get("pcap_file_offset"):
            problems.append("pcap_file_offset differs from the capture record offset")
        if sha256_hex(frame) != str(row.get("frame_sha256", "")).upper():
            problems.append("frame_sha256 differs from the capture frame")
        if usec >= 1_000_000:
            problems.append("capture microseconds field out of range")
        else:
            capture_time = Fraction(sec) + Fraction(usec, 1_000_000)
        observed = frame_tuple(frame)
        if post_key is not None and observed is not None:
            expected_tuple = post_key if direction == "forward" else (post_key[2], post_key[3], post_key[0], post_key[1], post_key[4])
            if observed != expected_tuple:
                link_stats["frame tuple differs from the session tuple in the ledger direction (diagnostic)"] += 1
    if direction not in ("forward", "reverse"):
        problems.append(f"direction {direction!r}")
    if problems:
        link_problems.append({"seed": pool[0], "arm": pool[1], "session_id": sid, "packet_index": index,
                              "direction": direction, "problems": problems})
        if direction == "forward" and post_key is not None:
            BAD_FORWARD_KEYS[pool][post_key].append(sid)
        link_stats["traffic ledger rows with a join problem"] += 1
        continue
    link_stats[f"traffic ledger rows joined to their capture record ({direction})"] += 1
    if direction == "forward":
        FWD_TIMES[pool][sid].append(capture_time)
for pool in FWD_TIMES:
    for sid in FWD_TIMES[pool]:
        FWD_TIMES[pool][sid].sort()
capture_coverage = Counter()
for pool in POOLS:
    used = capture_index_use.get(pool, Counter())
    total = len(capture_records.get(pool, []))
    capture_coverage["capture records referenced by exactly one ledger row"] += sum(1 for i in range(1, total + 1) if used.get(i) == 1)
    capture_coverage["capture records referenced by no ledger row"] += sum(1 for i in range(1, total + 1) if used.get(i, 0) == 0)
    capture_coverage["capture records referenced by several ledger rows"] += sum(1 for i in range(1, total + 1) if used.get(i, 0) > 1)
sessions_without_forward = sum(
    1 for pool in POOLS for sid in SESSION_POST[pool] if not FWD_TIMES[pool].get(sid)
)

# --------------------------------------------------------------------------
# 8. Membership T(r) of every record (P4) and its class
# --------------------------------------------------------------------------
for pool in POOLS:
    for pipeline in PIPELINES:
        for record in PSV[(pool, pipeline)]:
            if record.key is not None and record.key in BAD_FORWARD_KEYS[pool]:
                record.unevaluable.append(("structural defect",
                                           "a forward ledger packet of a session with this post-translation tuple "
                                           "cannot be joined to its traffic-capture record"))
            if record.unevaluable:
                record.members = None
                continue
            low = Fraction(record.start_ms - WINDOW_MS, 1000)    # a_r - 2 ms (inclusive)
            high = Fraction(record.end_ms + WINDOW_MS, 1000)     # b_r + 2 ms (inclusive)
            members = []
            for sid in POST_INDEX[pool].get(record.key, []):
                times = FWD_TIMES[pool].get(sid, [])
                position = bisect_left(times, low)
                if position < len(times) and times[position] <= high:
                    members.append(sid)
            record.members = tuple(sorted(members))


def record_class(record: PsvRecord) -> str:
    if record.members is None:
        return "unevaluable"
    if len(record.members) >= 2:
        return "mixed"
    if len(record.members) == 1:
        return "pure"
    return "non-member"


# --------------------------------------------------------------------------
# 9. Q1c
# --------------------------------------------------------------------------
IDENTITIES_Q1C: list[dict] = []


def identity(store: list, name: str, scope: str, left, right, needs_unevaluable: bool = False) -> None:
    if needs_unevaluable:
        store.append({"identity": name, "scope": scope, "result": "unevaluable",
                      "reason": "needs an unevaluable value"})
        return
    store.append({"identity": name, "scope": scope, "left": left, "right": right,
                  "result": "passed" if left == right else "failed",
                  **({} if left == right else {"failed": {"flag": True, "reason": "identity does not hold"}})})


def class_summary(records: list[PsvRecord], cls: str, population: int, unevaluable: list[PsvRecord]) -> dict:
    """min / max duration and count >= 320 ms over the records of class `cls`."""
    if unevaluable:
        reasons = sorted({reason for rec in unevaluable for reason, _ in rec.unevaluable})
        block = {"status": "unevaluable", "reasons": reasons, "population_size": population,
                 "unevaluable_records": [rec.as_item(with_members=False) for rec in unevaluable]}
        return {"min_duration_ms": block, "max_duration_ms": block, "count_duration_at_least_320ms": block,
                "class_size": block}
    chosen = [rec for rec in records if record_class(rec) == cls]
    size = len(chosen)
    result = {"class_size": items_or_note([rec.as_item() for rec in chosen])}
    if size == 0:
        undefined = {"status": "undefined", "set_size": 0}
        result["min_duration_ms"] = undefined
        result["max_duration_ms"] = undefined
    else:
        durations = [rec.duration_ms for rec in chosen]
        for label, value in (("min_duration_ms", min(durations)), ("max_duration_ms", max(durations))):
            at_value = [rec.as_item() for rec in chosen if rec.duration_ms == value]
            result[label] = {"status": "value", "value_ms": value, "exact": str(value), "set_size": size,
                             "records_at_value": items_or_note(at_value)}
    heavy = [rec.as_item() for rec in chosen if rec.duration_ms >= THRESHOLD_MS]
    result["count_duration_at_least_320ms"] = {"status": "value", **items_or_note(heavy), "set_size": size}
    return result


q1c_cells = []
q1c_flag_reasons: set[str] = set()
for arm in ARMS:
    for pipeline in PIPELINES:
        cell_records: list[PsvRecord] = []
        per_seed = []
        for seed in SEEDS:
            pool = (seed, arm)
            if pool not in job_by_pool:
                continue
            records = PSV[(pool, pipeline)]
            cell_records.extend(records)
            unevaluable = [rec for rec in records if rec.members is None]
            counts = Counter(record_class(rec) for rec in records)
            seed_entry = {"seed": seed, "records": len(records), "mixed": counts["mixed"], "pure": counts["pure"],
                          "non_member": counts["non-member"], "unevaluable": counts["unevaluable"]}
            if not unevaluable:
                for cls in ("mixed", "pure"):
                    durations = [rec.duration_ms for rec in records if record_class(rec) == cls]
                    seed_entry[f"{cls}_min_ms"] = min(durations) if durations else "undefined (set size 0)"
                    seed_entry[f"{cls}_max_ms"] = max(durations) if durations else "undefined (set size 0)"
                    seed_entry[f"{cls}_at_least_320ms"] = sum(1 for d in durations if d >= THRESHOLD_MS)
            per_seed.append(seed_entry)
        unevaluable = [rec for rec in cell_records if rec.members is None]
        counts = Counter(record_class(rec) for rec in cell_records)
        population = len(cell_records)
        mixed = class_summary(cell_records, "mixed", population, unevaluable)
        pure = class_summary(cell_records, "pure", population, unevaluable)
        if unevaluable:
            for rec in unevaluable:
                for reason, _ in rec.unevaluable:
                    q1c_flag_reasons.add(reason)
        scope = f"arm={arm} pipeline={pipeline}"
        if unevaluable:
            identity(IDENTITIES_Q1C, "mixed + pure + non-member + unevaluable = records", scope,
                     counts["mixed"] + counts["pure"] + counts["non-member"] + counts["unevaluable"], population)
        else:
            identity(IDENTITIES_Q1C, "mixed + pure + non-member = records", scope,
                     counts["mixed"] + counts["pure"] + counts["non-member"], population)
            identity(IDENTITIES_Q1C, "records = sum over the pools (seeds) of the arm", scope,
                     population, sum(entry["records"] for entry in per_seed))
            for cls, block in (("mixed", mixed), ("pure", pure)):
                identity(IDENTITIES_Q1C, f"{cls} class size = sum over pools", scope,
                         block["class_size"]["count"], sum(entry[cls] for entry in per_seed))
                identity(IDENTITIES_Q1C, f"{cls} records >= 320 ms = sum over pools", scope,
                         block["count_duration_at_least_320ms"]["count"],
                         sum(entry[f"{cls}_at_least_320ms"] for entry in per_seed))
                identity(IDENTITIES_Q1C, f"{cls} records >= 320 ms <= {cls} class size", scope,
                         block["count_duration_at_least_320ms"]["count"] <= block["class_size"]["count"], True)
                if block["min_duration_ms"]["status"] == "value":
                    seed_mins = [entry[f"{cls}_min_ms"] for entry in per_seed if isinstance(entry[f"{cls}_min_ms"], int)]
                    seed_maxs = [entry[f"{cls}_max_ms"] for entry in per_seed if isinstance(entry[f"{cls}_max_ms"], int)]
                    identity(IDENTITIES_Q1C, f"{cls} minimum = minimum of the pool minima", scope,
                             block["min_duration_ms"]["value_ms"], min(seed_mins))
                    identity(IDENTITIES_Q1C, f"{cls} maximum = maximum of the pool maxima", scope,
                             block["max_duration_ms"]["value_ms"], max(seed_maxs))
                    identity(IDENTITIES_Q1C, f"{cls} minimum <= {cls} maximum", scope,
                             block["min_duration_ms"]["value_ms"] <= block["max_duration_ms"]["value_ms"], True)
        q1c_cells.append({
            "arm": arm, "pipeline": pipeline, "records": population,
            "classification_counts": {"mixed": counts["mixed"], "pure": counts["pure"],
                                      "non_member": counts["non-member"], "unevaluable": counts["unevaluable"]},
            "mixed_records": mixed, "pure_records": pure, "per_pool": per_seed,
        })
for pipeline in PIPELINES:
    total_lines = sum(len(PSV[(pool, pipeline)]) for pool in POOLS)
    identity(IDENTITIES_Q1C, "records over the 12 arms = lines of all psv files of the pipeline", f"pipeline={pipeline}",
             sum(cell["records"] for cell in q1c_cells if cell["pipeline"] == pipeline), total_lines)

# --------------------------------------------------------------------------
# 10. Q1d
# --------------------------------------------------------------------------
decisions_text = single_bytes["decisions"].decode("utf-8")
reader = csv.reader(io.StringIO(decisions_text, newline=""))
all_rows = list(reader)
decisions_header = all_rows[0] if all_rows else None
decision_problems: list[dict] = []
if decisions_header != DECISIONS_HEADER:
    decision_problems.append({"problem": "header differs", "header": decisions_header})
DEC_ROWS = []
for number, cells in enumerate(all_rows[1:], start=2):
    if len(cells) != len(DECISIONS_HEADER):
        decision_problems.append({"line": number, "problem": f"{len(cells)} cells"})
        continue
    row = dict(zip(DECISIONS_HEADER, cells))
    row["_line"] = number
    DEC_ROWS.append(row)
scope_rows = [row for row in DEC_ROWS if row["comparator"] == "L0" and row["D"] == "off" and row["split"] == "conf"]
column_values = {column: dict(sorted(Counter(row[column] for row in DEC_ROWS).items()))
                 for column in ("split", "comparator", "D", "pipeline", "engine", "decision", "outcome", "resolvable")}

# index of psv records per (pool, pipeline) by (key, start value, end value)
PSV_INDEX: dict[tuple, dict[tuple, list[PsvRecord]]] = {}
for (pool, pipeline), records in PSV.items():
    index: dict[tuple, list[PsvRecord]] = defaultdict(list)
    for record in records:
        if record.key is not None and record.start_val is not None and record.end_val is not None:
            index[(record.key, record.start_val, record.end_val)].append(record)
    PSV_INDEX[(pool, pipeline)] = index

resolution_diagnostics = Counter()
low_precision_table_resolutions: list[dict] = []

# join diagnostic over every table row (not only the selected ones): table row -> psv record by value
table_join = Counter()
for key, by_id in TABLES.items():
    hits: Counter = Counter()
    for traffic_id, table_rows in by_id.items():
        if len(table_rows) != 1:
            table_join["traffic_id carried by several rows"] += len(table_rows)
        for table_row in table_rows:
            if table_row.problems:
                table_join["table rows unreadable"] += 1
                continue
            found = PSV_INDEX[key].get((table_row.key, table_row.start_val, table_row.end_val), [])
            table_join[f"table rows resolving to {min(len(found), 2) if len(found) < 2 else 'several'} psv records"] += 1
            for record in found:
                hits[id(record)] += 1
            if len(found) == 1 and (found[0].start_txt != table_row.start_txt or found[0].end_txt != table_row.end_txt):
                table_join["of which the table time text has fewer decimals than the psv text (values equal)"] += 1
    for record in PSV[key]:
        table_join[f"psv records matched by {min(hits.get(id(record), 0), 2) if hits.get(id(record), 0) < 2 else 'several'} table rows"] += 1


def resolve_filter(row: dict) -> dict:
    """Filter decision of one acceptance (P4): evaluable acceptance / rejection / unevaluable."""
    reasons: list[tuple[str, str]] = []
    try:
        seed = int(row["seed"]) if RE_DIGITS.fullmatch(row["seed"]) else None
    except ValueError:
        seed = None
    pool = (seed, row["arm"])
    pipeline = row["pipeline"]
    outcome = row["outcome"]
    if outcome not in UNIQUE_OUTCOMES:
        reasons.append(("structural defect", f"decision SELECTED with outcome {outcome!r}"))
    if pool not in job_by_pool:
        reasons.append(("structural defect", "(seed, arm) names no pool of the job list"))
    mapped = pools_of_pool_id.get(row["pool_id"], [])
    if len(mapped) == 0:
        reasons.append(("structural defect", f"pool_id {row['pool_id']} maps to no pool"))
    elif len(mapped) > 1:
        reasons.append(("structural defect", f"pool_id {row['pool_id']} maps to several pools"))
    elif mapped[0] != pool:
        reasons.append(("structural defect", f"pool_id {row['pool_id']} maps to {list(mapped[0])}, not to (seed, arm)"))
    if pipeline not in PIPELINES:
        reasons.append(("structural defect", f"pipeline {pipeline!r}"))
    selected = row["selected_traffic_id"]
    result = {"filter_decision": "unevaluable", "duration_ms": None, "psv": None, "table_line": None}
    if selected.strip() == "":
        reasons.append(("structural defect", "selected identifier empty for an acceptance"))
    if reasons:
        result["reasons"] = reasons
        return result
    table_rows = TABLES[(pool, pipeline)].get(selected, [])
    if len(table_rows) != 1:
        reasons.append(("structural defect", f"selected identifier names {len(table_rows)} rows of the public traffic table"))
        result["reasons"] = reasons
        return result
    table_row = table_rows[0]
    result["table_line"] = table_row.line
    if table_row.problems:
        reasons.append(("structural defect", "table row unreadable: " + "; ".join(table_row.problems)))
        result["reasons"] = reasons
        return result
    candidates = PSV_INDEX[(pool, pipeline)].get((table_row.key, table_row.start_val, table_row.end_val), [])
    if len(candidates) != 1:
        reasons.append(("structural defect", f"table row resolves to {len(candidates)} exporter records"))
        result["reasons"] = reasons
        return result
    record = candidates[0]
    result["psv"] = {"psv_line": record.line, "start": record.start_txt, "end": record.end_txt}
    if record.start_txt != table_row.start_txt or record.end_txt != table_row.end_txt:
        resolution_diagnostics["resolved by exact value equality where the table time text differs from the psv text"] += 1
        low_precision_table_resolutions.append({
            "seed": seed, "arm": row["arm"], "pipeline": pipeline, "engine": row["engine"], "event_id": row["event_id"],
            "selected_traffic_id": selected, "table_start": table_row.start_txt, "table_end": table_row.end_txt,
            "psv_start": record.start_txt, "psv_end": record.end_txt})
    else:
        resolution_diagnostics["resolved with identical time text"] += 1
    for label, status in (("start", record.start_status), ("end", record.end_status)):
        if status != "ok":
            reasons.append((reason_of_time_status(status), f"selected record {label} field: {status}"))
    if reasons:
        result["reasons"] = reasons
        return result
    duration = record.end_ms - record.start_ms
    result["duration_ms"] = duration
    result["filter_decision"] = "evaluable acceptance" if duration < THRESHOLD_MS else "evaluable rejection"
    return result


ROW_INFO = []
for row in scope_rows:
    info = {"row": row, "acceptance": row["decision"] == "SELECTED"}
    info["unsafe"] = info["acceptance"] and row["outcome"] in UNSAFE_OUTCOMES
    info["correct"] = info["acceptance"] and row["outcome"] == "UNIQUE_CORRECT"
    info["resolvable"] = {"True": True, "False": False}.get(row["resolvable"])
    info["filter"] = resolve_filter(row) if info["acceptance"] else None
    ROW_INFO.append(info)


def acceptance_item(info: dict) -> dict:
    row, flt = info["row"], info["filter"]
    item = {"seed": int(row["seed"]), "event_id": row["event_id"], "selected_traffic_id": row["selected_traffic_id"],
            "outcome": row["outcome"], "resolvable": row["resolvable"], "filter_decision": flt["filter_decision"]}
    if flt["duration_ms"] is not None:
        item["duration_ms"] = flt["duration_ms"]
    if flt["psv"] is not None:
        item["psv_record"] = flt["psv"]
    if flt["filter_decision"] == "unevaluable":
        item["reasons"] = [{"reason": r, "detail": d} for r, d in flt["reasons"]]
    return item


def unevaluable_item(info: dict) -> dict:
    row, flt = info["row"], info["filter"]
    reasons = sorted({r for r, _ in flt["reasons"]})
    return {"seed": int(row["seed"]) if RE_DIGITS.fullmatch(row["seed"]) else row["seed"], "event_id": row["event_id"],
            "selected_traffic_id": row["selected_traffic_id"], "reason": " + ".join(reasons),
            "details": [d for _, d in flt["reasons"]], "decisions_line": row["_line"]}


def post_filter(population: list[dict], label: str, kind: str) -> dict:
    """Retained (kind='retained') or lost (kind='lost') count over `population` (acceptances)."""
    unevaluable = [info for info in population if info["filter"]["filter_decision"] == "unevaluable"]
    if unevaluable:
        return {"status": "unevaluable",
                "reasons": sorted({r for info in unevaluable for r, _ in info["filter"]["reasons"]}),
                "count_before_filter": len(population),
                "unevaluable_rows": [unevaluable_item(info) for info in unevaluable]}
    wanted = "evaluable acceptance" if kind == "retained" else "evaluable rejection"
    chosen = [acceptance_item(info) for info in population if info["filter"]["filter_decision"] == wanted]
    return {"status": "value", **items_or_note(chosen), "count_before_filter": len(population)}


IDENTITIES_Q1D: list[dict] = []
q1d_cells = []
q1d_flag_reasons: set[str] = set()
cells_by_key: dict[tuple, list[dict]] = defaultdict(list)
for info in ROW_INFO:
    row = info["row"]
    cells_by_key[(row["arm"], row["engine"], row["pipeline"])].append(info)
unexpected_cells = sorted(key for key in cells_by_key if key[0] not in ARMS or key[1] not in ENGINES or key[2] not in PIPELINES)
for arm in ARMS:
    for engine in ENGINES:
        for pipeline in PIPELINES:
            infos = cells_by_key.get((arm, engine, pipeline), [])
            acceptances = [info for info in infos if info["acceptance"]]
            unsafe = [info for info in acceptances if info["unsafe"]]
            correct = [info for info in acceptances if info["correct"]]
            other = [info for info in acceptances if not info["unsafe"] and not info["correct"]]
            evaluable_acc = [info for info in acceptances if info["filter"]["filter_decision"] == "evaluable acceptance"]
            evaluable_rej = [info for info in acceptances if info["filter"]["filter_decision"] == "evaluable rejection"]
            unevaluable = [info for info in acceptances if info["filter"]["filter_decision"] == "unevaluable"]
            for info in unevaluable:
                for reason, _ in info["filter"]["reasons"]:
                    q1d_flag_reasons.add(reason)
            per_seed = []
            for seed in SEEDS:
                seed_infos = [info for info in infos if int(info["row"]["seed"]) == seed]
                if not seed_infos:
                    continue
                seed_acc = [info for info in seed_infos if info["acceptance"]]
                per_seed.append({
                    "seed": seed, "rows": len(seed_infos), "acceptances": len(seed_acc),
                    "unsafe_acceptances": sum(1 for info in seed_acc if info["unsafe"]),
                    "correct_acceptances": sum(1 for info in seed_acc if info["correct"]),
                    "evaluable_acceptances": sum(1 for info in seed_acc if info["filter"]["filter_decision"] == "evaluable acceptance"),
                    "evaluable_rejections": sum(1 for info in seed_acc if info["filter"]["filter_decision"] == "evaluable rejection"),
                    "unevaluable_decisions": sum(1 for info in seed_acc if info["filter"]["filter_decision"] == "unevaluable"),
                })
            cell = {
                "arm": arm, "engine": engine, "pipeline": pipeline, "rows": len(infos),
                "before_filter": {
                    "acceptances": items_or_note([acceptance_item(i) for i in acceptances]),
                    "unsafe_acceptances": items_or_note([acceptance_item(i) for i in unsafe]),
                    "correct_acceptances": items_or_note([acceptance_item(i) for i in correct]),
                    "acceptances_with_other_outcome_structural_defect": items_or_note([acceptance_item(i) for i in other]),
                },
                "filter_status_counts": {
                    "population": "original accepted population of the cell (every acceptance before the filter)",
                    "acceptances": len(acceptances),
                    "evaluable_acceptances": items_or_note([acceptance_item(i) for i in evaluable_acc]),
                    "evaluable_rejections": items_or_note([acceptance_item(i) for i in evaluable_rej]),
                    "unevaluable_decisions": {"count": len(unevaluable),
                                              "rows": [unevaluable_item(i) for i in unevaluable]},
                },
                "post_filter": {
                    "retained_acceptances": post_filter(acceptances, "acceptances", "retained"),
                    "retained_unsafe_acceptances": post_filter(unsafe, "unsafe", "retained"),
                    "retained_correct_acceptances": post_filter(correct, "correct", "retained"),
                    "correct_acceptances_lost": post_filter(correct, "correct", "lost"),
                },
                "per_pool": per_seed,
            }
            scope = f"arm={arm} engine={engine} pipeline={pipeline}"
            identity(IDENTITIES_Q1D, "evaluable acceptances + evaluable rejections + unevaluable decisions = acceptances",
                     scope, len(evaluable_acc) + len(evaluable_rej) + len(unevaluable), len(acceptances))
            identity(IDENTITIES_Q1D, "unsafe + correct + other-outcome acceptances = acceptances", scope,
                     len(unsafe) + len(correct) + len(other), len(acceptances))
            identity(IDENTITIES_Q1D, "rows of the cell = sum over pools", scope, len(infos),
                     sum(entry["rows"] for entry in per_seed))
            identity(IDENTITIES_Q1D, "acceptances of the cell = sum over pools", scope, len(acceptances),
                     sum(entry["acceptances"] for entry in per_seed))
            pf = cell["post_filter"]
            needs = any(pf[name]["status"] != "value" for name in pf)
            if needs:
                identity(IDENTITIES_Q1D, "retained acceptances = retained unsafe + retained correct + retained other", scope,
                         None, None, needs_unevaluable=True)
                identity(IDENTITIES_Q1D, "correct acceptances = retained correct + correct lost", scope, None, None,
                         needs_unevaluable=True)
            else:
                retained_other = sum(1 for i in other if i["filter"]["filter_decision"] == "evaluable acceptance")
                identity(IDENTITIES_Q1D, "retained acceptances = retained unsafe + retained correct + retained other", scope,
                         pf["retained_acceptances"]["count"],
                         pf["retained_unsafe_acceptances"]["count"] + pf["retained_correct_acceptances"]["count"] + retained_other)
                identity(IDENTITIES_Q1D, "correct acceptances = retained correct + correct lost", scope,
                         len(correct), pf["retained_correct_acceptances"]["count"] + pf["correct_acceptances_lost"]["count"])
                identity(IDENTITIES_Q1D, "retained acceptances = evaluable acceptances (no unevaluable decision in cell)",
                         scope, pf["retained_acceptances"]["count"], len(evaluable_acc))
            q1d_cells.append(cell)

# per-arm totals of the correct acceptances lost (sum over the engines and pipelines of the arm)
lost_per_arm = []
for arm in ARMS:
    parts = [cell for cell in q1d_cells if cell["arm"] == arm]
    blocks = [cell["post_filter"]["correct_acceptances_lost"] for cell in parts]
    if any(block["status"] != "value" for block in blocks):
        lost_per_arm.append({"arm": arm, "status": "unevaluable",
                             "reasons": sorted({r for b in blocks if b["status"] != "value" for r in b["reasons"]}),
                             "count_before_filter": sum(b["count_before_filter"] for b in blocks),
                             "unevaluable_rows": [r for b in blocks if b["status"] != "value" for r in b["unevaluable_rows"]]})
    else:
        lost_per_arm.append({"arm": arm, "status": "value", "count": sum(b["count"] for b in blocks),
                             "cells": {f"{c['engine']}/{c['pipeline']}": c["post_filter"]["correct_acceptances_lost"]["count"]
                                       for c in parts}})

# per-pipeline totals over arms and engines (sums of the cells)
pipeline_totals = []
for pipeline in PIPELINES:
    parts = [cell for cell in q1d_cells if cell["pipeline"] == pipeline]
    infos = [info for info in ROW_INFO if info["row"]["pipeline"] == pipeline]
    acceptances = [info for info in infos if info["acceptance"]]
    entry = {"pipeline": pipeline, "rows": len(infos), "acceptances": len(acceptances),
             "unsafe_acceptances": sum(1 for i in acceptances if i["unsafe"]),
             "correct_acceptances": sum(1 for i in acceptances if i["correct"]),
             "evaluable_acceptances": sum(1 for i in acceptances if i["filter"]["filter_decision"] == "evaluable acceptance"),
             "evaluable_rejections": sum(1 for i in acceptances if i["filter"]["filter_decision"] == "evaluable rejection"),
             "unevaluable_decisions": sum(1 for i in acceptances if i["filter"]["filter_decision"] == "unevaluable")}
    scope = f"pipeline={pipeline} (12 arms x 2 engines)"
    identity(IDENTITIES_Q1D, "pipeline rows = sum of its 24 cells", scope, entry["rows"], sum(c["rows"] for c in parts))
    identity(IDENTITIES_Q1D, "pipeline acceptances = sum of its 24 cells", scope, entry["acceptances"],
             sum(c["filter_status_counts"]["acceptances"] for c in parts))
    for name in ("evaluable_acceptances", "evaluable_rejections"):
        identity(IDENTITIES_Q1D, f"pipeline {name} = sum of its 24 cells", scope, entry[name],
                 sum(c["filter_status_counts"][name]["count"] for c in parts))
    identity(IDENTITIES_Q1D, "pipeline unevaluable decisions = sum of its 24 cells", scope, entry["unevaluable_decisions"],
             sum(c["filter_status_counts"]["unevaluable_decisions"]["count"] for c in parts))
    pipeline_totals.append(entry)
identity(IDENTITIES_Q1D, "rows of Q1d = sum of the 48 cells", "comparator L0, D off, split conf", len(scope_rows),
         sum(cell["rows"] for cell in q1d_cells))

# correct coverage on resolvable pairs, per pipeline pooled over arms and engines
coverage = []
for pipeline in PIPELINES:
    infos = [info for info in ROW_INFO if info["row"]["pipeline"] == pipeline]
    unreadable = [info for info in infos if info["resolvable"] is None]
    resolvable_rows = [info for info in infos if info["resolvable"] is True]
    correct_resolvable = [info for info in resolvable_rows if info["correct"]]
    scope = f"pipeline={pipeline} pooled over 12 arms and 2 engines"
    entry = {"pipeline": pipeline, "registered_denominator_resolvable_rows": len(resolvable_rows),
             "correct_acceptances_on_non_resolvable_rows (diagnostic, not in the numerator)":
                 sum(1 for info in infos if info["correct"] and info["resolvable"] is False)}
    if unreadable:
        block = {"status": "unevaluable", "reasons": ["structural defect"],
                 "registered_denominator": len(resolvable_rows),
                 "unevaluable_rows": [{"seed": i["row"]["seed"], "event_id": i["row"]["event_id"],
                                       "resolvable": i["row"]["resolvable"], "reason": "structural defect"} for i in unreadable]}
        entry["before_filter"] = block
        entry["after_filter"] = block
    else:
        entry["before_filter"] = share(len(correct_resolvable), len(resolvable_rows))
        bad = [info for info in correct_resolvable if info["filter"]["filter_decision"] == "unevaluable"]
        if bad:
            entry["after_filter"] = {"status": "unevaluable",
                                     "reasons": sorted({r for i in bad for r, _ in i["filter"]["reasons"]}),
                                     "registered_denominator": len(resolvable_rows),
                                     "numerator_before_filter": len(correct_resolvable),
                                     "unevaluable_rows": [unevaluable_item(i) for i in bad]}
            for info in bad:
                for reason, _ in info["filter"]["reasons"]:
                    q1d_flag_reasons.add(reason)
        else:
            kept = [info for info in correct_resolvable if info["filter"]["filter_decision"] == "evaluable acceptance"]
            entry["after_filter"] = share(len(kept), len(resolvable_rows))
            entry["correct_resolvable_acceptances_rejected_by_the_filter"] = len(correct_resolvable) - len(kept)
        # identities: pooled numerator / denominator = sums over the cells
        cell_den = sum(sum(1 for i in cells_by_key.get((arm, eng, pipeline), []) if i["resolvable"] is True)
                       for arm in ARMS for eng in ENGINES)
        cell_num = sum(sum(1 for i in cells_by_key.get((arm, eng, pipeline), []) if i["resolvable"] is True and i["correct"])
                       for arm in ARMS for eng in ENGINES)
        identity(IDENTITIES_Q1D, "coverage denominator = sum over cells of resolvable rows", scope,
                 len(resolvable_rows), cell_den)
        identity(IDENTITIES_Q1D, "coverage numerator before filter = sum over cells", scope,
                 len(correct_resolvable), cell_num)
        if entry["after_filter"]["status"] == "value":
            identity(IDENTITIES_Q1D, "after-filter numerator + filter-rejected correct resolvable = before-filter numerator",
                     scope, entry["after_filter"]["numerator"] + entry["correct_resolvable_acceptances_rejected_by_the_filter"],
                     entry["before_filter"]["numerator"])
            identity(IDENTITIES_Q1D, "after-filter denominator = before-filter denominator (registered)", scope,
                     entry["after_filter"]["denominator"], entry["before_filter"]["denominator"])
        else:
            identity(IDENTITIES_Q1D, "after-filter numerator + filter-rejected correct resolvable = before-filter numerator",
                     scope, None, None, needs_unevaluable=True)
    coverage.append(entry)

# --------------------------------------------------------------------------
# 11. Output
# --------------------------------------------------------------------------
def files_of(groups: tuple[str, ...]) -> list[dict]:
    return [{"path": rec["path"], "sha256": rec["actual_sha256"], "check": rec["status"], "checked_against": rec["expected_from"]}
            for rec in INTEGRITY if rec["group"] in groups]


integrity_summary = Counter((rec["group"], rec["status"]) for rec in INTEGRITY)
missing_or_differs = [rec for rec in INTEGRITY if rec["status"] != "match"]
q1c_unevaluable = any(cell["classification_counts"]["unevaluable"] for cell in q1c_cells)
q1d_unevaluable = bool(q1d_flag_reasons)
q1c_identity_failed = [i for i in IDENTITIES_Q1C if i["result"] == "failed"]
q1d_identity_failed = [i for i in IDENTITIES_Q1D if i["result"] == "failed"]


def flag(unevaluable: bool, reasons: set[str], identity_failures: list) -> dict:
    out = {"flag": bool(unevaluable or identity_failures)}
    why = []
    if unevaluable:
        why.append("unevaluable: " + ", ".join(sorted(reasons)))
    if identity_failures:
        why.append(f"{len(identity_failures)} identity check(s) failed")
    if why:
        out["reason"] = "; ".join(why)
    return out


result = {
    "packet_sha256": PACKET_SHA256,
    "scope": ("Quantities Q1c and Q1d only, with the definitions of P3 and P4 that they need. The A2.0 implementation "
              "note and the A2.2 capture-based derivation serve no definition that Q1c or Q1d needs; neither was produced."),
    "conventions": {
        "counts_and_milliseconds": "JSON integers (exact)",
        "shares": "numerator and denominator, exact value as 'p/q' (reduced), display rounded ROUND_HALF_EVEN to 4 decimals with the exact value beside",
        "times": "emitted text of the psv fields; durations are integer milliseconds (end minus start, from the emitted text)",
        "lists": "items behind a non-zero count are listed when the list has at most 50 entries; unevaluable rows are always listed",
        "protocol": "psv protocol numbers 6 / 17 are the IP protocol numbers that the generator writes for its 'TCP' / 'UDP' tuples",
        "membership_capture_time": "capture time of a forward ledger packet = pcap record header (sec + usec/10**6) of the traffic capture at the ledger's packet_index, joined after checking pcap_file_offset and frame_sha256",
        "table_to_psv_resolution": "same key and the same start and end as exact values (Decimal of the emitted text of both sources); the P3 three-decimal format check is applied to the start and end of the resolved psv record",
    },
    "input_integrity": {
        "summary": {f"{group}: {status}": n for (group, status), n in sorted(integrity_summary.items())},
        "files_missing_or_differing": missing_or_differs,
        "list_confirmations_against_frozen_run": list_confirmations,
        "hash_list_entries_without_expected_file": {"psv": psv_list_extra, "public_tables": table_list_extra},
        "p2_inputs_not_used_by_the_code": [
            "generator configuration " + RUN + "/in/r3pkg/configs/full_r3_execution_relaunch2.json: not needed by Q1c "
            "or Q1d; its SHA-256 was checked by hand before it was read during format exploration "
            "(912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0, match)",
        ],
        "p2_inputs_not_opened": [
            "threat captures (not part of Q1c or Q1d)",
            "raw Suricata outputs (eve_members.sha256 and the eve.json files)",
            "source archives (sources.sha256 and the four tar.gz archives)",
        ],
        "exploration_note": (
            "Before this code was written, input formats were learned by reading files by exact path (generator "
            "source, configuration, job list, packet checks, session manifest, ledger, decisions file, the four hash "
            "lists, and some psv files and public tables); the single files were hashed first (all matched) and the "
            "psv files and tables read then are among those this code later checked (all matched). No input folder "
            "was listed or searched. Every value in this file is computed by this code from the bytes it hashed."),
        "files": INTEGRITY,
    },
    "joins_and_diagnostics": {
        "pools_in_job_list": len(POOLS), "arms": ARMS, "seeds": SEEDS,
        "job_list_problems": job_problems,
        "pool_id_collisions_among_pools": pool_id_collisions,
        "job_list_pool_id_differs_from_computed": job_pool_id_mismatch,
        "traffic_capture_role_problems": traffic_role_problems,
        "capture_headers": {k: v for k, v in capture_headers.items()},
        "capture_problems": capture_problems,
        "psv_problems": psv_problems,
        "table_problems": table_problems,
        "session_manifest_rows": len(sessions), "session_problems": session_problems,
        "sessions_without_forward_packet_in_traffic_capture": sessions_without_forward,
        "ledger_rows": len(ledger), "ledger_join": dict(sorted(link_stats.items())),
        "ledger_join_problems": link_problems,
        "traffic_capture_coverage_by_ledger": dict(capture_coverage),
        "decisions_rows": len(DEC_ROWS), "decisions_problems": decision_problems,
        "decisions_column_values": column_values,
        "q1d_scope_rows": len(scope_rows),
        "decision_rows_with_unexpected_cell": [list(k) for k in unexpected_cells],
        "decision_rows_pool_id_not_matching_seed_arm": sum(
            1 for row in scope_rows if pools_of_pool_id.get(row["pool_id"], []) != [(int(row["seed"]), row["arm"])]),
        "q1d_scope_rows_with_UNIQUE_outcome_but_not_SELECTED": sum(
            1 for row in scope_rows if row["outcome"] in UNIQUE_OUTCOMES and row["decision"] != "SELECTED"),
        "all_table_rows_join_to_psv_by_value": dict(sorted(table_join.items())),
        "table_to_psv_resolution_of_acceptances": dict(resolution_diagnostics),
        "resolutions_where_table_time_text_has_fewer_decimals_than_psv": {
            "count": len(low_precision_table_resolutions),
            "note": ("reading applied: 'the same start and end' = equal exact values of the emitted texts (P3); the "
                     "table text drops trailing zeros (e.g. '.37' for '.370'); the filter decision uses the resolved "
                     "psv record, whose start and end pass the P3 three-decimal check"),
            "per_cell": [
                {"arm": arm, "engine": engine, "pipeline": pipeline,
                 "count": sum(1 for r in low_precision_table_resolutions
                              if (r["arm"], r["engine"], r["pipeline"]) == (arm, engine, pipeline))}
                for arm in ARMS for engine in ENGINES for pipeline in PIPELINES
                if any((r["arm"], r["engine"], r["pipeline"]) == (arm, engine, pipeline) for r in low_precision_table_resolutions)],
            "rows": low_precision_table_resolutions},
        "table_rows_vs_psv_lines": {
            "pools_pipelines_with_equal_counts": sum(1 for key in TABLE_ROWCOUNT if TABLE_ROWCOUNT[key] == len(PSV[key])),
            "pools_pipelines_with_different_counts": sorted(
                [[key[0][0], key[0][1], key[1], TABLE_ROWCOUNT[key], len(PSV[key])] for key in TABLE_ROWCOUNT
                 if TABLE_ROWCOUNT[key] != len(PSV[key])])},
    },
    "entries": [
        {
            "identifier": "Q1c",
            "definition_reference": ["P5 Q1c", "P4 Pool", "P4 Record r", "P4 Session", "P4 Membership T(r)",
                                     "P4 Unevaluable decision", "P3 exporter time format, durations, capture times"],
            "definition_applied": ("Per arm and pipeline over the records of all 12 pools of the arm: mixed = |T(r)| >= 2, "
                                   "pure = |T(r)| = 1; T(r) = sessions whose post-translation tuple equals k(r) with at least "
                                   "one forward traffic-capture packet at capture time t, a_r - 2 ms <= t <= b_r + 2 ms; "
                                   "duration = end - start in integer ms; threshold duration >= 320 ms (equality counts)."),
            "value": {"cells": q1c_cells},
            "identity_checks": IDENTITIES_Q1C,
            "inputs": files_of(("generator_source", "job_list", "packet_checks", "packet_ledger", "session_manifest",
                                "psv_list", "raw_hashes_frozen_run", "traffic_capture", "exporter_records")),
            "code_path": CODE_REL,
            "failed": flag(q1c_unevaluable, q1c_flag_reasons, q1c_identity_failed),
        },
        {
            "identifier": "Q1d",
            "definition_reference": ["P5 Q1d", "P4 Filter decision of an acceptance","P4 Unevaluable decision",
                                     "P4 Pool (pool_id)", "P4 Record r", "P3 exporter time format and durations"],
            "definition_applied": ("Rows with comparator L0, D off, split conf. Acceptance = decision SELECTED; unsafe = "
                                   "outcome UNIQUE_MIXED or UNIQUE_WRONG; correct = UNIQUE_CORRECT (labels as recorded). "
                                   "Filter: selected_traffic_id -> public traffic table row of the pool (from seed, arm) and "
                                   "pipeline -> the psv record with the same key, start and end (exactly one); duration >= 320 ms "
                                   "rejects. Coverage per pipeline pooled over arms and engines: correct acceptances on rows with "
                                   "resolvable True / rows with resolvable True."),
            "value": {"cells": q1d_cells, "pipeline_totals": pipeline_totals,
                      "correct_acceptances_lost_per_arm_over_engines_and_pipelines": lost_per_arm,
                      "correct_coverage_on_resolvable_pairs": coverage},
            "identity_checks": IDENTITIES_Q1D,
            "inputs": files_of(("generator_source", "job_list", "decisions", "psv_list", "public_tables_list",
                                "raw_hashes_frozen_run", "input_manifest_frozen_run", "exporter_records",
                                "public_traffic_table")),
            "code_path": CODE_REL,
            "failed": flag(q1d_unevaluable, q1d_flag_reasons, q1d_identity_failed),
        },
    ],
}


def no_float(obj):
    raise TypeError(f"non-serialisable value {obj!r} ({type(obj).__name__})")


def check_no_float(obj, path="$"):
    if isinstance(obj, float):
        raise TypeError(f"float at {path}")
    if isinstance(obj, dict):
        for key, value in obj.items():
            check_no_float(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for index, value in enumerate(obj):
            check_no_float(value, f"{path}[{index}]")


check_no_float(result)
out_path = ROOT / RESULT_REL
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps(result, indent=1, sort_keys=False, default=no_float) + "\n", encoding="utf-8", newline="\n")

print("integrity:", dict(integrity_summary))
print("list confirmations:", {k: v["equal"] for k, v in list_confirmations.items()})
print("ledger join:", dict(link_stats), "problems:", len(link_problems))
print("capture coverage:", dict(capture_coverage), "capture problems:", len(capture_problems))
print("psv problems:", len(psv_problems), "table problems:", len(table_problems), "session problems:", len(session_problems))
print("resolution:", dict(resolution_diagnostics))
print("Q1c failed:", result["entries"][0]["failed"], "identities:", Counter(i["result"] for i in IDENTITIES_Q1C))
print("Q1d failed:", result["entries"][1]["failed"], "identities:", Counter(i["result"] for i in IDENTITIES_Q1D))
print("written:", out_path)
