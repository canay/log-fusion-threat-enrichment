#!/usr/bin/env python3
"""Independent cross-check of the Q1c and Q1d counts in out/recount/R_items.json.

Written differently from recount_q1c_q1d.py on purpose: capture times and exporter times
are integer microseconds / milliseconds (no Fraction), membership is a plain scan, the
table -> psv resolution is a dict lookup on Decimal values.  Every file it reads is first
re-hashed and compared with the SHA-256 recorded in R_items.json (input_integrity.files).
It writes nothing; it prints the number of mismatches.

Run:  python -B -I <this file>
"""
from __future__ import annotations

import collections
import csv
import hashlib
import io
import json
import struct
from decimal import Decimal
from pathlib import Path

ROOT = Path(r"<project>")
OUT_REL = "<runs>/third_count"
RUN = "<runs>/matched_coverage_comparison"
result = json.loads((ROOT / OUT_REL / "out/recount/R_items.json").read_text(encoding="utf-8"))
recorded = {f["path"]: f["actual_sha256"] for f in result["input_integrity"]["files"] if f["status"] == "match"}
hash_failures = []


def read(rel: str) -> bytes:
    data = (ROOT / rel).read_bytes()
    if hashlib.sha256(data).hexdigest().upper() != recorded.get(rel):
        hash_failures.append(rel)
    return data


jobs = json.loads(read(RUN + "/in/corpus/inputs/jobs.json"))
manifest = json.loads(read(RUN + "/in/corpus/private/session_manifest.json"), parse_float=Decimal)
ledger = json.loads(read(RUN + "/in/corpus/private/packet_ledger.json"), parse_float=Decimal)
proto_number = {"TCP": 6, "UDP": 17}
post = {}
for s in manifest:
    p = s["post"]
    post[(s["seed"], s["arm"], s["session_id"])] = (p["src_ip"], p["src_port"], p["dest_ip"], p["dest_port"], proto_number[p["proto"]])
capture_us = {}
for job in jobs:
    data = read(RUN + "/in/corpus/" + job["traffic_pcap"])
    offset, times = 24, []
    while offset < len(data):
        sec, usec, incl, _orig = struct.unpack_from("<IIII", data, offset)
        times.append(sec * 1_000_000 + usec)
        offset += 16 + incl
    capture_us[(job["seed"], job["arm"])] = times
forward = collections.defaultdict(list)
for row in ledger:
    if row["surface"] == "traffic" and row["direction"] == "forward":
        pool = (row["seed"], row["arm"])
        key = post[pool + (row["session_id"],)]
        forward[pool + (key,)].append((capture_us[pool][row["packet_index"] - 1], row["session_id"]))
classes = collections.Counter()
durations = collections.defaultdict(list)
record_duration = {}
for job in jobs:
    for pl in ("f1", "f2"):
        text = read(f"{RUN}/in/r3run/raw/{job['seed']}/{job['arm']}/{pl}/nfdump_private.psv").decode("ascii")
        for line in text.splitlines():
            f = [x.strip() for x in line.split("|")]
            start_ms, end_ms = int(f[0].replace(".", "")), int(f[1].replace(".", ""))
            key = (f[2], int(f[4]), f[3], int(f[5]), int(f[6]))
            members = {sid for us, sid in forward.get((job["seed"], job["arm"], key), [])
                       if (start_ms - 2) * 1000 <= us <= (end_ms + 2) * 1000}
            cls = "mixed" if len(members) > 1 else ("pure" if members else "non")
            classes[(job["arm"], pl.upper(), cls)] += 1
            if cls != "non":
                durations[(job["arm"], pl.upper(), cls)].append(end_ms - start_ms)
            record_duration[(job["seed"], job["arm"], pl.upper(), f[2], f[4], f[3], f[5], {"6": "TCP", "17": "UDP"}[f[6]],
                             Decimal(f[0]), Decimal(f[1]))] = end_ms - start_ms
mismatches = 0
for cell in result["entries"][0]["value"]["cells"]:
    for cls in ("mixed", "pure"):
        ds = durations.get((cell["arm"], cell["pipeline"], cls), [])
        mine = (len(ds), min(ds) if ds else None, max(ds) if ds else None, sum(1 for d in ds if d >= 320))
        block = cell[cls + "_records"]
        theirs = (block["class_size"]["count"], block["min_duration_ms"].get("value_ms"),
                  block["max_duration_ms"].get("value_ms"), block["count_duration_at_least_320ms"]["count"])
        if mine != theirs:
            mismatches += 1
            print("Q1c mismatch", cell["arm"], cell["pipeline"], cls, mine, theirs)
    if classes[(cell["arm"], cell["pipeline"], "non")] != cell["classification_counts"]["non_member"]:
        mismatches += 1
        print("Q1c non-member mismatch", cell["arm"], cell["pipeline"])
tables = {}
for job in jobs:
    pid = hashlib.sha256(f"pool:{job['seed']}:{job['arm']}".encode("ascii")).hexdigest().upper()[:20]
    for pl in ("F1", "F2"):
        text = read(f"{RUN}/in/r3analysis/public_inputs/{pid}/traffic_{pl}.csv").decode("utf-8")
        for r in csv.DictReader(io.StringIO(text, newline="")):
            tables[(job["seed"], job["arm"], pl, r["traffic_id"])] = r
counts = collections.Counter()
coverage = collections.Counter()
text = read(RUN + "/out/a1/results/decisions_evaluated.csv").decode("utf-8")
for r in csv.DictReader(io.StringIO(text, newline="")):
    if (r["comparator"], r["D"], r["split"]) != ("L0", "off", "conf"):
        continue
    cell = (r["arm"], r["engine"], r["pipeline"])
    resolvable = r["resolvable"] == "True"
    coverage[(r["pipeline"], "den")] += resolvable
    if r["decision"] != "SELECTED":
        continue
    t = tables[(int(r["seed"]), r["arm"], r["pipeline"], r["selected_traffic_id"])]
    d = record_duration[(int(r["seed"]), r["arm"], r["pipeline"], t["src_ip"], t["src_port"], t["dest_ip"], t["dest_port"],
                         t["proto"], Decimal(t["start_epoch"]), Decimal(t["end_epoch"]))]
    keep = d < 320
    counts[cell + ("acc",)] += 1
    counts[cell + ("keep" if keep else "rej",)] += 1
    if r["outcome"] == "UNIQUE_CORRECT":
        counts[cell + ("cor",)] += 1
        counts[cell + ("rcor" if keep else "lost",)] += 1
        if resolvable:
            coverage[(r["pipeline"], "before")] += 1
            coverage[(r["pipeline"], "after")] += keep
    elif r["outcome"] in ("UNIQUE_MIXED", "UNIQUE_WRONG"):
        counts[cell + ("uns",)] += 1
        counts[cell + ("runs",)] += keep
for cell in result["entries"][1]["value"]["cells"]:
    key = (cell["arm"], cell["engine"], cell["pipeline"])
    b, f, p = cell["before_filter"], cell["filter_status_counts"], cell["post_filter"]
    theirs = (b["acceptances"]["count"], b["unsafe_acceptances"]["count"], b["correct_acceptances"]["count"],
              f["evaluable_acceptances"]["count"], f["evaluable_rejections"]["count"], p["retained_acceptances"]["count"],
              p["retained_unsafe_acceptances"]["count"], p["retained_correct_acceptances"]["count"],
              p["correct_acceptances_lost"]["count"])
    mine = tuple(counts[key + (x,)] for x in ("acc", "uns", "cor", "keep", "rej", "keep", "runs", "rcor", "lost"))
    if mine != theirs:
        mismatches += 1
        print("Q1d mismatch", key, mine, theirs)
for entry in result["entries"][1]["value"]["correct_coverage_on_resolvable_pairs"]:
    pl = entry["pipeline"]
    mine = (coverage[(pl, "before")], coverage[(pl, "after")], coverage[(pl, "den")])
    theirs = (entry["before_filter"]["numerator"], entry["after_filter"]["numerator"], entry["before_filter"]["denominator"])
    if mine != theirs:
        mismatches += 1
        print("coverage mismatch", pl, mine, theirs)
print(f"files re-hashed with a mismatch: {len(hash_failures)}")
print(f"cross-check mismatches: {mismatches}")
