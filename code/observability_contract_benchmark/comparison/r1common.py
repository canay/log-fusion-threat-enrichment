"""Shared, truth-blind utilities for MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3 (protocol fb4b7dfb).

Information classes (protocol 0.4): this module reads PUBLIC inputs only
(contract, threat tables, traffic tables) plus the seed split of the harness
job list. It never returns an arm label, a nonce or any truth field. The L0
rule primitives are imported unchanged from the submitted paper's analysis
code (in/src/analyze_full_r3.py).
"""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import json
import math
import os
import socket
import struct
import time
from pathlib import Path
from typing import Any

RUN = Path(__file__).resolve().parents[1]
PUBLIC = RUN / "in" / "r3analysis" / "public_inputs"
CORPUS = RUN / "in" / "corpus"
# R1_OUT / R1_LOGS redirect a local development test away from the canonical run outputs.
OUT = Path(os.environ["R1_OUT"]) if os.environ.get("R1_OUT") else RUN / "out"
LOGS = Path(os.environ["R1_LOGS"]) if os.environ.get("R1_LOGS") else RUN / "logs"

DEV_SEEDS = tuple(range(20260901, 20260907))
CONF_SEEDS = tuple(range(20260907, 20260913))
DEV_GROUPS = {"G1": (20260901, 20260902), "G2": (20260903, 20260904), "G3": (20260905, 20260906)}
ENGINES = ("T1", "T2")
PIPELINES = ("F1", "F2")
L0_RULES = ("declared_contract", "tuple_unique", "nearest_time", "guarded_contract")
L0_NAMES = {"declared_contract": "L0", "tuple_unique": "L0b", "nearest_time": "L0c", "guarded_contract": "L0d"}
BLOCK_S = 30.0
BIN_EDGES_S = (0.050, 0.250, 1.000, 2.600, 30.000)  # b2..b6 upper edges; b1 is d == 0
LEVELS = {
    "g1": ("A", "U", "N"),
    "g2": ("same", "reversed", "other"),
    "g3": ("b1", "b2", "b3", "b4", "b5", "b6"),
    "g4": ("M1", "M2", "M0"),
    "g5": ("early", "late", "not"),
}
FIELDS = ("g1", "g2", "g3", "g4", "g5")
AGREE = {"g1": "A", "g2": "same", "g3": "b1", "g4": "M1", "g5": "early"}


def _load_paper_analysis():
    path = RUN / "in" / "src" / "analyze_full_r3.py"
    spec = importlib.util.spec_from_file_location("analyze_full_r3_frozen", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = _load_paper_analysis()
PAPER_ANALYSIS_SHA256 = hashlib.sha256((RUN / "in" / "src" / "analyze_full_r3.py").read_bytes()).hexdigest().upper()


# ----------------------------------------------------------------- io helpers
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def write_json_atomic(path: Path, obj: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return sha256_file(path)


def write_csv_atomic(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n", extrasaction="raise")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fields})
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return sha256_file(path)


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


class Heartbeat:
    """Append-only liveness record (<run-durability-rules> 8.1); heartbeat.jsonl is the synced file."""

    def __init__(self, run_id: str, path: Path, planned_units: int):
        self.run_id, self.path, self.planned = run_id, path, planned_units
        self.completed = 0
        self.last_checkpoint = None
        self.last = 0.0
        self.unit_started = time.time()
        self.unit_id = ""
        self.phase = ""

    def start_unit(self, unit_id: str, phase: str) -> None:
        self.unit_id, self.phase, self.unit_started = unit_id, phase, time.time()
        self.beat(force=True)

    def done_unit(self) -> None:
        self.completed += 1
        self.last_checkpoint = now_iso()
        self.beat(force=True)

    def beat(self, force: bool = False, inner: tuple[int, int] | None = None) -> None:
        t = time.time()
        if not force and t - self.last < 60:
            return
        self.last = t
        rec = {
            "timestamp": now_iso(), "run_id": self.run_id, "unit_id": self.unit_id, "attempt_id": os.environ.get("R1_ATTEMPT_ID", "a01"),
            "pid": os.getpid(), "phase": self.phase, "phase_started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.unit_started)),
            "unit_elapsed_seconds": round(t - self.unit_started, 1), "completed_atomic_units": self.completed,
            "planned_atomic_units": self.planned, "last_durable_checkpoint_at": self.last_checkpoint,
            "process_cpu_seconds": round(time.process_time(), 1),
        }
        if inner:
            rec["inner_completed"], rec["inner_total"] = inner
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())


# ------------------------------------------------------------- split (no arm)
def load_split() -> dict[str, dict[str, Any]]:
    """pool_id -> {seed, split, group}. The arm field of the job list is dropped here."""
    jobs = read_json(CORPUS / "inputs" / "jobs.json")
    out = {}
    for j in jobs:
        seed = int(j["seed"])
        split = "dev" if seed in DEV_SEEDS else "conf" if seed in CONF_SEEDS else None
        assert split, seed
        group = next((g for g, s in DEV_GROUPS.items() if seed in s), "")
        out[str(j["pool_id"])] = {"seed": seed, "split": split, "group": group}
    assert len(out) == 144
    seeds_dev = {v["seed"] for v in out.values() if v["split"] == "dev"}
    seeds_conf = {v["seed"] for v in out.values() if v["split"] == "conf"}
    assert seeds_dev.isdisjoint(seeds_conf)  # kill rule 4: no shared pool or seed
    return out


# --------------------------------------------------------- public pool loader
def _read_csv(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_pool(pool_id: str) -> dict[str, Any]:
    d = PUBLIC / pool_id
    contract = read_json(d / "contract.json")
    threats = {e: sorted(_read_csv(d / f"threat_{e}.csv"), key=lambda r: r["event_id"]) for e in ENGINES}
    traffic = {p: sorted(_read_csv(d / f"traffic_{p}.csv"), key=lambda r: r["traffic_id"]) for p in PIPELINES}
    return {"pool_id": pool_id, "contract": contract, "threats": threats, "traffic": traffic}


# -------------------------------------------------------------- L0 selection
def l0_select(event: dict, records: list[dict], contract: dict, rule: str) -> tuple[str, str]:
    """Selection half of analyze_full_r3.outcome (lines 316-336), truth part removed.

    Returns ("SELECTED", traffic_id) or (abstention label, "")."""
    if rule == "guarded_contract" and not A.public_fresh(event, contract):
        return "CONTRACT_ABSTAIN", ""
    candidates = A.candidate_records(event, records, contract, rule)
    if not candidates:
        return "EMPTY_UNRESOLVED", ""
    if rule == "nearest_time" and len(candidates) > 1:
        distances = [A.interval_distance(float(event["timestamp_epoch"]), row) for row in candidates]
        minimum = min(distances)
        winners = [row for row, distance in zip(candidates, distances) if math.isclose(distance, minimum, rel_tol=0.0, abs_tol=1e-9)]
        if len(winners) != 1:
            return "MULTIPLE_ABSTAIN", ""
        return "SELECTED", winners[0]["traffic_id"]
    if len(candidates) == 1:
        return "SELECTED", candidates[0]["traffic_id"]
    return "MULTIPLE_ABSTAIN", ""


# --------------------------------------------------------- comparison vector
def reverse_tuple(t: tuple) -> tuple:
    return (t[2], t[3], t[0], t[1], t[4])


def mapping_status(event: dict, contract: dict) -> str:
    """gamma4: M1 mapping applies and covering-interval attestation FRESH_ATTESTED; M2 applies, other attestation; M0 none."""
    original = A.tuple_key(event)
    t = float(event["timestamp_epoch"])
    applies = False
    for mapping in contract["nat_mappings"]:
        pre = (mapping["pre_src_ip"], int(mapping["pre_src_port"]), mapping["pre_dest_ip"], int(mapping["pre_dest_port"]), "TCP")
        if original == pre and float(mapping["valid_from"]) <= t <= float(mapping["valid_to"]):
            applies = True
            break
    if not applies:
        return "M0"
    return "M1" if A.public_fresh(event, contract) else "M2"


def time_bin(d: float) -> str:
    if d == 0.0:
        return "b1"
    for name, edge in zip(("b2", "b3", "b4", "b5", "b6"), BIN_EDGES_S):
        if d <= edge:
            return name
    raise ValueError(d)


def comparison_vector(event: dict, record: dict, nu: tuple, k_e: tuple, g4: str) -> dict[str, str]:
    k_r = A.tuple_key(record)
    t = float(event["timestamp_epoch"])
    a, b = float(record["start_epoch"]), float(record["end_epoch"])
    d = A.interval_distance(t, record)
    g1 = "A" if k_r == nu else ("U" if k_r == k_e else "N")
    g2 = "same" if k_r == nu else ("reversed" if k_r == reverse_tuple(nu) else "other")
    g3 = time_bin(d)
    if d == 0.0:
        g5 = "early" if (t - a) <= (b - a) / 2.0 else "late"
    else:
        g5 = "not"
    return {"g1": g1, "g2": g2, "g3": g3, "g4": g4, "g5": g5}


def candidate_pairs(event: dict, records: list[dict], contract: dict) -> list[dict[str, Any]]:
    """L1 blocking: every record with interval distance <= 30 s; no tuple condition."""
    nu = A.map_tuple(event, contract)
    k_e = A.tuple_key(event)
    g4 = mapping_status(event, contract)
    t = float(event["timestamp_epoch"])
    out = []
    for r in records:
        d = A.interval_distance(t, r)
        if d <= BLOCK_S:
            gv = comparison_vector(event, r, nu, k_e, g4)
            out.append({"traffic_id": r["traffic_id"], "d": d, **gv})
    return out


def pattern_index(gv: dict[str, str]) -> tuple[int, ...]:
    return tuple(LEVELS[f].index(gv[f]) for f in FIELDS)


# --------------------------------------------------------- Community ID v1
def community_id_v1(t: tuple, seed: int = 0) -> str | None:
    """Community ID flow hash version 1 (Corelight spec), base64, '1:' prefix; TCP/UDP only."""
    src_ip, src_port, dst_ip, dst_port, proto = t
    proto_num = {"TCP": 6, "UDP": 17}.get(str(proto).upper())
    if proto_num is None:
        return None
    s, d = socket.inet_aton(src_ip), socket.inet_aton(dst_ip)
    sp, dp = int(src_port), int(dst_port)
    if (s, sp) > (d, dp):  # endpoint ordering per spec: smaller address (then port) first
        s, d, sp, dp = d, s, dp, sp
    data = struct.pack("!H", seed) + s + d + struct.pack("!BB", proto_num, 0) + struct.pack("!HH", sp, dp)
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode("ascii")


def iter_cells(split_filter: str | None = None):
    """Yield (pool_id, meta, pool) for every pool, optionally restricted to one split."""
    split = load_split()
    for pool_id in sorted(split):
        meta = split[pool_id]
        if split_filter and meta["split"] != split_filter:
            continue
        yield pool_id, meta, load_pool(pool_id)
