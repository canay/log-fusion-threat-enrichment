"""Private-truth access with the protocol 0.4 guards.

Development truth (seeds 20260901-20260906) may be opened by the calibration
module for three uses: L5 labels, operating-point calibration, L5 selection.
Confirmatory truth (seeds 20260907-20260912) may be opened only after every
decision file has been written and its SHA-256 recorded; this module refuses
otherwise. Truth source: the frozen r3 evaluator outputs (event_truth.json,
traffic_truth.json), which the paper's evaluator derived from the ledger.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import r1common as C

TRUTH = C.RUN / "in" / "r3analysis" / "private"
DECISION_HASHES = C.OUT / "a1" / "decision_hashes.json"


def _confirmatory_unlocked() -> bool:
    if not DECISION_HASHES.is_file():
        return False
    rec = C.read_json(DECISION_HASHES)
    for rel, digest in rec["files"].items():
        if C.sha256_file(C.RUN / rel) != digest:
            raise AssertionError(f"decision file changed after hashing: {rel}")
    return bool(rec["files"])


def load_truth(splits: tuple[str, ...]) -> dict[str, Any]:
    """Return {events[(pool,engine,event_id)] -> session dict, records[(pool,pipeline)] -> list, arm[pool]}."""
    if "conf" in splits and not _confirmatory_unlocked():
        raise PermissionError("confirmatory truth requested before decision files were hashed (protocol 0.4)")
    split = C.load_split()
    allowed = {p for p, m in split.items() if m["split"] in splits}
    events: dict[tuple, dict] = {}
    for row in C.read_json(TRUTH / "event_truth.json"):
        if row["pool_id"] in allowed:
            events[(row["pool_id"], row["engine"], row["event_id"])] = row["_session"]
    records: dict[tuple, list] = defaultdict(list)
    for row in C.read_json(TRUTH / "traffic_truth.json"):
        if row["pool_id"] in allowed:
            records[(row["pool_id"], row["pipeline"])].append(row)
    jobs = C.read_json(C.CORPUS / "inputs" / "jobs.json")
    arm = {str(j["pool_id"]): str(j["arm"]) for j in jobs if str(j["pool_id"]) in allowed}
    return {"events": events, "records": dict(records), "arm": arm, "split": {p: split[p] for p in allowed}}


def record_index(truth: dict) -> dict[tuple, dict]:
    return {(p, pl, r["traffic_id"]): r for (p, pl), rows in truth["records"].items() for r in rows}


def classify(selected: str, nonce: str, rec_index: dict, pool: str, pipeline: str) -> str:
    truth = set(rec_index[(pool, pipeline, selected)]["_truth_nonces"])
    if truth == {nonce}:
        return "UNIQUE_CORRECT"
    if nonce in truth:
        return "UNIQUE_MIXED"
    return "UNIQUE_WRONG"


def resolvable_map(truth: dict) -> dict[tuple, bool]:
    """(pool, engine, pipeline, event_id) -> rho(e), computed with the paper's is_resolvable unchanged."""
    out = {}
    for (pool, engine, event_id), session in truth["events"].items():
        for pipeline in C.PIPELINES:
            records = truth["records"][(pool, pipeline)]
            out[(pool, engine, pipeline, event_id)] = bool(C.A.is_resolvable({"_session": session}, records))
    return out
