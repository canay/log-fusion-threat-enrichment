#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Independent second-evaluator recount for protocol item A1.9.

Date/time: 2026-11-01 (each output file carries its own local time stamp)


Operation ID: fw3-r1-a19-independent-recount-20261101
Change ID: MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3
Protocol: <project-records>/02_design/locked_versions/R1_reviewer_evidence_protocol_locked_fb4b7dfb.md

Written from the definitions only: locked protocol A1.3, A1.4, A1.5 and A1.9; manuscript
<revised-manuscript>/main.tex, Eqs. (interval-distance), (outcome-class), (resolvable) and
(rates); and the lead's data dictionary.  The primary evaluator's code (r1_eval.py,
r1_truth.py, r1_a1.py, r1_a2.py, r1_a3.py, defect_review_evidence.py, r1common.py) and every
primary result file were not read before the independent counts file was written.

Definitions implemented here
  tuple key  (src_ip, int(src_port), dest_ip, int(dest_port), upper(proto))
  d(t, r)    max(start_epoch - t, 0, t - end_epoch)
  outcome    SELECTED decision for event e (nonce n) and record r, looked up by
             (pool_id, pipeline, traffic_id): UNIQUE_CORRECT if set(_truth_nonces) == {n};
             UNIQUE_MIXED if n is in the set and the set has more than one element;
             UNIQUE_WRONG otherwise.  A non-selected decision keeps its abstention label.
  rho(e)     per (pool, engine, pipeline, event): tau = base_time + marker_offset_s (0.03
             when absent), plus threat_time_shift only for the scenario families
             boundary_displacement and window_omission; candidates = records of that pool
             and pipeline whose tuple equals the session post tuple and d(tau, r) <= 0.25 s;
             rho = 1 iff exactly one candidate and its _truth_nonces set == {n}.
  cell       (split, arm, comparator, engine, pipeline); arm from jobs.json by pool_id.
  counts     n; correct; mixed; wrong; unsafe = mixed + wrong; accepted = unsafe + correct;
             resolvable = #(rho = 1); correct_resolvable = #(UNIQUE_CORRECT and rho = 1);
             p_all = unsafe / n; p_acc = unsafe / accepted (None if 0);
             c_res = correct_resolvable / resolvable (None if 0).

Usage (standard library only; run with the isolated interpreter flags):
  python -I -X utf8 code/independent_eval.py selfcheck  # phase 1, development seeds only
  python -I -X utf8 code/independent_eval.py counts     # phase 2 (a) + (b)
  python -I -X utf8 code/independent_eval.py compare    # phase 2 (c) + (d), only after counts
Scratch-test overrides (never used for the real run):
  --decisions DIR --hashes FILE --results FILE --outdir DIR --splits dev[,conf]
"""

import argparse
import collections
import csv
import datetime
import hashlib
import json
import os
import sys

OPERATION_ID = "fw3-r1-a19-independent-recount-20261101"
META_BASE = {


    "operation_id": OPERATION_ID,
    "change_id": "MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3",
    "protocol": "<project-records>/02_design/locked_versions/R1_reviewer_evidence_protocol_locked_fb4b7dfb.md",
}

SCRIPT_PATH = os.path.abspath(__file__)
RUN = os.path.dirname(os.path.dirname(SCRIPT_PATH))


def run_path(*parts):
    return os.path.join(RUN, *parts)


JOBS = run_path("in", "corpus", "inputs", "jobs.json")
EVENT_TRUTH = run_path("in", "r3analysis", "private", "event_truth.json")
TRAFFIC_TRUTH = run_path("in", "r3analysis", "private", "traffic_truth.json")
DECISION_ROWS = run_path("in", "r3analysis", "private", "decision_rows.json")
DEFAULT_DECISIONS = run_path("out", "a1", "decisions")
DEFAULT_HASHES = run_path("out", "a1", "decision_hashes.json")
DEFAULT_RESULTS = run_path("out", "a1", "results", "a1_results.json")
DEFAULT_OUTDIR = run_path("out", "a1", "independent")

SEEDS = {"dev": tuple(range(20260901, 20260907)), "conf": tuple(range(20260907, 20260913))}
SPLIT_ORDER = ("dev", "conf")
SPLIT_ALIASES = {"dev": "dev", "development": "dev", "conf": "conf", "confirmatory": "conf"}
PIPELINES = ("F1", "F2")
WINDOW_S = 0.25
SHIFT_FAMILIES = frozenset({"boundary_displacement", "window_omission"})
DEFAULT_MARKER_OFFSET_S = 0.03
COMPARATORS = ("L0", "L0b", "L0c", "L0d", "L1", "L2", "L4", "L5")
FROZEN_RULE = {"L0": "declared_contract", "L0b": "tuple_unique",
               "L0c": "nearest_time", "L0d": "guarded_contract"}
CORRECT, MIXED, WRONG = "UNIQUE_CORRECT", "UNIQUE_MIXED", "UNIQUE_WRONG"
ACCEPTED_OUTCOMES = (CORRECT, MIXED, WRONG)
ABSTENTION_LABELS = ("EMPTY_UNRESOLVED", "MULTIPLE_ABSTAIN", "CONTRACT_ABSTAIN", "SCORE_ABSTAIN")
COUNT_FIELDS = ("n", "accepted", "unsafe", "correct", "resolvable", "correct_resolvable")
REQUIRED_COLUMNS = ("pool_id", "seed", "split", "pipeline", "engine", "comparator",
                    "event_id", "decision", "selected_traffic_id")
MAX_LISTED = 10000

Event = collections.namedtuple("Event", "nonce t_base shift family post_key")
Record = collections.namedtuple("Record", "traffic_id start end members")


# ----------------------------------------------------------------------------- helpers
def now_local():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def rel(path):
    a = os.path.abspath(path)
    try:
        r = os.path.relpath(a, RUN)
    except ValueError:
        return a.replace("\\", "/")
    if r.startswith(".."):
        return a.replace("\\", "/")
    return r.replace("\\", "/")


def split_of_seed(seed):
    for split, seeds in SEEDS.items():
        if seed in seeds:
            return split
    return None


def parse_splits(text):
    splits = tuple(s for s in SPLIT_ORDER if s in {x.strip() for x in text.split(",")})
    if not splits:
        raise SystemExit("no valid split in --splits %r" % text)
    return splits


def tuple_key(src_ip, src_port, dest_ip, dest_port, proto):
    return (str(src_ip).strip(), int(src_port), str(dest_ip).strip(), int(dest_port),
            str(proto).strip().upper())


def interval_distance(t, start, end):
    """Manuscript Eq. (interval-distance): d(t, r) = max(a_r - t, 0, t - b_r)."""
    return max(start - t, 0.0, t - end)


def classify(nonce, members):
    """Manuscript Eq. (outcome-class); membership of the intended session is tested first."""
    if members == frozenset((nonce,)):
        return CORRECT
    if nonce in members:          # present and, because not == {n}, |T(r)| > 1
        return MIXED
    return WRONG


def rate(num, den):
    return None if den == 0 else num / den


def to_flag(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value != 0)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "1", "yes"):
            return 1
        if v in ("false", "0", "no", ""):
            return 0
    raise ValueError("unrecognised resolvable flag %r" % (value,))


def load_jobs():
    jobs = {}
    for j in load_json(JOBS):
        pool = str(j["pool_id"]).strip()
        if pool in jobs:
            raise SystemExit("duplicate pool_id in jobs.json: %s" % pool)
        jobs[pool] = (int(j["seed"]), str(j["arm"]).strip())
    return jobs


def pools_for(jobs, splits):
    return {p for p, (seed, _arm) in jobs.items() if split_of_seed(seed) in splits}


# ----------------------------------------------------------------------------- truth
class Truth:
    """Private truth restricted to an allowed set of pools; other rows are skipped on read."""

    def __init__(self, allowed_pools):
        allowed = frozenset(allowed_pools)
        self.stats = collections.Counter()
        self.events = {}
        for row in load_json(EVENT_TRUTH):
            pool = str(row.get("pool_id", "")).strip()
            if pool not in allowed:
                self.stats["event_rows_skipped_other_pools"] += 1
                continue
            s = row["_session"]
            marker = s.get("marker_offset_s")
            if marker is None:
                marker = DEFAULT_MARKER_OFFSET_S
                self.stats["marker_offset_defaulted_to_0.03"] += 1
            shift = s.get("threat_time_shift")
            if shift is None:
                shift = 0.0
                self.stats["threat_time_shift_missing_as_0"] += 1
            post = s["post"]
            key = (pool, str(row["engine"]).strip(), str(row["event_id"]).strip())
            if key in self.events:
                self.stats["duplicate_event_key"] += 1
            self.events[key] = Event(
                nonce=str(s["nonce"]).strip(),
                t_base=float(s["base_time"]) + float(marker),
                shift=float(shift),
                family=s.get("scenario_family"),
                post_key=tuple_key(post["src_ip"], post["src_port"], post["dest_ip"],
                                   post["dest_port"], post["proto"]),
            )
            self.stats["event_rows_loaded"] += 1
        self.by_id = {}
        self.by_tuple = collections.defaultdict(list)
        for row in load_json(TRAFFIC_TRUTH):
            pool = str(row.get("pool_id", "")).strip()
            if pool not in allowed:
                self.stats["traffic_rows_skipped_other_pools"] += 1
                continue
            pipe = str(row["pipeline"]).strip()
            rec = Record(traffic_id=str(row["traffic_id"]).strip(),
                         start=float(row["start_epoch"]), end=float(row["end_epoch"]),
                         members=frozenset(str(x).strip() for x in row["_truth_nonces"]))
            if (pool, pipe, rec.traffic_id) in self.by_id:
                self.stats["duplicate_traffic_id"] += 1
            self.by_id[(pool, pipe, rec.traffic_id)] = rec
            key = tuple_key(row["src_ip"], row["src_port"], row["dest_ip"], row["dest_port"],
                            row["proto"])
            self.by_tuple[(pool, pipe, key)].append(rec)
            self.stats["traffic_rows_loaded"] += 1
        self._rho = {}

    @staticmethod
    def event_time(ev, mode="protocol"):
        if mode == "protocol":
            return ev.t_base + ev.shift if ev.family in SHIFT_FAMILIES else ev.t_base
        if mode == "shift_all_families":
            return ev.t_base + ev.shift
        if mode == "shift_no_family":
            return ev.t_base
        raise ValueError(mode)

    def candidates(self, pool, engine, pipeline, event_id, mode="protocol"):
        ev = self.events.get((pool, engine, event_id))
        if ev is None:
            return None, None
        t = self.event_time(ev, mode)
        cands = [r for r in self.by_tuple.get((pool, pipeline, ev.post_key), ())
                 if interval_distance(t, r.start, r.end) <= WINDOW_S]
        return ev, cands

    def rho(self, pool, engine, pipeline, event_id, mode="protocol"):
        key = (pool, engine, pipeline, event_id, mode)
        if key not in self._rho:
            ev, cands = self.candidates(pool, engine, pipeline, event_id, mode)
            if ev is None:
                value = None
            else:
                value = int(len(cands) == 1 and cands[0].members == frozenset((ev.nonce,)))
            self._rho[key] = value
        return self._rho[key]

    def outcome(self, pool, engine, pipeline, event_id, traffic_id):
        ev = self.events.get((pool, engine, event_id))
        if ev is None:
            return None, "event_not_in_truth"
        rec = self.by_id.get((pool, pipeline, traffic_id))
        if rec is None:
            return None, "selected_record_not_in_truth"
        return classify(ev.nonce, rec.members), None

    def diagnose(self, pool, engine, pipeline, event_id):
        """Tuple-compatible records with their distances (used only for mismatch examples)."""
        ev = self.events.get((pool, engine, event_id))
        if ev is None:
            return None
        t = self.event_time(ev)
        out = []
        for r in self.by_tuple.get((pool, pipeline, ev.post_key), ()):
            out.append({"traffic_id": r.traffic_id,
                        "d_s": round(interval_distance(t, r.start, r.end), 6),
                        "n_members": len(r.members), "has_nonce": ev.nonce in r.members})
        return {"family": ev.family, "shift_s": ev.shift, "tuple_records": out}


def decision_outcome(truth, pool, engine, pipeline, event_id, decision, sel, issues):
    if decision == "SELECTED":
        if not sel:
            issues["selected_without_traffic_id"] += 1
            return "SELECTED_WITHOUT_ID"
        out, err = truth.outcome(pool, engine, pipeline, event_id, sel)
        if err:
            issues[err] += 1
            return "LOOKUP_ERROR"
        return out
    if decision not in ABSTENTION_LABELS:
        issues["unknown_decision_label"] += 1
    if sel:
        issues["abstention_row_with_selected_traffic_id"] += 1
    return decision


# ----------------------------------------------------------------------------- phase 1
def phase1_selfcheck():
    """Development seeds only.  Rows of any other seed are skipped as soon as they are read."""
    jobs = load_jobs()
    dev_pools = pools_for(jobs, ("dev",))
    truth = Truth(dev_pools)
    res = collections.Counter()
    by_rule = collections.defaultdict(collections.Counter)
    res_by_arm = collections.defaultdict(collections.Counter)
    variants = collections.Counter()
    rho_examples, outcome_examples = [], []
    for row in load_json(DECISION_ROWS):
        try:
            seed = int(row.get("seed"))
        except (TypeError, ValueError):
            res["rows_unparseable_seed_skipped"] += 1
            continue
        if split_of_seed(seed) != "dev":
            res["rows_of_other_seeds_skipped"] += 1
            continue
        res["dev_rows"] += 1
        pool = str(row["pool_id"]).strip()
        rule = str(row["rule"]).strip()
        engine = str(row["threat_engine"]).strip()
        pipe = str(row["traffic_pipeline"]).strip()
        eid = str(row["event_id"]).strip()
        by_rule[rule]["rows"] += 1
        job = jobs.get(pool)
        if job is None or job[0] != seed:
            res["pool_seed_inconsistent"] += 1
            continue
        if str(row.get("arm", "")).strip() != job[1]:
            res["arm_field_differs_from_jobs"] += 1
        ev = truth.events.get((pool, engine, eid))
        if ev is None:
            res["event_not_in_truth"] += 1
            continue
        if str(row.get("nonce", "")).strip() != ev.nonce:
            res["nonce_field_differs_from_event_truth"] += 1
        if str(row.get("scenario_family", "")).strip() != str(ev.family):
            res["family_field_differs_from_event_truth"] += 1
        mine = truth.rho(pool, engine, pipe, eid)
        frozen = to_flag(row["resolvable"])
        res["rho_checked"] += 1
        by_rule[rule]["rho_checked"] += 1
        by_rule[rule]["resolvable_mine"] += mine
        by_rule[rule]["resolvable_frozen"] += frozen
        if rule == "declared_contract":
            res_by_arm[job[1]]["rows_per_rule"] += 1
            res_by_arm[job[1]]["resolvable"] += mine
        if mine != frozen:
            res["rho_mismatch"] += 1
            by_rule[rule]["rho_mismatch"] += 1
            if len(rho_examples) < 10:
                rho_examples.append({"seed": seed, "pool_id": pool, "arm": job[1], "rule": rule,
                                     "engine": engine, "pipeline": pipe, "event_id": eid,
                                     "rho_mine": mine, "rho_frozen": frozen,
                                     "diagnosis": truth.diagnose(pool, engine, pipe, eid)})
        for mode in ("shift_all_families", "shift_no_family"):
            if truth.rho(pool, engine, pipe, eid, mode) != frozen:
                variants[mode] += 1
        sel = str(row.get("selected_traffic_id") or "").strip()
        frozen_outcome = str(row["outcome"]).strip()
        if sel:
            res["outcome_checked"] += 1
            by_rule[rule]["outcome_checked"] += 1
            out, err = truth.outcome(pool, engine, pipe, eid, sel)
            if err:
                res[err] += 1
            elif out != frozen_outcome:
                res["outcome_mismatch"] += 1
                by_rule[rule]["outcome_mismatch"] += 1
                if len(outcome_examples) < 10:
                    outcome_examples.append({"seed": seed, "pool_id": pool, "arm": job[1],
                                             "rule": rule, "engine": engine, "pipeline": pipe,
                                             "event_id": eid, "selected_traffic_id": sel,
                                             "outcome_mine": out,
                                             "outcome_frozen": frozen_outcome})
        else:
            res["rows_without_selected_id"] += 1
            if frozen_outcome in ACCEPTED_OUTCOMES:
                res["accepted_outcome_without_selected_id"] += 1
    for key in ("rho_mismatch", "outcome_mismatch"):
        res.setdefault(key, 0)
    return {
        "scope": "development seeds 20260901-20260906 only; other seeds skipped on read, never printed",
        "summary": dict(res),
        "truth_load_stats": dict(truth.stats),
        "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
        "resolvable_by_arm_dev": {k: dict(v) for k, v in sorted(res_by_arm.items())},
        "definition_sensitivity": {
            "note": ("rho mismatches against the frozen 'resolvable' field if threat_time_shift "
                     "were added for every scenario family, or for none"),
            "rho_mismatch_if_shift_all_families": variants["shift_all_families"],
            "rho_mismatch_if_shift_no_family": variants["shift_no_family"],
        },
        "rho_mismatch_examples": rho_examples,
        "outcome_mismatch_examples": outcome_examples,
        "passed": res["rho_mismatch"] == 0 and res["outcome_mismatch"] == 0
                  and res["event_not_in_truth"] == 0 and res["pool_seed_inconsistent"] == 0
                  and res["selected_record_not_in_truth"] == 0,
    }


# ----------------------------------------------------------------------------- phase 2 (a)
def read_hash_file(path):
    data = load_json(path)
    if isinstance(data, dict) and data and all(isinstance(v, str) for v in data.values()):
        return dict(data)
    if isinstance(data, dict):
        for k in ("files", "decision_files", "hashes", "sha256"):
            v = data.get(k)
            if isinstance(v, dict) and all(isinstance(x, str) for x in v.values()):
                return dict(v)
    if isinstance(data, list):
        out = {}
        for item in data:
            if isinstance(item, dict):
                p = item.get("path") or item.get("file")
                h = item.get("sha256") or item.get("hash")
                if p and h:
                    out[p] = h
        if out:
            return out
    raise SystemExit("unrecognised structure of %s" % rel(path))


def resolve_listed(relpath, hashes_path, decisions_dir):
    parts = relpath.replace("\\", "/").split("/")
    candidates = [os.path.join(RUN, *parts),
                  os.path.join(os.path.dirname(os.path.abspath(hashes_path)), *parts),
                  os.path.join(RUN, "out", *parts),
                  os.path.join(decisions_dir, parts[-1])]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def verify_hashes(hashes_path, decisions_dir, splits):
    listed_all = read_hash_file(hashes_path)
    # Only decision CSVs are opened; other listed outputs (e.g. operating_points.json) are
    # counted but never opened, so that no primary output other than decisions is read.
    listed = {k: v for k, v in listed_all.items() if k.lower().endswith(".csv")}
    entries, verified = [], set()
    n_ok = n_bad = n_missing = 0
    for relpath, expected in sorted(listed.items()):
        path = resolve_listed(relpath, hashes_path, decisions_dir)
        if path is None:
            n_missing += 1
            entries.append({"listed_path": relpath, "status": "MISSING"})
            continue
        actual = sha256_file(path)
        ok = actual == str(expected).strip().upper()
        n_ok += ok
        n_bad += not ok
        if ok:
            verified.add(os.path.normcase(os.path.abspath(path)))
        entries.append({"listed_path": relpath, "resolved": rel(path), "expected": str(expected),
                        "actual": actual, "status": "OK" if ok else "MISMATCH"})
    required = [os.path.join(decisions_dir, "%s_%s.csv" % (c, s)) for c in COMPARATORS for s in splits]
    not_verified = [rel(p) for p in required
                    if os.path.normcase(os.path.abspath(p)) not in verified]
    listed_abs = {os.path.normcase(os.path.abspath(resolve_listed(r, hashes_path, decisions_dir)))
                  for r in listed if resolve_listed(r, hashes_path, decisions_dir)}
    unlisted = []
    if os.path.isdir(decisions_dir):
        for name in sorted(os.listdir(decisions_dir)):
            p = os.path.join(decisions_dir, name)
            if name.lower().endswith(".csv") and os.path.normcase(os.path.abspath(p)) not in listed_abs:
                unlisted.append(rel(p))
    return {
        "hash_file": rel(hashes_path),
        "hash_file_sha256": sha256_file(hashes_path),
        "listed_total": len(listed_all),
        "listed_non_csv_not_opened": len(listed_all) - len(listed),
        "listed": len(listed), "ok": n_ok, "mismatch": n_bad, "missing": n_missing,
        "required_files_not_verified": not_verified,
        "csv_files_in_decisions_dir_not_listed": unlisted,
        "all_required_verified": n_bad == 0 and n_missing == 0 and not not_verified,
        "entries": entries,
    }


# ----------------------------------------------------------------------------- phase 2 (b)
def compute_counts(truth, jobs, decisions_dir, splits):
    cells = collections.defaultdict(collections.Counter)
    integrity = collections.Counter()
    files = []
    expected = {split: set() for split in splits}
    for (pool, engine, eid) in truth.events:
        split = split_of_seed(jobs[pool][0])
        if split in expected:
            for pipe in PIPELINES:
                expected[split].add((pool, engine, pipe, eid))
    for comp in COMPARATORS:
        for split in splits:
            path = os.path.join(decisions_dir, "%s_%s.csv" % (comp, split))
            info = {"comparator": comp, "split": split, "file": rel(path)}
            if not os.path.isfile(path):
                integrity["decision_file_missing"] += 1
                info["status"] = "MISSING"
                files.append(info)
                continue
            seen = set()
            values = {"comparator": collections.Counter(), "split": collections.Counter(),
                      "decision": collections.Counter()}
            issues = collections.Counter()
            nrows = 0
            with open(path, newline="", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                missing_cols = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
                if missing_cols:
                    raise SystemExit("%s lacks columns %s" % (rel(path), missing_cols))
                for row in reader:
                    nrows += 1
                    pool = row["pool_id"].strip()
                    job = jobs.get(pool)
                    if job is None:
                        issues["unknown_pool_row_not_counted"] += 1
                        continue
                    if int(row["seed"]) != job[0]:
                        issues["seed_column_differs_from_jobs"] += 1
                    row_split = split_of_seed(job[0])
                    if row_split != split:
                        issues["row_seed_outside_file_split"] += 1
                    raw_split = row["split"].strip()
                    values["split"][raw_split] += 1
                    if SPLIT_ALIASES.get(raw_split.lower()) != row_split:
                        issues["split_column_disagrees_with_seed"] += 1
                    comp_value = row["comparator"].strip()
                    values["comparator"][comp_value] += 1
                    engine = row["engine"].strip()
                    pipe = row["pipeline"].strip()
                    eid = row["event_id"].strip()
                    decision = row["decision"].strip()
                    values["decision"][decision] += 1
                    sel = (row.get("selected_traffic_id") or "").strip()
                    dkey = (pool, engine, pipe, eid)
                    if dkey in seen:
                        issues["duplicate_decision_row"] += 1
                    seen.add(dkey)
                    rho = truth.rho(pool, engine, pipe, eid)
                    if rho is None:
                        issues["event_not_in_truth"] += 1
                        rho = 0
                    outcome = decision_outcome(truth, pool, engine, pipe, eid, decision, sel, issues)
                    c = cells[(row_split, job[1], comp, engine, pipe)]
                    c["n"] += 1
                    c["outcome:" + outcome] += 1
                    c["resolvable"] += rho
                    if outcome == CORRECT and rho == 1:
                        c["correct_resolvable"] += 1
            exp = expected.get(split, set())
            info.update({
                "status": "READ", "rows": nrows, "sha256": sha256_file(path),
                "comparator_column_values": dict(values["comparator"]),
                "split_column_values": dict(values["split"]),
                "decision_values": dict(values["decision"]),
                "expected_rows": len(exp), "missing_rows": len(exp - seen),
                "unexpected_rows": len(seen - exp), "issues": dict(issues),
            })
            integrity.update(issues)
            integrity["missing_rows"] += len(exp - seen)
            integrity["unexpected_rows"] += len(seen - exp)
            files.append(info)
    return cells, integrity, files


def finalize_cells(cells):
    order_c = {c: i for i, c in enumerate(COMPARATORS)}
    out = {s: [] for s in SPLIT_ORDER}
    for key in sorted(cells, key=lambda k: (SPLIT_ORDER.index(k[0]), k[1], order_c.get(k[2], 99), k[3], k[4])):
        split, arm, comp, engine, pipe = key
        c = cells[key]
        correct, mixed, wrong = c["outcome:" + CORRECT], c["outcome:" + MIXED], c["outcome:" + WRONG]
        unsafe = mixed + wrong
        accepted = unsafe + correct
        n = c["n"]
        other = {k[len("outcome:"):]: v for k, v in sorted(c.items())
                 if k.startswith("outcome:") and k[len("outcome:"):] not in ACCEPTED_OUTCOMES}
        out[split].append({
            "arm": arm, "comparator": comp, "engine": engine, "pipeline": pipe,
            "n": n, "correct": correct, "mixed": mixed, "wrong": wrong,
            "unsafe": unsafe, "accepted": accepted,
            "resolvable": c["resolvable"], "correct_resolvable": c["correct_resolvable"],
            "p_all": rate(unsafe, n), "p_acc": rate(unsafe, accepted),
            "c_res": rate(c["correct_resolvable"], c["resolvable"]),
            "non_accepted_outcomes": other,
        })
    return out


def totals(cell_lists):
    tot = {}
    for split, lst in cell_lists.items():
        agg = collections.defaultdict(collections.Counter)
        for c in lst:
            for f in ("n", "correct", "mixed", "wrong", "unsafe", "accepted", "resolvable",
                      "correct_resolvable"):
                agg[c["comparator"]][f] += c[f]
            for k, v in c["non_accepted_outcomes"].items():
                agg[c["comparator"]][k] += v
        tot[split] = {k: dict(v) for k, v in agg.items()}
    return tot


def mode_counts(args):
    splits = parse_splits(args.splits)
    started = now_local()
    script_sha = sha256_file(SCRIPT_PATH)
    hash_report = verify_hashes(args.hashes, args.decisions, splits)
    print("hash verification: listed=%d ok=%d mismatch=%d missing=%d all_required_verified=%s"
          % (hash_report["listed"], hash_report["ok"], hash_report["mismatch"],
             hash_report["missing"], hash_report["all_required_verified"]))
    if hash_report["required_files_not_verified"]:
        print("required files not verified:", hash_report["required_files_not_verified"])
    selfcheck = phase1_selfcheck()
    print("phase-1 self-check re-run: passed=%s rho_mismatch=%d outcome_mismatch=%d"
          % (selfcheck["passed"], selfcheck["summary"]["rho_mismatch"],
             selfcheck["summary"]["outcome_mismatch"]))
    jobs = load_jobs()
    truth = Truth(pools_for(jobs, splits))
    cells, integrity, files = compute_counts(truth, jobs, args.decisions, splits)
    cell_lists = finalize_cells(cells)
    doc = {
        "meta": dict(META_BASE, started_at=started, written_at=now_local(),
                     purpose="A1.9 independent recomputation of every primary count"),
        "script": {"path": rel(SCRIPT_PATH), "sha256": script_sha},
        "independence_statement": (
            "Counts computed from the definitions only; the primary evaluator's code and "
            "out/a1/results/ were not read before this file was written."),
        "definitions": {
            "tuple_key": "(src_ip, int(src_port), dest_ip, int(dest_port), upper(proto))",
            "interval_distance": "max(start_epoch - t, 0, t - end_epoch)",
            "outcome": "UNIQUE_CORRECT iff T(r)=={n}; UNIQUE_MIXED iff n in T(r) and |T(r)|>1; else UNIQUE_WRONG; abstentions keep their label",
            "rho": "tau = base_time + marker_offset_s(0.03 if absent) [+ threat_time_shift iff family in {boundary_displacement, window_omission}]; candidates: same pool+pipeline, tuple == post tuple, d(tau,r) <= 0.25; rho=1 iff one candidate with T(r)=={n}",
            "cell": "(split, arm, comparator, engine, pipeline); arm from jobs.json",
            "rates": "p_all=unsafe/n; p_acc=unsafe/accepted (None if 0); c_res=correct_resolvable/resolvable (None if 0)",
        },
        "inputs": {rel(p): sha256_file(p) for p in (JOBS, EVENT_TRUTH, TRAFFIC_TRUTH, DECISION_ROWS)},
        "hash_verification": hash_report,
        "phase1_selfcheck": selfcheck,
        "truth_load_stats": dict(truth.stats),
        "integrity": dict(integrity),
        "decision_files": files,
        "n_cells": {s: len(cell_lists[s]) for s in SPLIT_ORDER},
        "totals_by_split_and_comparator": totals(cell_lists),
        "cells": cell_lists,
    }
    path = os.path.join(args.outdir, "independent_counts.json")
    write_json(path, doc)
    print("integrity:", dict(integrity))
    print("cells:", doc["n_cells"])
    print("wrote %s (sha256 %s)" % (rel(path), sha256_file(path)))


# ----------------------------------------------------------------------------- phase 2 (c)
def parse_their_cell(obj):
    if not isinstance(obj, dict):
        return None
    key = obj.get("key")
    if isinstance(key, (list, tuple)) and len(key) == 4:
        parts = [str(x).strip() for x in key]
    elif isinstance(key, str) and (key.count("|") == 3 or key.count(",") == 3):
        parts = [x.strip() for x in key.replace(",", "|").split("|")]
    elif all(k in obj for k in ("arm", "comparator", "engine", "pipeline")):
        parts = [str(obj[k]).strip() for k in ("arm", "comparator", "engine", "pipeline")]
    else:
        return None
    fields = {}
    for f in COUNT_FIELDS:
        v = obj.get(f)
        if v is None and isinstance(obj.get("counts"), dict):
            v = obj["counts"].get(f)
        fields[f] = v
    return tuple(parts), fields


def same_number(mine, theirs):
    if isinstance(theirs, bool) or not isinstance(theirs, (int, float)):
        return False
    return float(theirs) == float(mine)


def compare_cells(mine_doc, results, splits, extra_alias=""):
    alias = {c: c for c in COMPARATORS}
    for c, rule in FROZEN_RULE.items():
        alias.setdefault(rule, c)
    for f in mine_doc.get("decision_files", []):
        for v in (f.get("comparator_column_values") or {}):
            alias.setdefault(v, f["comparator"])
    for item in (x for x in extra_alias.split(",") if x.strip()):
        theirs, _, mine = item.partition("=")
        if mine.strip() not in COMPARATORS:
            raise SystemExit("--alias target %r is not a decision-file comparator" % mine)
        alias[theirs.strip()] = mine.strip()
    lower_alias = {k.lower(): v for k, v in alias.items()}
    report = {"comparator_alias_used": alias, "extra_alias_argument": extra_alias}
    grand_cells = grand_fields = grand_mm = 0
    for split in splits:
        mine = {(c["arm"], c["comparator"], c["engine"], c["pipeline"]): c
                for c in mine_doc["cells"].get(split, [])}
        theirs = results.get("summary_" + split)
        sec = {"their_list_present": isinstance(theirs, list)}
        if not isinstance(theirs, list):
            report[split] = sec
            continue
        matched, mismatches, unparsed, no_counterpart, only_theirs, dup = set(), [], [], [], [], []
        fields_compared = 0
        for obj in theirs:
            parsed = parse_their_cell(obj)
            if parsed is None:
                unparsed.append(obj if len(unparsed) < 20 else "...")
                continue
            (arm, tcomp, engine, pipe), fields = parsed
            comp = alias.get(tcomp, lower_alias.get(tcomp.lower()))
            if comp is None:
                no_counterpart.append([arm, tcomp, engine, pipe])
                continue
            key = (arm, comp, engine, pipe)
            if key in matched:
                dup.append(list(key))
                continue
            cell = mine.get(key)
            if cell is None:
                only_theirs.append([arm, tcomp, engine, pipe])
                continue
            matched.add(key)
            for f in COUNT_FIELDS:
                fields_compared += 1
                if not same_number(cell[f], fields[f]):
                    mismatches.append({"key": [arm, tcomp, engine, pipe], "field": f,
                                       "independent": cell[f], "primary": fields[f]})
        only_mine = [list(k) for k in sorted(mine) if k not in matched]
        sec.update({
            "their_objects": len(theirs), "cells_compared": len(matched),
            "fields_compared": fields_compared, "field_mismatches": len(mismatches),
            "cells_with_mismatch": len({tuple(m["key"]) for m in mismatches}),
            "independent_cells_not_in_primary": only_mine,
            "primary_cells_not_in_independent": only_theirs,
            "primary_cells_without_decision_file": no_counterpart,
            "primary_duplicate_keys": dup, "primary_unparsed_objects": unparsed,
            "mismatches": mismatches[:MAX_LISTED],
            "mismatches_truncated": len(mismatches) > MAX_LISTED,
        })
        report[split] = sec
        grand_cells += len(matched)
        grand_fields += fields_compared
        grand_mm += len(mismatches)
    report["total_cells_compared"] = grand_cells
    report["total_fields_compared"] = grand_fields
    report["total_field_mismatches"] = grand_mm
    return report


# ----------------------------------------------------------------------------- phase 2 (d)
def frozen_rule_check(truth, decisions_dir, splits):
    allowed = set()
    for s in splits:
        allowed.update(SEEDS[s])
    frozen = {}
    stats = collections.Counter()
    rho_mm = []
    for row in load_json(DECISION_ROWS):
        try:
            seed = int(row.get("seed"))
        except (TypeError, ValueError):
            stats["frozen_rows_unparseable_seed"] += 1
            continue
        if seed not in allowed:
            stats["frozen_rows_outside_requested_splits_skipped"] += 1
            continue
        pool = str(row["pool_id"]).strip()
        engine = str(row["threat_engine"]).strip()
        pipe = str(row["traffic_pipeline"]).strip()
        rule = str(row["rule"]).strip()
        eid = str(row["event_id"]).strip()
        key = (seed, pool, engine, pipe, rule, eid)
        if key in frozen:
            stats["frozen_duplicate_keys"] += 1
        flag = to_flag(row["resolvable"])
        frozen[key] = (str(row["outcome"]).strip(),
                       str(row.get("selected_traffic_id") or "").strip(), flag)
        stats["frozen_rows_loaded"] += 1
        mine_rho = truth.rho(pool, engine, pipe, eid)
        stats["rho_rows_checked"] += 1
        if mine_rho != flag:
            stats["rho_mismatch"] += 1
            if len(rho_mm) < MAX_LISTED:
                rho_mm.append({"seed": seed, "pool_id": pool, "rule": rule, "engine": engine,
                               "pipeline": pipe, "event_id": eid, "rho_independent": mine_rho,
                               "resolvable_frozen": flag})
    stats.setdefault("rho_mismatch", 0)
    per_file, mismatches, sel_mm = {}, [], []
    matched = set()
    for comp, rule in FROZEN_RULE.items():
        for split in splits:
            path = os.path.join(decisions_dir, "%s_%s.csv" % (comp, split))
            c = collections.Counter()
            if not os.path.isfile(path):
                c["file_missing"] = 1
                per_file["%s_%s" % (comp, split)] = dict(c)
                continue
            issues = collections.Counter()
            with open(path, newline="", encoding="utf-8-sig") as f:
                for row in csv.DictReader(f):
                    c["csv_rows"] += 1
                    seed = int(row["seed"])
                    pool = row["pool_id"].strip()
                    engine = row["engine"].strip()
                    pipe = row["pipeline"].strip()
                    eid = row["event_id"].strip()
                    decision = row["decision"].strip()
                    sel = (row.get("selected_traffic_id") or "").strip()
                    mine = decision_outcome(truth, pool, engine, pipe, eid, decision, sel, issues)
                    key = (seed, pool, engine, pipe, rule, eid)
                    fr = frozen.get(key)
                    if fr is None:
                        c["csv_row_not_in_frozen"] += 1
                        continue
                    matched.add(key)
                    c["rows_compared"] += 1
                    if mine != fr[0]:
                        c["outcome_mismatch"] += 1
                        if len(mismatches) < MAX_LISTED:
                            mismatches.append({"comparator": comp, "rule": rule, "seed": seed,
                                               "pool_id": pool, "engine": engine,
                                               "pipeline": pipe, "event_id": eid,
                                               "decision": decision, "selected_traffic_id": sel,
                                               "outcome_independent": mine,
                                               "outcome_frozen": fr[0],
                                               "selected_traffic_id_frozen": fr[1]})
                    if sel != fr[1]:
                        c["selected_traffic_id_differs"] += 1
                        if len(sel_mm) < MAX_LISTED:
                            sel_mm.append({"comparator": comp, "seed": seed, "pool_id": pool,
                                           "engine": engine, "pipeline": pipe, "event_id": eid,
                                           "selected_csv": sel, "selected_frozen": fr[1]})
            c.setdefault("outcome_mismatch", 0)
            c["issues"] = dict(issues)
            per_file["%s_%s" % (comp, split)] = dict(c)
    unmatched = collections.Counter(k[4] for k in frozen
                                    if k[4] in FROZEN_RULE.values() and k not in matched)
    total_compared = sum(v.get("rows_compared", 0) for v in per_file.values())
    total_mm = sum(v.get("outcome_mismatch", 0) for v in per_file.values())
    return {
        "scope_seeds": sorted(allowed),
        "rule_map": FROZEN_RULE,
        "stats": dict(stats),
        "per_file": per_file,
        "rows_compared": total_compared,
        "outcome_mismatches": total_mm,
        "frozen_rows_without_csv_row": dict(unmatched),
        "outcome_mismatch_rows": mismatches,
        "selected_traffic_id_differences": sel_mm,
        "rho_vs_frozen_resolvable_all_rows": {"rows": stats["rho_rows_checked"],
                                              "mismatch": stats["rho_mismatch"],
                                              "mismatch_rows": rho_mm},
    }


def mode_compare(args):
    splits = parse_splits(args.splits)
    counts_path = os.path.join(args.outdir, "independent_counts.json")
    if not os.path.isfile(counts_path):
        raise SystemExit("refusing to compare: %s does not exist; run 'counts' first" % rel(counts_path))
    counts_sha = sha256_file(counts_path)
    mine_doc = load_json(counts_path)
    script_sha = sha256_file(SCRIPT_PATH)
    if not os.path.isfile(args.results):
        raise SystemExit("results file %s does not exist" % rel(args.results))
    opened_at = now_local()
    results_sha = sha256_file(args.results)
    results = load_json(args.results)
    cell_report = compare_cells(mine_doc, results, splits, args.alias)
    print("cell comparison: compared=%d fields=%d mismatches=%d"
          % (cell_report["total_cells_compared"], cell_report["total_fields_compared"],
             cell_report["total_field_mismatches"]))
    jobs = load_jobs()
    truth = Truth(pools_for(jobs, splits))
    frozen_report = frozen_rule_check(truth, args.decisions, splits)
    print("frozen-rule check: rows_compared=%d outcome_mismatches=%d rho_mismatch=%d"
          % (frozen_report["rows_compared"], frozen_report["outcome_mismatches"],
             frozen_report["rho_vs_frozen_resolvable_all_rows"]["mismatch"]))
    doc = {
        "meta": dict(META_BASE, written_at=now_local(),
                     purpose="A1.9 comparison of independent counts with the primary evaluator"),
        "order_of_operations": {
            "independent_counts_file": rel(counts_path),
            "independent_counts_sha256_at_compare": counts_sha,
            "independent_counts_written_at": mine_doc.get("meta", {}).get("written_at"),
            "independent_counts_script_sha256": mine_doc.get("script", {}).get("sha256"),
            "compare_script_sha256": script_sha,
            "script_unchanged_since_counts": script_sha == mine_doc.get("script", {}).get("sha256"),
            "primary_results_file": rel(args.results),
            "primary_results_sha256": results_sha,
            "primary_results_opened_at": opened_at,
        },
        "cell_comparison": cell_report,
        "frozen_rule_check": frozen_report,
    }
    path = os.path.join(args.outdir, "comparison.json")
    write_json(path, doc)
    print("wrote %s (sha256 %s)" % (rel(path), sha256_file(path)))


# ----------------------------------------------------------------------------- main
def main(argv):
    ap = argparse.ArgumentParser(description="A1.9 independent second-evaluator recount")
    ap.add_argument("mode", choices=("selfcheck", "counts", "compare"))
    ap.add_argument("--decisions", default=DEFAULT_DECISIONS)
    ap.add_argument("--hashes", default=DEFAULT_HASHES)
    ap.add_argument("--results", default=DEFAULT_RESULTS)
    ap.add_argument("--outdir", default=DEFAULT_OUTDIR)
    ap.add_argument("--splits", default="dev,conf")
    ap.add_argument("--alias", default="",
                    help="compare only: extra comparator aliases THEIRS=MINE[,THEIRS=MINE]")
    args = ap.parse_args(argv)
    if args.mode == "selfcheck":
        print(json.dumps(phase1_selfcheck(), indent=1))
    elif args.mode == "counts":
        mode_counts(args)
    else:
        mode_compare(args)


if __name__ == "__main__":
    main(sys.argv[1:])
