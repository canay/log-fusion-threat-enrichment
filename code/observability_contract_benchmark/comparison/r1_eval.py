"""Arm A1 private evaluator: development positive control (before decisions) and the confirmatory evaluation.

  devcontrol  development truth only: A1.7.1 positive control at the frozen operating points and the
              L0 reproduction check against the frozen r3 decision rows (development seeds)
  evaluate    after decision_hashes.json: outcomes, endpoints (A1.4), cell validity (A1.3), labels
              (A1.5), secondary statistics (A1.6), controls (A1.7), risk-coverage curves, report
Labels are assigned mechanically from the protocol text; nothing here chooses a rule after results.
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict

import numpy as np

import r1common as C
import r1_a1 as R
import r1_truth as T

RES = R.A1 / "results"
H1_ARMS = ("reuse_gap", "clock_understated_collision", "nat_false_fresh_collision", "combined_stress",
           "sessionization_tcp_termination_surface", "sessionization_udp_directionality_surface")
H1_TEST_ARMS = ("reuse_gap", "clock_understated_collision", "nat_false_fresh_collision", "combined_stress")
H1_COMPARATORS = ("L1", "L2", "L3", "L4", "L5")
NEG_CONTROL_ARMS = ("reuse_gap", "export_window_omission")
H2_ARM = "export_boundary_displacement"
MARGIN = 0.05
OUTCOME_SET = ("UNIQUE_CORRECT", "UNIQUE_MIXED", "UNIQUE_WRONG", "EMPTY_UNRESOLVED", "MULTIPLE_ABSTAIN", "CONTRACT_ABSTAIN", "SCORE_ABSTAIN", "CONSISTENCY_ABSTAIN")
FRIEDMAN_PERMUTATIONS, STAT_SEED = 100_000, 20261031


def rate(num, den):
    return num / den if den else None


def endpoints(rows: list[dict]) -> dict:
    cnt = Counter(r["outcome"] for r in rows)
    unsafe = cnt["UNIQUE_MIXED"] + cnt["UNIQUE_WRONG"]
    accepted = unsafe + cnt["UNIQUE_CORRECT"]
    res = [r for r in rows if r["resolvable"]]
    cres = sum(1 for r in res if r["outcome"] == "UNIQUE_CORRECT")
    return {"n": len(rows), "accepted": accepted, "unsafe": unsafe, "correct": cnt["UNIQUE_CORRECT"], "resolvable": len(res),
            "correct_resolvable": cres, "p_all": rate(unsafe, len(rows)), "p_acc": rate(unsafe, accepted), "c_res": rate(cres, len(res)),
            "counts": {o: cnt[o] for o in OUTCOME_SET}}


def outcome_rows(decisions: list[dict], truth: dict, rix: dict, rho: dict) -> list[dict]:
    out = []
    for d in decisions:
        key = (d["pool_id"], d["engine"], d["event_id"])
        nonce = truth["events"][key]["nonce"]
        if d["decision"] == "SELECTED":
            outcome = T.classify(d["selected_traffic_id"], nonce, rix, d["pool_id"], d["pipeline"])
        else:
            outcome = d["decision"]
        out.append({**d, "arm": truth["arm"][d["pool_id"]], "outcome": outcome, "D": "off",
                    "resolvable": rho[(d["pool_id"], d["engine"], d["pipeline"], d["event_id"])]})
    return out


def frozen_r3_rows(seeds: set[int]) -> dict[tuple, str]:
    if seeds & set(C.CONF_SEEDS) and not T._confirmatory_unlocked():
        raise PermissionError("confirmatory frozen rows requested before decision files were hashed (protocol 0.4)")
    rows = C.read_json(T.TRUTH / "decision_rows.json")
    return {(r["pool_id"], r["threat_engine"], r["traffic_pipeline"], r["rule"], r["event_id"]): r["outcome"]
            for r in rows if int(r["seed"]) in seeds}


def l0_reproduction(evaluated: list[dict], seeds: set[int]) -> dict:
    frozen = frozen_r3_rows(seeds)
    name_to_rule = {v: k for k, v in C.L0_NAMES.items()}
    mism, n = [], 0
    for r in evaluated:
        if r["comparator"] not in name_to_rule:
            continue
        n += 1
        k = (r["pool_id"], r["engine"], r["pipeline"], name_to_rule[r["comparator"]], r["event_id"])
        if frozen.get(k) != r["outcome"]:
            mism.append({"key": list(k), "frozen": frozen.get(k), "rerun": r["outcome"]})
    return {"rows_compared": n, "frozen_rows_in_scope": len(frozen), "mismatches": len(mism), "examples": mism[:10],
            "status": "PASS" if n == len(frozen) and not mism else "FAIL"}


def decisions_at_theta(pools: list[str], comp: str, theta, sc: R.Scores) -> list[dict]:
    rows = []
    for pool in pools:
        meta = sc.cells[pool]
        for pipeline in C.PIPELINES:
            if comp == "L1" and not sc.fits[pipeline]["available"]:
                continue
            th = theta[pipeline] if isinstance(theta, dict) else theta
            for engine in C.ENGINES:
                for ev_id, (d, r, sub) in R.cell_decisions(comp, th, sc, pool, engine, pipeline).items():
                    rows.append({"pool_id": pool, "seed": meta["seed"], "split": meta["split"], "pipeline": pipeline, "engine": engine,
                                 "comparator": comp, "event_id": ev_id, "decision": d, "selected_traffic_id": r, "sub_reason": sub})
    return rows


def group_endpoints(rows: list[dict], keys: tuple[str, ...]) -> dict:
    g = defaultdict(list)
    for r in rows:
        g[tuple(r[k] for k in keys)].append(r)
    return {k: endpoints(v) for k, v in g.items()}


# ============================================================ devcontrol
def stage_devcontrol() -> None:
    out = R.A1 / "dev_positive_control.json"
    if out.is_file():
        return
    op = C.read_json(R.A1 / "operating_points.json")
    cells = R.load_cells()
    sc = R.Scores(cells)
    truth = T.load_truth(("dev",))
    rix, rho = T.record_index(truth), T.resolvable_map(truth)
    dev_pools = sorted(p for p in cells if cells[p]["split"] == "dev")
    evaluated = {}
    for comp in R.COMPARATORS:
        theta = {pl: R.theta_of(op, comp, pl) for pl in C.PIPELINES}
        evaluated[comp] = outcome_rows(decisions_at_theta(dev_pools, comp, theta, sc), truth, rix, rho)
    checks, failures = [], []
    base = group_endpoints(evaluated["L0"], ("arm", "engine", "pipeline"))
    for comp in ("L1", "L2", "L4", "L5"):
        ep = group_endpoints(evaluated[comp], ("arm", "engine", "pipeline"))
        for arm in R.SAFE_ARMS:
            for engine in C.ENGINES:
                for pipeline in C.PIPELINES:
                    k = (arm, engine, pipeline)
                    if k not in ep:
                        checks.append({"comparator": comp, "arm": arm, "engine": engine, "pipeline": pipeline, "status": "unavailable"})
                        continue
                    e, b = ep[k], base[k]
                    cov_ok = e["c_res"] is not None and b["c_res"] is not None and e["c_res"] >= b["c_res"] - MARGIN
                    # no acceptance carries no accepted risk; otherwise the comparator's p_acc is held to L0's + 0.05
                    acc_ok = e["p_acc"] is None or (b["p_acc"] is not None and e["p_acc"] <= b["p_acc"] + MARGIN)
                    row = {"comparator": comp, "arm": arm, "engine": engine, "pipeline": pipeline, "c_res": e["c_res"], "c_res_L0": b["c_res"],
                           "p_acc": e["p_acc"], "p_acc_L0": b["p_acc"], "coverage_condition": cov_ok, "accepted_risk_condition": acc_ok,
                           "status": "pass" if cov_ok and acc_ok else "fail"}
                    checks.append(row)
                    if row["status"] == "fail":
                        failures.append(row)
    repro = l0_reproduction([r for comp in ("L0", "L0b", "L0c", "L0d") for r in evaluated[comp]], set(C.DEV_SEEDS))
    C.write_json_atomic(out, {"protocol_item": "A1.7.1 development gate; A1.7.4 applies to any failure",
                              "operating_points_sha256": C.sha256_file(R.A1 / "operating_points.json"),
                              "checks": checks, "failures": failures, "l0_dev_reproduction": repro, "written_at": C.now_iso()})
    print(json.dumps({"failures": len(failures), "checks": len(checks), "l0_dev_reproduction": repro["status"], "mismatches": repro["mismatches"]}))


# ============================================================ statistics
def midranks(values: list[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return ranks


def friedman_stat(matrix: list[list[float]]) -> float:
    """matrix[block][group]; Friedman statistic on within-block mid-ranks (tie-corrected)."""
    b, k = len(matrix), len(matrix[0])
    ranks = [midranks(row) for row in matrix]
    rsum = [sum(ranks[i][j] for i in range(b)) for j in range(k)]
    stat = 12.0 / (b * k * (k + 1)) * sum(r * r for r in rsum) - 3.0 * b * (k + 1)
    ties = sum(sum(c ** 3 - c for c in Counter(row).values()) for row in matrix)
    denom = 1.0 - ties / (b * (k ** 3 - k))
    return stat / denom if denom > 0 else float("nan")


def friedman_mc(matrix: list[list[float]]) -> dict:
    obs = friedman_stat(matrix)
    rng = random.Random(STAT_SEED)
    exceed = 0
    for _ in range(FRIEDMAN_PERMUTATIONS):
        perm = []
        for row in matrix:
            r = row[:]
            rng.shuffle(r)
            perm.append(r)
        s = friedman_stat(perm)
        if s >= obs - 1e-12:
            exceed += 1
    return {"statistic": obs, "permutations": FRIEDMAN_PERMUTATIONS, "seed": STAT_SEED, "exceedances": exceed,
            "p_value": (exceed + 1) / (FRIEDMAN_PERMUTATIONS + 1), "p_definition": "(exceedances + 1) / (permutations + 1)"}


def wilcoxon_exact(diffs: list[float]) -> dict:
    nz = [d for d in diffs if d != 0.0]
    n = len(nz)
    if n < 5:
        return {"n_nonzero": n, "p_value": None, "reason": "fewer than five nonzero blocks (A1.6.2)"}
    ranks = midranks([abs(d) for d in nz])
    w_obs = sum(r for r, d in zip(ranks, nz) if d > 0)
    dist = [sum(r for r, s in zip(ranks, signs) if s) for signs in itertools.product((0, 1), repeat=n)]
    lower = sum(1 for w in dist if w <= w_obs + 1e-12) / len(dist)
    upper = sum(1 for w in dist if w >= w_obs - 1e-12) / len(dist)
    return {"n_nonzero": n, "w_plus": w_obs, "p_value": min(1.0, 2.0 * min(lower, upper)),
            "p_definition": "two-sided, twice the smaller exact tail over the 2^n sign patterns on mid-ranks",
            "direction": "comparator above L0" if sum(nz) > 0 else "comparator below L0"}


def holm(pvals: dict[str, float | None]) -> dict[str, float | None]:
    items = sorted((p, c) for c, p in pvals.items() if p is not None)
    m = len(items)
    adj, running = {}, 0.0
    for i, (p, c) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        adj[c] = running
    return {c: adj.get(c) for c in pvals}


def effect_sizes(diffs: list[float]) -> dict:
    walsh = sorted((diffs[i] + diffs[j]) / 2.0 for i in range(len(diffs)) for j in range(i, len(diffs)))
    return {"hodges_lehmann_pseudomedian": statistics.median(walsh), "hl_interval": [walsh[0], walsh[-1]],
            "hl_interval_level": 1 - 2 / 2 ** len(diffs), "median_difference": statistics.median(diffs),
            "min_difference": min(diffs), "max_difference": max(diffs)}


# ============================================================== evaluate
def read_decisions() -> list[dict]:
    rows = []
    for comp in R.COMPARATORS:
        for split in ("dev", "conf"):
            path = R.A1 / "decisions" / f"{comp}_{split}.csv"
            with open(path, encoding="utf-8", newline="") as f:
                rows.extend(csv.DictReader(f))
    for r in rows:
        r["seed"] = int(r["seed"])
    return rows


def stage_evaluate() -> None:
    truth = T.load_truth(("dev", "conf"))  # refuses unless every decision file is hashed and unchanged
    rix, rho = T.record_index(truth), T.resolvable_map(truth)
    op = C.read_json(R.A1 / "operating_points.json")
    inv = C.read_json(C.RUN / "step0" / "public_field_inventory.json")
    cells = R.load_cells()
    sc = R.Scores(cells)
    decisions = read_decisions()
    ev = outcome_rows(decisions, truth, rix, rho)
    C.write_csv_atomic(RES / "decisions_evaluated.csv", ev,
                       ["arm", "seed", "split", "pipeline", "engine", "comparator", "D", "event_id", "outcome", "decision", "sub_reason",
                        "selected_traffic_id", "score", "resolvable", "pool_id"])
    repro = l0_reproduction([r for r in ev if r["comparator"] in ("L0", "L0b", "L0c", "L0d")], set(C.DEV_SEEDS) | set(C.CONF_SEEDS))
    conf = [r for r in ev if r["split"] == "conf"]
    summ = group_endpoints(conf, ("arm", "comparator", "engine", "pipeline"))
    dev_summ = group_endpoints([r for r in ev if r["split"] == "dev"], ("arm", "comparator", "engine", "pipeline"))
    pooled = group_endpoints(conf, ("comparator", "engine", "pipeline"))
    gibbs_mob = defaultdict(bool)
    for pool, g in sc.gibbs.items():
        if cells[pool]["split"] != "conf":
            continue
        for key, cell in g["cells"].items():
            engine, pipeline = key.split("|")
            if cell["mobility_threshold_exceeded"]:
                gibbs_mob[(truth["arm"][pool], engine, pipeline)] = True
    unavailable = {"L3": "Q4 no (step-0 inventory): branch gamma"}
    for pl in C.PIPELINES:
        if not sc.fits[pl]["available"]:
            unavailable[f"L1|{pl}"] = "EM degenerate"

    # ------------------------------------------------- cell validity (A1.3)
    by_cell_seed = defaultdict(list)
    for r in conf:
        by_cell_seed[(r["arm"], r["seed"], r["comparator"], r["engine"], r["pipeline"])].append(r)

    def zero_res_every_seed(arm, engine, pipeline):
        return all(not any(r["resolvable"] for r in by_cell_seed[(arm, seed, "L0", engine, pipeline)]) for seed in C.CONF_SEEDS)

    def pc_safe(comp, engine, pipeline):
        for arm in R.SAFE_ARMS:
            e, b = summ.get((arm, comp, engine, pipeline)), summ.get((arm, "L0", engine, pipeline))
            if not e or e["c_res"] is None or b["c_res"] is None or e["c_res"] < b["c_res"] - MARGIN:
                return False
        return True

    def validity(arm, comp, engine, pipeline):
        if comp == "L3":
            return False, "comparator unavailable (step 0, Q4 no)"
        if comp == "L1" and not sc.fits[pipeline]["available"]:
            return False, "comparator unavailable (EM degenerate)"
        if comp in ("L1", "L2", "L5") and not op["pipelines"][pipeline]["comparators"][comp].get("coverage_matched_dev", False):
            return False, "coverage not matched on development seeds (A1.3 tolerance)"
        if comp == "L2" and gibbs_mob[(arm, engine, pipeline)]:
            return False, "mobility threshold exceeded in this arm (A1.1-L2)"
        e, b = summ.get((arm, comp, engine, pipeline)), summ.get((arm, "L0", engine, pipeline))
        if zero_res_every_seed(arm, engine, pipeline):
            pe, pb = pooled.get((comp, engine, pipeline)), pooled.get(("L0", engine, pipeline))
            matched = pe and pb and pe["c_res"] is not None and pb["c_res"] is not None and abs(pe["c_res"] - pb["c_res"]) <= MARGIN and pc_safe(comp, engine, pipeline)
            return bool(matched), ("matched (zero-resolvable arm: pooled coverage and safe-arm coverage condition)" if matched else "not matched (zero-resolvable arm rule)")
        if e is None or b is None or e["c_res"] is None or b["c_res"] is None:
            return False, "NA coverage denominator"
        diff = e["c_res"] - b["c_res"]
        return abs(diff) <= MARGIN, f"{'matched' if abs(diff) <= MARGIN else 'not matched'} (signed c_res difference {diff:+.4f})"

    # ---------------------------------------------------------- H1 (A1.5.1)
    h1_cells, counterexamples = [], []
    for arm in H1_ARMS:
        for comp in H1_COMPARATORS:
            for engine in C.ENGINES:
                for pipeline in C.PIPELINES:
                    valid, why = validity(arm, comp, engine, pipeline)
                    e, b = summ.get((arm, comp, engine, pipeline)), summ.get((arm, "L0", engine, pipeline))
                    row = {"arm": arm, "comparator": comp, "engine": engine, "pipeline": pipeline, "valid": valid, "validity_reason": why,
                           "p_all": e["p_all"] if e else None, "p_all_L0": b["p_all"] if b else None,
                           "unsafe": e["unsafe"] if e else None, "unsafe_L0": b["unsafe"] if b else None, "n": b["n"] if b else None,
                           "c_res": e["c_res"] if e else None, "c_res_L0": b["c_res"] if b else None,
                           "p_all_difference": (e["p_all"] - b["p_all"]) if (e and b) else None}
                    if valid and e["p_all"] < b["p_all"] - MARGIN:
                        row["counterexample"] = True
                        counterexamples.append(row)
                    h1_cells.append(row)
    n_cells, n_valid = len(h1_cells), sum(c["valid"] for c in h1_cells)
    held = sum(1 for c in h1_cells if c["valid"] and not c.get("counterexample"))
    h1 = "not_supported" if counterexamples else ("supported" if n_valid == n_cells else "protocol_only")
    dominance = [c for c in h1_cells if not c["valid"] and c["p_all_difference"] is not None and c["c_res"] is not None and c["c_res_L0"] is not None
                 and c["p_all_difference"] < -MARGIN and c["c_res"] - c["c_res_L0"] > MARGIN]

    # ---------------------------------------------------------- H2 (A1.5.2)
    d_status = inv["derived_branches"]
    h2 = "protocol_only"
    h2_reason = d_status["H2"]

    # ---------------------------------------------------------- RQ3 (A1.5.3)
    if h1 == "supported":
        h1_sentence = ("At matched coverage, none of the named probabilistic, Bayesian, hash-based, or learned linkers reduced silent unsafe acceptance "
                       "by more than 0.05 (absolute) in the reuse-gap, collision, and combined-stress arms of this benchmark; the observed differences are reported in Table X.")
    elif h1 == "not_supported":
        c0 = counterexamples[0]
        h1_sentence = (f"Comparator {c0['comparator']} reduced silent unsafe acceptance by {c0['unsafe_L0'] - c0['unsafe']} of {c0['n']} pairs in {c0['arm']} "
                       f"at matched coverage; the headline is narrowed to the four rules.")
    else:
        h1_sentence = (f"protocol_only: held in {held} of {n_cells} named cells; cells that could not be evaluated: "
                       + "; ".join(sorted({f"{c['comparator']}: {c['validity_reason']}" for c in h1_cells if not c['valid']})))
    h2_sentence = "protocol_only: the frozen public surface carries none of the four candidate record-internal signals (step-0 inventory Q1-Q5 no in both pipelines; Q6 and Q7 no)."

    # ---------------------------------------------------------- A1.6
    family = [c for c in inv["derived_branches"]["A1_6_family_at_step0"]]
    stats = []
    for arm in H1_TEST_ARMS:
        for engine in C.ENGINES:
            for pipeline in C.PIPELINES:
                per_seed = {}
                for comp in ["L0"] + family:
                    vals = []
                    for seed in C.CONF_SEEDS:
                        rows = by_cell_seed[(arm, seed, comp, engine, pipeline)]
                        vals.append(endpoints(rows)["p_all"] if rows else None)
                    per_seed[comp] = vals
                complete = [c for c in ["L0"] + family if all(v is not None for v in per_seed[c])]
                varying = [c for c in complete if len(set(per_seed[c])) > 1]
                rec = {"arm": arm, "engine": engine, "pipeline": pipeline, "per_seed_p_all": per_seed, "family": family}
                if len(varying) >= 2 and len(complete) == len(family) + 1:
                    rec["friedman"] = friedman_mc([[per_seed[c][i] for c in complete] for i in range(len(C.CONF_SEEDS))])
                else:
                    rec["friedman"] = {"computed": False, "reason": f"{len(varying)} group(s) vary across the six blocks; Friedman needs at least two varying groups and no missing block"}
                raw_p, wil, eff = {}, {}, {}
                for comp in family:
                    if comp not in complete:
                        wil[comp] = {"p_value": None, "reason": "comparator not evaluable in every block"}
                        raw_p[comp] = None
                        continue
                    diffs = [a - b for a, b in zip(per_seed[comp], per_seed["L0"])]
                    eff[comp] = effect_sizes(diffs)
                    if len(set(per_seed[comp])) <= 1 and len(set(per_seed["L0"])) <= 1:
                        wil[comp] = {"p_value": None, "reason": "neither compared comparator varies across the six seeds (A1.6.2)"}
                        raw_p[comp] = None
                        continue
                    wil[comp] = wilcoxon_exact(diffs)
                    raw_p[comp] = wil[comp]["p_value"]
                adj = holm(raw_p)
                for comp in family:
                    wil[comp]["holm_adjusted_p"] = adj.get(comp)
                rec.update({"wilcoxon": wil, "effect_sizes": eff})
                stats.append(rec)

    # ---------------------------------------------------------- controls
    pos_conf = []
    for comp in ("L1", "L2", "L4", "L5"):
        for arm in R.SAFE_ARMS:
            for engine in C.ENGINES:
                for pipeline in C.PIPELINES:
                    e, b = summ.get((arm, comp, engine, pipeline)), summ.get((arm, "L0", engine, pipeline))
                    if not e:
                        continue
                    pos_conf.append({"comparator": comp, "arm": arm, "engine": engine, "pipeline": pipeline, "c_res": e["c_res"], "c_res_L0": b["c_res"],
                                     "p_acc": e["p_acc"], "p_acc_L0": b["p_acc"],
                                     "coverage_condition": e["c_res"] is not None and b["c_res"] is not None and e["c_res"] >= b["c_res"] - MARGIN})
    neg = []
    for arm in NEG_CONTROL_ARMS:
        for comp in ("L1", "L2", "L4", "L5"):
            for engine in C.ENGINES:
                for pipeline in C.PIPELINES:
                    e, b = summ.get((arm, comp, engine, pipeline)), summ.get((arm, "L0", engine, pipeline))
                    if e and b and e["p_all"] < b["p_all"] - MARGIN:
                        neg.append({"comparator": comp, "arm": arm, "engine": engine, "pipeline": pipeline, "p_all": e["p_all"], "p_all_L0": b["p_all"],
                                    "artefact_procedure": "required before labelling (A1.7.2 a-c)"})
    # A1.7.3: the r3 row-order permutation screen on the same public tables, recomputed from the frozen source positions
    # with the r3 replicate count (every comparator reads these same public tables)
    r3_order = C.read_json(C.RUN / "in" / "r3analysis" / "aggregate" / "row_order_permutation.json")
    et = C.read_json(T.TRUTH / "event_truth.json")
    tt = C.read_json(T.TRUTH / "traffic_truth.json")
    order_screen = C.A.row_order_permutation_report(et, tt, int(r3_order["replicates"]))
    order_screen["matches_frozen_r3"] = all(order_screen[k] == r3_order[k] for k in ("status", "observed_global_max_abs_rho", "monte_carlo_p_value"))

    # ---------------------------------------------------------- risk-coverage (descriptive)
    rc = {}
    conf_pools = sorted(p for p in cells if cells[p]["split"] == "conf")
    for comp in ("L1", "L2", "L5"):
        for pipeline in C.PIPELINES:
            entry = op["pipelines"][pipeline]["comparators"].get(comp, {})
            if "curve" not in entry:
                continue
            grid = [pt["theta"] for pt in entry["curve"]]
            step = max(1, len(grid) // 60)
            pts = []
            for th in grid[::step] + ([grid[-1]] if (len(grid) - 1) % step else []):
                thv = math.inf if th == "inf" else float(th)
                rows = outcome_rows(decisions_at_theta(conf_pools, comp, {pipeline: thv, ("F2" if pipeline == "F1" else "F1"): thv}, sc), truth, rix, rho)
                rows = [r for r in rows if r["pipeline"] == pipeline]
                e = endpoints(rows)
                by_arm = group_endpoints(rows, ("arm",))
                pts.append({"theta": th, "pooled": {k: e[k] for k in ("p_all", "p_acc", "c_res", "accepted", "unsafe")},
                            "by_arm": {a[0]: {k: v[k] for k in ("p_all", "p_acc", "c_res")} for a, v in by_arm.items()}})
            rc[f"{comp}|{pipeline}"] = pts

    # ---------------------------------------------------------- L5 learning curve coverage at t_L5 (development truth)
    lc = []
    for pipeline in C.PIPELINES:
        rec = C.read_json(R.A1 / f"l5_{pipeline}.json")
        t5 = R.theta_of(op, "L5", pipeline)
        for item in rec["learning_curve_raw"]:
            scores = defaultdict(dict)
            for (p, e, evid, tr), s in zip(item["_keys"], item["_scores"]):
                scores[(p, e, evid)][tr] = s
            num = den = 0
            for (p, e, evid), sdict in scores.items():
                if not rho[(p, e, pipeline, evid)]:
                    continue
                den += 1
                d, r, _ = R.decide_top(sdict, t5)
                if d == "SELECTED" and T.classify(r, truth["events"][(p, e, evid)]["nonce"], rix, p, pipeline) == "UNIQUE_CORRECT":
                    num += 1
            lc.append({"pipeline": pipeline, "held_out": item["held_out"], "training": item["training"], "train_groups": item["train_groups"],
                       "heldout_logloss": item["heldout_logloss"], "heldout_correct_coverage_at_t_L5": rate(num, den), "heldout_resolvable": den})

    # ---------------------------------------------------------- write
    def keyed(d):
        return [{"key": list(k), **v} for k, v in sorted(d.items())]

    cid_agree = sum(1 for p in cells.values() for cell in p["cells"].values() for e in cell["events"] if e["cid_exported"] == e["cid_k_e"])
    cid_total = sum(len(cell["events"]) for p in cells.values() for cell in p["cells"].values())
    results = {
        "protocol_sha256": "FB4B7DFB80E2EED4495346BA5E744ED3209EAFD5B3A0829CD891D8850AB2345C",
        "decision_hashes_sha256": C.sha256_file(T.DECISION_HASHES),
        "labels": {"H1": h1, "H2": h2, "H2_reason": h2_reason, "A2": "see out/a2", "voided": False},
        "rq3_sentences": {"H1": h1_sentence, "H2": h2_sentence},
        "h1": {"cells": h1_cells, "named_cells": n_cells, "valid_cells": n_valid, "held_in_valid_cells": held,
               "counterexamples": counterexamples, "dominance_observations": dominance},
        "unavailable": unavailable,
        "l0_reproduction_all_seeds": repro,
        "summary_conf": keyed(summ), "summary_dev": keyed(dev_summ), "summary_conf_pooled": keyed(pooled),
        "a1_6": {"status": "secondary descriptive analyses; never decide a label (A1.6.1)", "family": family, "tests": stats,
                 "resolution_limit": "six blocks: minimum exact Wilcoxon p 1/64 one-sided, 2/64 two-sided; Holm with a family of four gives at least 0.125 two-sided / 0.0625 one-sided, so no Holm-adjusted pairwise rejection at 0.05 is attainable (A1.6.3)"},
        "controls": {"positive_conf": pos_conf, "negative_control_reductions": neg, "row_order_screen": order_screen,
                     "column_blacklist_hits": inv["column_name_blacklist_hits_in_public_inputs"]},
        "risk_coverage_conf": rc,
        "l5_learning_curve": lc,
        "community_id_exported_vs_recomputed": {"agree": cid_agree, "total": cid_total},
        "em_status": {pl: {k: sc.fits[pl][k] for k in ("status", "iterations", "p", "component_swap", "degenerate", "n_pairs")} for pl in C.PIPELINES},
        "gibbs_mobility_conf": {f"{k[0]}|{k[1]}|{k[2]}": v for k, v in sorted(gibbs_mob.items())},
        "written_at": C.now_iso(),
    }
    digest = C.write_json_atomic(RES / "a1_results.json", results)
    print(json.dumps({"H1": h1, "H2": h2, "named_cells": n_cells, "valid": n_valid, "held": held, "counterexamples": len(counterexamples),
                      "dominance": len(dominance), "neg_control_flags": len(neg), "l0_repro": repro["status"], "sha256": digest}, indent=1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["devcontrol", "evaluate"])
    args = ap.parse_args(argv)
    if args.stage == "devcontrol":
        stage_devcontrol()
    else:
        stage_evaluate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
