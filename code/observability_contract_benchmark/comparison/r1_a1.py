"""Arm A1 runner, truth-blind stages plus the development-truth calibration module.

Stages (each writes its own atomic outputs; a completed, hash-valid stage output
is skipped on resume):
  pairs      per pool: L1 blocking pairs and comparison vectors, L0 (four rules) and L4 selections
  em         per pipeline: L1 Fellegi-Sunter EM on development pairs
  gibbs      per pool: L2 Bayesian bipartite matching (Sadinle 2017 Gibbs sampler)
  l5         per pipeline: L5 supervised matcher (development labels only)
  calibrate  per comparator x pipeline: matched-coverage operating point on development truth;
             development positive control (A1.7.1)
  decide     decision files for every comparator, every pool; SHA-256 of every file recorded
Protocol: <project-records>/02_design/R1_reviewer_evidence_protocol.md (sha256 fb4b7dfb...), items A1.1-A1.4, A1.7.1.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

import r1common as C

A1 = C.OUT / "a1"
CELLS = A1 / "cells"
GIBBS = A1 / "l2"
EM_ITER_CAP, EM_TOL, EM_P0, EM_M_AGREE = 500, 1e-6, 0.25, 0.90
GIBBS_BURN, GIBBS_KEEP, GIBBS_SEED, MOBILITY_WINDOW, MOBILITY_LIMIT = 1000, 2000, 20261031, 500, 0.05
BB_ALPHA = BB_BETA = 1.0
L5_GRID = [(0.05, 3), (0.05, 4), (0.10, 3), (0.10, 4)]  # (learning_rate, max_depth); tie order lr 0.05 then depth 3
L5_FIXED = dict(loss="log_loss", max_iter=300, max_leaf_nodes=15, min_samples_leaf=20, l2_regularization=1.0, early_stopping=False, random_state=20261031)
TIE = 1e-9
MATCH_TOL = 0.05
SAFE_ARMS = ("clock_calibrated", "nat_fresh", "sessionization_udp_directionality_surface", "unique_control")


# =================================================================== pairs
def stage_pairs(hb: C.Heartbeat) -> None:
    split = C.load_split()
    for pool_id in sorted(split):
        out = CELLS / f"{pool_id}.json"
        if out.is_file():
            rec = C.read_json(out)
            if rec.get("complete") is True and rec.get("pool_id") == pool_id:
                continue
        hb.start_unit(f"pairs:{pool_id}", "pairs")
        pool = C.load_pool(pool_id)
        contract = pool["contract"]
        beta = float(contract["clock_bound_s"])
        cells = {}
        for engine in C.ENGINES:
            for pipeline in C.PIPELINES:
                records = pool["traffic"][pipeline]
                rec_cid = {}
                excluded = 0
                for r in records:
                    cid = C.community_id_v1(C.A.tuple_key(r))
                    if cid is None:
                        excluded += 1
                    rec_cid[r["traffic_id"]] = cid
                events = []
                for e in pool["threats"][engine]:
                    k_e = C.A.tuple_key(e)
                    nu = C.A.map_tuple(e, contract)
                    pairs = C.candidate_pairs(e, records, contract)
                    l0 = {rule: C.l0_select(e, records, contract, rule) for rule in C.L0_RULES}
                    cid_nu = C.community_id_v1(nu)
                    t = float(e["timestamp_epoch"])
                    l4c = [r["traffic_id"] for r in records
                           if cid_nu is not None and rec_cid[r["traffic_id"]] == cid_nu and C.A.interval_distance(t, r) <= beta]
                    l4 = ("SELECTED", l4c[0]) if len(l4c) == 1 else (("MULTIPLE_ABSTAIN", "") if l4c else ("EMPTY_UNRESOLVED", ""))
                    events.append({
                        "event_id": e["event_id"], "t": t, "k_e": list(k_e), "nu": list(nu), "g4": C.mapping_status(e, contract),
                        "cid_exported": e["community_id"], "cid_k_e": C.community_id_v1(k_e), "cid_nu": cid_nu,
                        "pairs": pairs, "l0": {C.L0_NAMES[r]: list(v) for r, v in l0.items()}, "l4": list(l4), "l4_candidates": len(l4c),
                    })
                # Community-ID collisions between distinct direction-normalised tuples in this cell (expected 0)
                tuples = {tuple(ev["nu"]) for ev in events} | {C.A.tuple_key(r) for r in records}
                by_cid = defaultdict(set)
                for tp in tuples:
                    cid = C.community_id_v1(tp)
                    if cid is not None:
                        norm = min(tp, C.reverse_tuple(tp))
                        by_cid[cid].add(norm)
                collisions = sum(1 for v in by_cid.values() if len(v) > 1)
                cells[f"{engine}|{pipeline}"] = {"events": events, "records": [r["traffic_id"] for r in records],
                                                 "cid_excluded_records": excluded, "cid_collisions": collisions, "beta": beta}
        C.write_json_atomic(out, {"pool_id": pool_id, "seed": split[pool_id]["seed"], "split": split[pool_id]["split"],
                                  "group": split[pool_id]["group"], "cells": cells, "complete": True})
        hb.done_unit()


def load_cells(split_filter: str | None = None) -> dict[str, dict]:
    out = {}
    for path in sorted(CELLS.glob("*.json")):
        rec = C.read_json(path)
        assert rec.get("complete") is True
        if split_filter and rec["split"] != split_filter:
            continue
        out[rec["pool_id"]] = rec
    return out


# ====================================================================== em
def pattern_counts(cells: dict, pipeline: str) -> Counter:
    counts = Counter()
    for rec in cells.values():
        for engine in C.ENGINES:
            for ev in rec["cells"][f"{engine}|{pipeline}"]["events"]:
                for pr in ev["pairs"]:
                    counts[C.pattern_index(pr)] += 1
    return counts


def em_fit(counts: Counter) -> dict:
    pats = list(counts)
    n = np.array([counts[p] for p in pats], dtype=float)
    X = np.array(pats, dtype=int)
    L = [len(C.LEVELS[f]) for f in C.FIELDS]
    u = []
    for k in range(5):
        freq = np.bincount(X[:, k], weights=n, minlength=L[k])
        u.append(freq / freq.sum())
    m = []
    for k, f in enumerate(C.FIELDS):
        agree = C.LEVELS[f].index(C.AGREE[f])
        v = np.full(L[k], (1.0 - EM_M_AGREE) / (L[k] - 1))
        v[agree] = EM_M_AGREE
        m.append(v)
    p = EM_P0
    status, it = "iteration_cap", 0
    for it in range(1, EM_ITER_CAP + 1):
        pm = p * np.prod([m[k][X[:, k]] for k in range(5)], axis=0)
        pu = (1 - p) * np.prod([u[k][X[:, k]] for k in range(5)], axis=0)
        g = pm / (pm + pu)
        gm, gu = g * n, (1 - g) * n
        new_m = [(np.bincount(X[:, k], weights=gm, minlength=L[k]) + 0.5) / (gm.sum() + 0.5 * L[k]) for k in range(5)]
        new_u = [(np.bincount(X[:, k], weights=gu, minlength=L[k]) + 0.5) / (gu.sum() + 0.5 * L[k]) for k in range(5)]
        new_p = gm.sum() / n.sum()
        delta = max([abs(new_p - p)] + [float(np.max(np.abs(new_m[k] - m[k]))) for k in range(5)] + [float(np.max(np.abs(new_u[k] - u[k]))) for k in range(5)])
        m, u, p = new_m, new_u, new_p
        if delta < EM_TOL:
            status = "tolerance_reached"
            break
    swapped = False
    a_idx = C.LEVELS["g1"].index("A")
    if m[0][a_idx] < u[0][a_idx]:
        m, u, p, swapped = u, m, 1 - p, True
    p = float(p)
    degenerate = bool(p < 0.01 or p > 0.99)
    return {"status": "stopped by iteration cap" if status == "iteration_cap" else status, "iterations": it, "p": p,
            "m": {f: m[k].tolist() for k, f in enumerate(C.FIELDS)}, "u": {f: u[k].tolist() for k, f in enumerate(C.FIELDS)},
            "component_swap": swapped, "degenerate": degenerate, "available": not degenerate,
            "n_pairs": int(n.sum()), "n_patterns": len(pats)}


def weight_of(fit: dict, pat: tuple[int, ...], base: float = 2.0) -> float:
    return float(sum(math.log(fit["m"][f][pat[k]] / fit["u"][f][pat[k]], base) for k, f in enumerate(C.FIELDS)))


def stage_em(hb: C.Heartbeat) -> None:
    dev = load_cells("dev")
    assert len(dev) == 72, len(dev)
    for pipeline in C.PIPELINES:
        out = A1 / f"l1_em_{pipeline}.json"
        if out.is_file() and C.read_json(out).get("complete"):
            continue
        hb.start_unit(f"em:{pipeline}", "em")
        fit = em_fit(pattern_counts(dev, pipeline))
        fit["weights_log2_by_pattern"] = {",".join(map(str, p)): weight_of(fit, p) for p in np.ndindex(*[len(C.LEVELS[f]) for f in C.FIELDS])}
        fit.update({"pipeline": pipeline, "pooling": "development seeds 20260901-20260906, all 12 arms, both engines", "complete": True})
        C.write_json_atomic(out, fit)
        hb.done_unit()


# =================================================================== gibbs
def gibbs_cell(events: list[dict], fit: dict, rng: np.random.Generator) -> dict:
    rec_ids = sorted({pr["traffic_id"] for ev in events for pr in ev["pairs"]})
    rindex = {r: i for i, r in enumerate(rec_ids)}
    n1, n2 = len(rec_ids), len(events)
    cand = [[(rindex[pr["traffic_id"]], C.pattern_index(pr)) for pr in ev["pairs"]] for ev in events]
    allpairs = [(j, i, p) for j, cs in enumerate(cand) for (i, p) in cs]
    L = [len(C.LEVELS[f]) for f in C.FIELDS]
    m = [np.array(fit["m"][f], dtype=float) for f in C.FIELDS]
    u = [np.array(fit["u"][f], dtype=float) for f in C.FIELDS]
    Z = [-1] * n2
    owner: dict[int, int] = {}
    n12 = 0
    counts = [Counter() for _ in range(n2)]
    history = []
    total = GIBBS_BURN + GIBBS_KEEP
    patterns = sorted({p for (_j, _i, p) in allpairs})
    for sweep in range(total):
        lm = [np.log(m[k]).tolist() for k in range(5)]
        lu = [np.log(u[k]).tolist() for k in range(5)]
        lr = {p: sum(lm[k][p[k]] - lu[k][p[k]] for k in range(5)) for p in patterns}
        for j in range(n2):
            cur = Z[j]
            if cur >= 0:
                del owner[cur]
                n12 -= 1
                Z[j] = -1
            opts, logw = [], []
            for (i, p) in cand[j]:
                if i in owner:
                    continue
                opts.append(i)
                logw.append(lr[p])
            unmatched = (n1 - n12) * (n2 - n12 - 1 + BB_BETA) / (n12 + BB_ALPHA)
            opts.append(-1)
            logw.append(math.log(unmatched) if unmatched > 0 else -math.inf)
            mx = max(logw)
            ws = [math.exp(x - mx) for x in logw]
            target_mass = float(rng.random()) * sum(ws)
            acc, choice = 0.0, opts[-1]
            for o, wv in zip(opts, ws):
                acc += wv
                if target_mass < acc:
                    choice = o
                    break
            if choice >= 0:
                owner[choice] = j
                n12 += 1
            Z[j] = choice
        cm = [np.zeros(L[k]) for k in range(5)]
        cu = [np.zeros(L[k]) for k in range(5)]
        for (j, i, p) in allpairs:
            target = cm if Z[j] == i else cu
            for k in range(5):
                target[k][p[k]] += 1
        m = [rng.dirichlet(1.0 + cm[k]) for k in range(5)]
        u = [rng.dirichlet(1.0 + cu[k]) for k in range(5)]
        if sweep >= GIBBS_BURN:
            for j in range(n2):
                counts[j][Z[j]] += 1
            if sweep >= total - MOBILITY_WINDOW - 1:
                history.append(tuple(Z))
    changed = sum(1 for j in range(n2) if len({h[j] for h in history[-(MOBILITY_WINDOW + 1):]}) > 1)
    share = changed / n2 if n2 else 0.0
    post = {}
    for j, ev in enumerate(events):
        post[ev["event_id"]] = {rec_ids[i]: counts[j][i] / GIBBS_KEEP for (i, _p) in cand[j]}
    return {"posterior": post, "mobility_share": share, "mobility_threshold_exceeded": share > MOBILITY_LIMIT,
            "n_records": n1, "n_events": n2, "sweeps_burn": GIBBS_BURN, "sweeps_kept": GIBBS_KEEP}


def stage_gibbs(hb: C.Heartbeat) -> None:
    fits = {pl: C.read_json(A1 / f"l1_em_{pl}.json") for pl in C.PIPELINES}
    cells = load_cells()
    for pool_id in sorted(cells):
        out = GIBBS / f"{pool_id}.json"
        if out.is_file() and C.read_json(out).get("complete"):
            continue
        hb.start_unit(f"gibbs:{pool_id}", "gibbs")
        res = {}
        for key, cell in cells[pool_id]["cells"].items():
            pipeline = key.split("|")[1]
            rng = np.random.default_rng(GIBBS_SEED)
            res[key] = gibbs_cell(cell["events"], fits[pipeline], rng)
            hb.beat()
        C.write_json_atomic(out, {"pool_id": pool_id, "cells": res, "seed": GIBBS_SEED, "complete": True})
        hb.done_unit()


# ====================================================================== l5
def l5_rows(cells: dict, pipeline: str):
    X, keys, groups = [], [], []
    for pool_id, rec in sorted(cells.items()):
        for engine in C.ENGINES:
            for ev in rec["cells"][f"{engine}|{pipeline}"]["events"]:
                for pr in ev["pairs"]:
                    X.append(C.pattern_index(pr))
                    keys.append((pool_id, engine, ev["event_id"], pr["traffic_id"]))
                    groups.append(rec["group"])
    return np.array(X, dtype=float).reshape(-1, 5), keys, groups


def stage_l5(hb: C.Heartbeat, require_version: str | None) -> None:
    import sklearn
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import log_loss
    import r1_truth as T
    if require_version and sklearn.__version__ != require_version:
        raise SystemExit(f"scikit-learn {sklearn.__version__} != required {require_version}")
    dev = load_cells("dev")
    conf = load_cells("conf")
    truth = T.load_truth(("dev",))  # development truth only (protocol 0.4 use (i) and (iii))
    rix = T.record_index(truth)
    for pipeline in C.PIPELINES:
        out = A1 / f"l5_{pipeline}.json"
        if out.is_file() and C.read_json(out).get("complete"):
            continue
        hb.start_unit(f"l5:{pipeline}", "l5")
        X, keys, groups = l5_rows(dev, pipeline)
        y = np.array([1 if set(rix[(p, pipeline, r)]["_truth_nonces"]) == {truth["events"][(p, e, ev)]["nonce"]} else 0
                      for (p, e, ev, r) in keys], dtype=int)
        groups = np.array(groups)
        rotations = [("G1", ("G2", "G3")), ("G2", ("G1", "G3")), ("G3", ("G1", "G2"))]

        def fit(train_mask, lr, depth):
            clf = HistGradientBoostingClassifier(learning_rate=lr, max_depth=depth, categorical_features=[0, 1, 2, 3, 4], **L5_FIXED)
            clf.fit(X[train_mask], y[train_mask])
            return clf

        sel_table = []
        heldout_pred = {}
        fits_done = 0
        for lr, depth in L5_GRID:
            losses = []
            pred = np.zeros(len(y))
            for held, _train in rotations:
                tr, te = groups != held, groups == held
                clf = fit(tr, lr, depth)
                fits_done += 1
                pred[te] = clf.predict_proba(X[te])[:, 1]
                losses.append(float(log_loss(y[te], pred[te], labels=[0, 1])))
                hb.beat()
            heldout_pred[(lr, depth)] = pred
            sel_table.append({"learning_rate": lr, "max_depth": depth, "heldout_logloss": losses, "mean": float(np.mean(losses))})
        best = min(sel_table, key=lambda r: (r["mean"], r["learning_rate"], r["max_depth"]))
        lr, depth = best["learning_rate"], best["max_depth"]
        oog = heldout_pred[(lr, depth)]  # out-of-group scores of the selected configuration (no extra fit)
        final = fit(np.ones(len(y), dtype=bool), lr, depth)
        fits_done += 1
        Xc, keys_c, _g = l5_rows(conf, pipeline)
        conf_scores = final.predict_proba(Xc)[:, 1] if len(Xc) else np.zeros(0)
        lc = []
        for held, train in rotations:
            te = groups == held
            for name, tr in (("one_group", groups == train[0]), ("two_groups", groups != held)):
                clf = fit(tr, lr, depth)
                fits_done += 1
                lc.append({"held_out": held, "training": name, "train_groups": [train[0]] if name == "one_group" else list(train),
                           "heldout_logloss": float(log_loss(y[te], clf.predict_proba(X[te])[:, 1], labels=[0, 1])),
                           "_scores": clf.predict_proba(X[te])[:, 1].tolist(), "_keys": [list(keys[i]) for i in np.where(te)[0]]})
        rec = {"pipeline": pipeline, "sklearn_version": sklearn.__version__, "fixed": L5_FIXED, "selection_table": sel_table,
               "selected": {"learning_rate": lr, "max_depth": depth}, "n_dev_pairs": int(len(y)), "n_dev_positive": int(y.sum()),
               "fits_selection": 12, "fits_final": 1, "fits_learning_curve": 6, "fits_total_recorded": fits_done,
               "dev_out_of_group_scores": [[*k, float(s)] for k, s in zip(keys, oog)],
               "conf_scores": [[*k, float(s)] for k, s in zip(keys_c, conf_scores)],
               "learning_curve_raw": lc, "complete": True}
        C.write_json_atomic(out, rec)
        hb.done_unit()


# ============================================================ decisions
def decide_l1(pairs_w: list[tuple[str, float]], t_up: float) -> tuple[str, str, str]:
    links = [r for r, w in pairs_w if w >= t_up]
    possible = [r for r, w in pairs_w if 0.0 <= w < t_up]
    if len(links) == 1:
        return "SELECTED", links[0], ""
    if len(links) >= 2:
        return "MULTIPLE_ABSTAIN", "", ""
    if possible:
        return "SCORE_ABSTAIN", "", "below_t_up"
    return "EMPTY_UNRESOLVED", "", ""


def decide_top(scores: dict[str, float], t: float) -> tuple[str, str, str]:
    """Shared top-1 rule of L2 (before the assignment rule) and L5. Precedence: no candidate, tie, threshold."""
    if not scores:
        return "EMPTY_UNRESOLVED", "", ""
    top = max(scores.values())
    best = [r for r, s in scores.items() if abs(s - top) < TIE]
    if len(best) > 1:
        return "MULTIPLE_ABSTAIN", "", ""
    if top >= t:
        return "SELECTED", best[0], ""
    return "SCORE_ABSTAIN", "", "below_threshold"


def apply_assignment_rule(cell_decisions: dict[str, tuple[str, str, str]]) -> dict[str, tuple[str, str, str]]:
    sel = Counter(r for d, r, _ in cell_decisions.values() if d == "SELECTED")
    return {ev: (("SCORE_ABSTAIN", "", "ASSIGNMENT_ABSTAIN") if d == "SELECTED" and sel[r] > 1 else (d, r, s))
            for ev, (d, r, s) in cell_decisions.items()}


class Scores:
    """Truth-blind access to the stored scores of the tunable comparators."""

    def __init__(self, cells: dict):
        self.cells = cells
        self.fits = {pl: C.read_json(A1 / f"l1_em_{pl}.json") for pl in C.PIPELINES}
        self.gibbs = {p: C.read_json(GIBBS / f"{p}.json") for p in cells}
        self.l5 = {}
        for pl in C.PIPELINES:
            rec = C.read_json(A1 / f"l5_{pl}.json")
            d = {}
            for row in rec["dev_out_of_group_scores"] + rec["conf_scores"]:
                d[(row[0], row[1], row[2], row[3])] = row[4]
            self.l5[pl] = d

    def l1(self, pool, engine, pipeline, ev) -> list[tuple[str, float]]:
        w = self.fits[pipeline]["weights_log2_by_pattern"]
        return [(pr["traffic_id"], w[",".join(map(str, C.pattern_index(pr)))]) for pr in ev["pairs"]]

    def l2(self, pool, engine, pipeline, ev) -> dict[str, float]:
        return self.gibbs[pool]["cells"][f"{engine}|{pipeline}"]["posterior"][ev["event_id"]]

    def l5s(self, pool, engine, pipeline, ev) -> dict[str, float]:
        return {pr["traffic_id"]: self.l5[pipeline][(pool, engine, ev["event_id"], pr["traffic_id"])] for pr in ev["pairs"]}


def cell_decisions(comp: str, theta, sc: Scores, pool: str, engine: str, pipeline: str) -> dict[str, tuple[str, str, str]]:
    events = sc.cells[pool]["cells"][f"{engine}|{pipeline}"]["events"]
    if comp in ("L0", "L0b", "L0c", "L0d"):
        return {ev["event_id"]: (ev["l0"][comp][0], ev["l0"][comp][1], "") for ev in events}
    if comp == "L4":
        return {ev["event_id"]: (ev["l4"][0], ev["l4"][1], "") for ev in events}
    if comp == "L1":
        return {ev["event_id"]: decide_l1(sc.l1(pool, engine, pipeline, ev), theta) for ev in events}
    if comp == "L5":
        return {ev["event_id"]: decide_top(sc.l5s(pool, engine, pipeline, ev), theta) for ev in events}
    if comp == "L2":
        return apply_assignment_rule({ev["event_id"]: decide_top(sc.l2(pool, engine, pipeline, ev), theta) for ev in events})
    raise ValueError(comp)


# ============================================================== calibrate
def stage_calibrate(hb: C.Heartbeat) -> None:
    import r1_truth as T
    out = A1 / "operating_points.json"
    if out.is_file() and C.read_json(out).get("complete"):
        return
    hb.start_unit("calibrate", "calibrate")
    dev = load_cells("dev")
    sc = Scores(load_cells())
    truth = T.load_truth(("dev",))
    rix = T.record_index(truth)
    rho = T.resolvable_map(truth)

    def coverage(comp, theta, pipeline):
        num = den = 0
        for pool in dev:
            for engine in C.ENGINES:
                dec = cell_decisions(comp, theta, sc, pool, engine, pipeline)
                for ev_id, (d, r, _s) in dec.items():
                    if not rho[(pool, engine, pipeline, ev_id)]:
                        continue
                    den += 1
                    if d == "SELECTED" and T.classify(r, truth["events"][(pool, engine, ev_id)]["nonce"], rix, pool, pipeline) == "UNIQUE_CORRECT":
                        num += 1
        return num / den if den else None, num, den

    result = {"protocol_item": "A1.3", "tolerance": MATCH_TOL, "pipelines": {}}
    for pipeline in C.PIPELINES:
        c0, n0, d0 = coverage("L0", None, pipeline)
        grids = {}
        wvals = sorted({w for pool in dev for engine in C.ENGINES for ev in dev[pool]["cells"][f"{engine}|{pipeline}"]["events"]
                        for (_r, w) in sc.l1(pool, engine, pipeline, ev) if w >= 0.0})
        grids["L1"] = [0.0] + [w for w in wvals if w != 0.0] + [math.inf]
        grids["L2"] = sorted({v for pool in dev for engine in C.ENGINES for ev in dev[pool]["cells"][f"{engine}|{pipeline}"]["events"]
                              for v in sc.l2(pool, engine, pipeline, ev).values()})
        grids["L5"] = sorted({v for pool in dev for engine in C.ENGINES for ev in dev[pool]["cells"][f"{engine}|{pipeline}"]["events"]
                              for v in sc.l5s(pool, engine, pipeline, ev).values()})
        res_p = {"L0_dev_coverage": c0, "L0_dev_correct_resolvable": n0, "dev_resolvable": d0, "comparators": {}}
        for comp in ("L1", "L2", "L5"):
            if comp == "L1" and not sc.fits[pipeline]["available"]:
                res_p["comparators"][comp] = {"unavailable": "EM degenerate (p outside [0.01, 0.99])", "theta_star": None}
                continue
            curve = []
            for theta in grids[comp]:
                cov, num, den = coverage(comp, theta, pipeline)
                curve.append({"theta": theta if theta != math.inf else "inf", "c_res_dev": cov, "correct_resolvable": num})
                hb.beat(inner=(len(curve), len(grids[comp])))
            dist = [abs(pt["c_res_dev"] - c0) for pt in curve]
            best_i = min(range(len(curve)), key=lambda i: (dist[i], i))  # tie -> smallest theta (grid ascending)
            result_c = {"grid_size": len(curve), "theta_star": curve[best_i]["theta"], "c_res_dev_at_theta": curve[best_i]["c_res_dev"],
                        "distance": dist[best_i], "coverage_matched_dev": dist[best_i] <= MATCH_TOL, "curve": curve}
            res_p["comparators"][comp] = result_c
        result["pipelines"][pipeline] = res_p
    result["complete"] = True
    C.write_json_atomic(out, result)
    hb.done_unit()


def theta_of(op: dict, comp: str, pipeline: str):
    if comp not in ("L1", "L2", "L5"):
        return None
    v = op["pipelines"][pipeline]["comparators"][comp]["theta_star"]
    if v is None:
        return None
    return math.inf if v == "inf" else float(v)


# ================================================================= decide
COMPARATORS = ("L0", "L0b", "L0c", "L0d", "L1", "L2", "L4", "L5")
DECISION_FIELDS = ["pool_id", "seed", "split", "pipeline", "engine", "comparator", "event_id", "decision", "selected_traffic_id", "score", "sub_reason"]


def stage_decide(hb: C.Heartbeat) -> None:
    out_hash = A1 / "decision_hashes.json"
    if out_hash.is_file():
        return
    # A1.7.1 gate order: the development positive control precedes every confirmatory decision file;
    # a failure needs the A1.7.4 defect review on disk before decisions are written.
    pc = A1 / "dev_positive_control.json"
    if not pc.is_file():
        raise SystemExit("dev_positive_control.json missing: run r1_eval.py devcontrol first (A1.7.1 gate order)")
    if C.read_json(pc).get("failures") and not (A1 / "defect_review.json").is_file():
        raise SystemExit("development positive-control failures without defect_review.json (A1.7.4)")
    hb.start_unit("decide", "decide")
    op = C.read_json(A1 / "operating_points.json")
    cells = load_cells()
    sc = Scores(cells)
    files = {}
    for comp in COMPARATORS:
        for split in ("dev", "conf"):
            rows = []
            for pool in sorted(cells):
                if cells[pool]["split"] != split:
                    continue
                for pipeline in C.PIPELINES:
                    if comp == "L1" and not sc.fits[pipeline]["available"]:
                        continue
                    theta = theta_of(op, comp, pipeline)
                    for engine in C.ENGINES:
                        dec = cell_decisions(comp, theta, sc, pool, engine, pipeline)
                        events = {ev["event_id"]: ev for ev in cells[pool]["cells"][f"{engine}|{pipeline}"]["events"]}
                        for ev_id in sorted(dec):
                            d, r, sub = dec[ev_id]
                            score = ""
                            if r and comp == "L1":
                                score = dict(sc.l1(pool, engine, pipeline, events[ev_id]))[r]
                            elif r and comp == "L2":
                                score = sc.l2(pool, engine, pipeline, events[ev_id])[r]
                            elif r and comp == "L5":
                                score = sc.l5s(pool, engine, pipeline, events[ev_id])[r]
                            rows.append({"pool_id": pool, "seed": cells[pool]["seed"], "split": split, "pipeline": pipeline, "engine": engine,
                                         "comparator": comp, "event_id": ev_id, "decision": d, "selected_traffic_id": r,
                                         "score": score, "sub_reason": sub})
            path = A1 / "decisions" / f"{comp}_{split}.csv"
            digest = C.write_csv_atomic(path, rows, DECISION_FIELDS)
            files[str(path.relative_to(C.RUN)).replace("\\", "/")] = digest
            hb.beat()
    for extra in [A1 / "operating_points.json"] + [A1 / f"l1_em_{p}.json" for p in C.PIPELINES] + [A1 / f"l5_{p}.json" for p in C.PIPELINES]:
        files[str(extra.relative_to(C.RUN)).replace("\\", "/")] = C.sha256_file(extra)
    for path in sorted(GIBBS.glob("*.json")):
        files[str(path.relative_to(C.RUN)).replace("\\", "/")] = C.sha256_file(path)
    C.write_json_atomic(out_hash, {"protocol_item": "0.4 / A1.9: every decision file hashed before confirmatory truth is opened",
                                   "written_at": C.now_iso(), "files": files})
    hb.done_unit()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["pairs", "em", "gibbs", "l5", "calibrate", "decide"])
    ap.add_argument("--run-id", default="matched_coverage_comparison")
    ap.add_argument("--require-sklearn", default=None)
    args = ap.parse_args(argv)
    planned = {"pairs": 144, "em": 2, "gibbs": 144, "l5": 2, "calibrate": 1, "decide": 1}[args.stage]
    hb = C.Heartbeat(args.run_id, C.LOGS / f"heartbeat_{args.stage}.jsonl", planned)
    if args.stage == "pairs":
        stage_pairs(hb)
    elif args.stage == "em":
        stage_em(hb)
    elif args.stage == "gibbs":
        stage_gibbs(hb)
    elif args.stage == "l5":
        stage_l5(hb, args.require_sklearn)
    elif args.stage == "calibrate":
        stage_calibrate(hb)
    elif args.stage == "decide":
        stage_decide(hb)
    print(json.dumps({"stage": args.stage, "completed_units": hb.completed, "status": "ok"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
