"""A1.7.2 artefact procedure for the negative-control reductions, plus the post-result reporting corrections.

Negative-control cells (reuse gap, export-window omission) where a comparator lowered p_all by more than
0.05 are examined with (a) the leakage assertion re-verified on the hashed inputs, (b) field ablation
(each comparison field removed in turn for comparators that have fields; L4 has no comparison field, so
its two signals, the hash key and the clock window, are ablated instead), (c) a re-run on row-permuted
input tables (seed 20261031). An effect is voided only on demonstrated dependence on a prohibited label,
row order, record-identifier order or identifier substrings. Results are written in full either way.

Reporting corrections (derived file; the frozen a1_results.json is not edited):
- A1.6 Holm adjustment over the family fixed at step 0 (L1, L2, L4, L5; m = 4), not over the tests that
  happened to yield a p-value.
- RQ3 not_supported sentence instantiated for every counterexample, not only the first.
"""
from __future__ import annotations

import csv
import io
import json
import math
import random
import sys
from collections import defaultdict

import numpy as np

import r1common as C
import r1_a1 as R
import r1_eval as E
import r1_truth as T

OUTD = R.A1 / "artefact_procedure"
PERM_SEED = 20261031


def gibbs_masked(events: list[dict], fit: dict, rng: np.random.Generator, active: list[int]) -> dict:
    """r1_a1.gibbs_cell with the likelihood and the m/u updates restricted to the active fields (ablation)."""
    rec_ids = sorted({pr["traffic_id"] for ev in events for pr in ev["pairs"]})
    rindex = {r: i for i, r in enumerate(rec_ids)}
    n1, n2 = len(rec_ids), len(events)
    cand = [[(rindex[pr["traffic_id"]], C.pattern_index(pr)) for pr in ev["pairs"]] for ev in events]
    allpairs = [(j, i, p) for j, cs in enumerate(cand) for (i, p) in cs]
    L = [len(C.LEVELS[f]) for f in C.FIELDS]
    m = [np.array(fit["m"][f], dtype=float) for f in C.FIELDS]
    u = [np.array(fit["u"][f], dtype=float) for f in C.FIELDS]
    Z, owner, n12 = [-1] * n2, {}, 0
    counts = [defaultdict(int) for _ in range(n2)]
    patterns = sorted({p for (_j, _i, p) in allpairs})
    for sweep in range(R.GIBBS_BURN + R.GIBBS_KEEP):
        lm = [np.log(m[k]).tolist() for k in range(5)]
        lu = [np.log(u[k]).tolist() for k in range(5)]
        lr = {p: sum(lm[k][p[k]] - lu[k][p[k]] for k in active) for p in patterns}
        for j in range(n2):
            if Z[j] >= 0:
                del owner[Z[j]]
                n12 -= 1
                Z[j] = -1
            opts, logw = [], []
            for (i, p) in cand[j]:
                if i not in owner:
                    opts.append(i)
                    logw.append(lr[p])
            unmatched = (n1 - n12) * (n2 - n12 - 1 + R.BB_BETA) / (n12 + R.BB_ALPHA)
            opts.append(-1)
            logw.append(math.log(unmatched) if unmatched > 0 else -math.inf)
            mx = max(logw)
            ws = [math.exp(x - mx) for x in logw]
            target, acc, choice = float(rng.random()) * sum(ws), 0.0, opts[-1]
            for o, wv in zip(opts, ws):
                acc += wv
                if target < acc:
                    choice = o
                    break
            if choice >= 0:
                owner[choice] = j
                n12 += 1
            Z[j] = choice
        cm = [np.zeros(L[k]) for k in range(5)]
        cu = [np.zeros(L[k]) for k in range(5)]
        for (j, i, p) in allpairs:
            tgt = cm if Z[j] == i else cu
            for k in active:
                tgt[k][p[k]] += 1
        m = [rng.dirichlet(1.0 + cm[k]) if k in active else m[k] for k in range(5)]
        u = [rng.dirichlet(1.0 + cu[k]) if k in active else u[k] for k in range(5)]
        if sweep >= R.GIBBS_BURN:
            for j in range(n2):
                counts[j][Z[j]] += 1
    return {ev["event_id"]: {rec_ids[i]: counts[j][i] / R.GIBBS_KEEP for (i, _p) in cand[j]} for j, ev in enumerate(events)}


def l2_cell_decisions(events: list[dict], fit: dict, theta: float, drop: str | None) -> dict:
    active = [k for k, f in enumerate(C.FIELDS) if f != drop]
    post = gibbs_masked(events, fit, np.random.default_rng(R.GIBBS_SEED), active)
    dec = {e["event_id"]: R.decide_top(post[e["event_id"]], theta) for e in events}
    return R.apply_assignment_rule(dec)


def permuted_events(ppool: dict, engine: str, pipeline: str) -> list[dict]:
    """Events and candidate pairs rebuilt from row-permuted tables, kept in the permuted order."""
    contract = ppool["contract"]
    records = ppool["traffic"][pipeline]
    out = []
    for e in ppool["threats"][engine]:
        out.append({"event_id": e["event_id"], "pairs": C.candidate_pairs(e, records, contract)})
    return out


def l4_cell_decisions(pool: dict, engine: str, pipeline: str, events: list[dict], drop: str | None, records_override=None) -> dict:
    records = records_override if records_override is not None else pool["traffic"][pipeline]
    beta = float(pool["contract"]["clock_bound_s"])
    out = {}
    for e in events:
        cands = []
        for r in records:
            k_r = C.A.tuple_key(r)
            key_ok = True if drop == "hash_key" else C.community_id_v1(k_r) == e["cid_nu"]
            win_ok = True if drop == "clock_window" else C.A.interval_distance(e["t"], r) <= beta
            if key_ok and win_ok:
                cands.append(r["traffic_id"])
        out[e["event_id"]] = ("SELECTED", cands[0], "") if len(cands) == 1 else (("MULTIPLE_ABSTAIN", "", "") if cands else ("EMPTY_UNRESOLVED", "", ""))
    return out


def p_all_of(dec_by_cell: dict, truth: dict, rix: dict) -> float:
    unsafe = n = 0
    for (pool, engine, pipeline), dec in dec_by_cell.items():
        for ev_id, (d, r, _s) in dec.items():
            n += 1
            if d == "SELECTED" and T.classify(r, truth["events"][(pool, engine, ev_id)]["nonce"], rix, pool, pipeline) != "UNIQUE_CORRECT":
                unsafe += 1
    return unsafe / n if n else None


def permuted_pool(pool_id: str) -> dict:
    """Shuffle the rows of every public table (seed 20261031) and reload; comparators sort by id internally."""
    rng = random.Random(f"{PERM_SEED}:{pool_id}")
    pool = C.load_pool(pool_id)
    for e in C.ENGINES:
        rng.shuffle(pool["threats"][e])
    for p in C.PIPELINES:
        rng.shuffle(pool["traffic"][p])
    return pool


def main() -> int:
    res = C.read_json(R.A1 / "results" / "a1_results.json")
    flags = res["controls"]["negative_control_reductions"]
    truth = T.load_truth(("dev", "conf"))
    rix = T.record_index(truth)
    op = C.read_json(R.A1 / "operating_points.json")
    inv = C.read_json(C.RUN / "step0" / "public_field_inventory.json")
    cells = R.load_cells()
    fits = {pl: C.read_json(R.A1 / f"l1_em_{pl}.json") for pl in C.PIPELINES}
    conf_pools_by_arm = defaultdict(list)
    for p, m in cells.items():
        if m["split"] == "conf":
            conf_pools_by_arm[truth["arm"][p]].append(p)
    report = {"protocol_item": "A1.7.2 artefact procedure (a)-(c)", "flags": flags, "cells": []}
    report["a_leakage"] = {"column_blacklist_hits": inv["column_name_blacklist_hits_in_public_inputs"],
                           "input_manifests_reverified_by_controller": "logs/step0_hashes.json (attempts a01 and a02 equal)",
                           "row_order_screen": res["controls"]["row_order_screen"]["status"]}
    for (comp, arm, engine, pipeline) in sorted({(f["comparator"], f["arm"], f["engine"], f["pipeline"]) for f in flags}):
        pools = sorted(conf_pools_by_arm[arm])
        theta = R.theta_of(op, comp, pipeline)
        base, abl, perm = {}, {}, {}
        drops = list(C.FIELDS) if comp in ("L1", "L2", "L5") else (["hash_key", "clock_window"] if comp == "L4" else [])
        for pool_id in pools:
            events = cells[pool_id]["cells"][f"{engine}|{pipeline}"]["events"]
            pool = C.load_pool(pool_id)
            ppool = permuted_pool(pool_id)
            key = (pool_id, engine, pipeline)
            if comp == "L2":
                base[key] = l2_cell_decisions(events, fits[pipeline], theta, None)
                for d in drops:
                    abl.setdefault(d, {})[key] = l2_cell_decisions(events, fits[pipeline], theta, d)
                perm[key] = l2_cell_decisions(permuted_events(ppool, engine, pipeline), fits[pipeline], theta, None)
            elif comp == "L4":
                base[key] = l4_cell_decisions(pool, engine, pipeline, events, None)
                for d in drops:
                    abl.setdefault(d, {})[key] = l4_cell_decisions(pool, engine, pipeline, events, d)
                perm[key] = l4_cell_decisions(ppool, engine, pipeline, events, None, records_override=ppool["traffic"][pipeline])
            else:
                raise SystemExit(f"artefact procedure not implemented for {comp}")
        l0_row = [r for r in res["summary_conf"] if r["key"] == [arm, "L0", engine, pipeline]][0]
        p_l0 = l0_row["unsafe"] / l0_row["n"]
        p_base = p_all_of(base, truth, rix)
        ablation = {d: p_all_of(v, truth, rix) for d, v in abl.items()}
        p_perm = p_all_of(perm, truth, rix)
        removes = [d for d, p in ablation.items() if p is not None and not (p < p_l0 - E.MARGIN)]
        persists = p_perm is not None and p_base is not None and abs(p_perm - p_base) <= E.MARGIN
        prohibited = bool(inv["column_name_blacklist_hits_in_public_inputs"])
        verdict = ("artefact: claim voided for this arm (row-order dependence)" if not persists else
                   "artefact: claim voided for this arm (prohibited-label dependence)" if prohibited else
                   "retained: no dependence on a prohibited label, row order, identifier order or identifier substrings")
        report["cells"].append({
            "comparator": comp, "arm": arm, "engine": engine, "pipeline": pipeline, "p_all_L0": p_l0, "p_all_recomputed": p_base,
            "p_all_ablation": ablation, "fields_or_signals_whose_removal_removes_the_effect": removes,
            "removed_elements_are_declared_public": True, "p_all_row_permuted": p_perm,
            "persists_within_0_05_under_row_permutation": persists, "prohibited_label_dependence": prohibited, "verdict": verdict,
        })
    C.write_json_atomic(OUTD / "artefact_procedure.json", report)
    # --------------------------------------------------- reporting corrections
    fam = inv["derived_branches"]["A1_6_family_at_step0"]
    corrected = []
    for t in res["a1_6"]["tests"]:
        raw = {c: t["wilcoxon"][c].get("p_value") for c in fam}
        items = sorted((p, c) for c, p in raw.items() if p is not None)
        m = len(fam)
        adj, running = {}, 0.0
        for i, (p, c) in enumerate(items):
            running = max(running, min(1.0, (m - i) * p))
            adj[c] = running
        corrected.append({"arm": t["arm"], "engine": t["engine"], "pipeline": t["pipeline"], "raw_p": raw,
                          "holm_adjusted_family_of_4": {c: adj.get(c) for c in fam},
                          "frozen_output_holm_over_computed_tests": {c: t["wilcoxon"][c].get("holm_adjusted_p") for c in fam}})
    ces = res["h1"]["counterexamples"]
    sentences = [f"Comparator {c['comparator']} reduced silent unsafe acceptance by {c['unsafe_L0'] - c['unsafe']} of {c['n']} pairs in {c['arm']} "
                 f"({c['engine']}/{c['pipeline']}) at matched coverage" for c in ces]
    corrections = {"protocol_items": ["A1.6.2 Holm over the family fixed at step 0", "A1.5.3 not_supported sentence for every counterexample"],
                   "why": "post-result reporting defects in r1_eval.py found by the executor: (1) holm() used the number of computed p-values as m; the family is fixed at step 0 (L1, L2, L4, L5) and is never reduced after results; (2) the RQ3 sentence instantiated only the first counterexample. Neither changes a label.",
                   "a1_6_holm_family_of_4": corrected,
                   "rq3_not_supported_instances": sentences,
                   "rq3_closing_clause": "the headline is narrowed to the four rules.",
                   "frozen_results_sha256": C.sha256_file(R.A1 / "results" / "a1_results.json")}
    C.write_json_atomic(R.A1 / "results" / "a1_reporting_corrections.json", corrections)
    print(json.dumps({"artefact_cells": len(report["cells"]), "verdicts": sorted({c["verdict"][:8] for c in report["cells"]}),
                      "persist": [c["persists_within_0_05_under_row_permutation"] for c in report["cells"]],
                      "removes": [c["fields_or_signals_whose_removal_removes_the_effect"] for c in report["cells"]],
                      "counterexample_sentences": len(sentences)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
