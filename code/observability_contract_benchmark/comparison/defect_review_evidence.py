"""Evidence for the A1.7.4 defect procedure after the development positive control (development seeds only).

For every comparator with a development positive-control failure, measure the mechanism that produces it
from development outputs, so that the reviewer can decide whether a code path contradicts A1.1/A1.2
(implementation defect, amendment before confirmatory decisions) or the failure is a property of the
method (retained as a result). Writes out/a1/defect_review_evidence.json; the review itself
(out/a1/defect_review.json) is written by the executor from this evidence.
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import Counter, defaultdict

import r1common as C
import r1_a1 as R
import r1_truth as T


def main() -> int:
    pc = C.read_json(R.A1 / "dev_positive_control.json")
    op = C.read_json(R.A1 / "operating_points.json")
    cells = R.load_cells("dev")
    sc = R.Scores(R.load_cells())
    truth = T.load_truth(("dev",))
    arm = truth["arm"]
    ev = {}
    # L4: share of safe-arm multiplicity events whose two candidates are each other's direction reverse
    rev_pairs = multi = 0
    for pool, rec in cells.items():
        if arm[pool] not in R.SAFE_ARMS:
            continue
        public = C.load_pool(pool)
        for key, cell in rec["cells"].items():
            pipeline = key.split("|")[1]
            records = public["traffic"][pipeline]
            beta = float(public["contract"]["clock_bound_s"])
            for e in cell["events"]:
                if e["l4"][0] != "MULTIPLE_ABSTAIN":
                    continue
                multi += 1
                nu = tuple(e["nu"])
                cand = [C.A.tuple_key(r) for r in records
                        if C.community_id_v1(C.A.tuple_key(r)) == e["cid_nu"] and C.A.interval_distance(e["t"], r) <= beta]
                if len(cand) == 2 and set(cand) == {nu, C.reverse_tuple(nu)}:
                    rev_pairs += 1
    ev["L4"] = {"safe_arm_multiple_abstain_events": multi, "of_which_exactly_two_candidates_forward_and_reverse_hash_identical": rev_pairs,
                "contract_direction_semantics": sorted({C.load_pool(p)["contract"]["direction_semantics"] for p in list(cells)[:5]})}
    # L1: attainable development coverage at the lowest admissible threshold versus L0
    ev["L1"] = {pl: {"em_status": {k: sc.fits[pl][k] for k in ("status", "iterations", "p", "component_swap", "degenerate")},
                     "L0_dev_coverage": op["pipelines"][pl]["L0_dev_coverage"],
                     "best": {k: op["pipelines"][pl]["comparators"]["L1"].get(k) for k in ("theta_star", "c_res_dev_at_theta", "distance", "coverage_matched_dev", "grid_size")},
                     "positive_weight_patterns": sorted([k for k, w in sc.fits[pl]["weights_log2_by_pattern"].items() if w >= 0])} for pl in C.PIPELINES}
    # L2: how far the sampler stays from linking (development, truth-blind)
    tops, links = [], Counter()
    for pool in cells:
        for key, g in sc.gibbs[pool]["cells"].items():
            for e_id, post in g["posterior"].items():
                t = max(post.values()) if post else 0.0
                tops.append(t)
                links["top_below_0.05" if t < 0.05 else "top_at_least_0.05"] += 1
    ev["L2"] = {"events": len(tops), "median_top_posterior": statistics.median(tops), "max_top_posterior": max(tops), **links,
                "best": {pl: {k: op["pipelines"][pl]["comparators"]["L2"].get(k) for k in ("theta_star", "c_res_dev_at_theta", "distance", "coverage_matched_dev")} for pl in C.PIPELINES}}
    # L5: comparison-vector patterns of the record L0 selects in NAT fresh (correct) and NAT false-fresh (wrong)
    rix = T.record_index(truth)
    pat_by = defaultdict(Counter)
    score_by = defaultdict(list)
    for pool, rec in cells.items():
        a = arm[pool]
        if a not in ("nat_fresh", "nat_false_fresh_collision"):
            continue
        for key, cell in rec["cells"].items():
            engine, pipeline = key.split("|")
            for e in cell["events"]:
                d, r = e["l0"]["L0"]
                if d != "SELECTED":
                    continue
                pr = next(p for p in e["pairs"] if p["traffic_id"] == r)
                pat = ",".join(pr[f] for f in C.FIELDS)
                outcome = T.classify(r, truth["events"][(pool, engine, e["event_id"])]["nonce"], rix, pool, pipeline)
                pat_by[(a, outcome)][pat] += 1
                score_by[(a, pipeline)].append(sc.l5[pipeline][(pool, engine, e["event_id"], r)])
    ev["L5"] = {"patterns_of_L0_selected_record": {f"{a}|{o}": dict(c) for (a, o), c in sorted(pat_by.items())},
                "theta_star": {pl: op["pipelines"][pl]["comparators"]["L5"]["theta_star"] for pl in C.PIPELINES},
                "score_of_L0_selected_record": {f"{a}|{pl}": {"median": statistics.median(v), "min": min(v), "max": max(v), "n": len(v)} for (a, pl), v in sorted(score_by.items())}}
    ev["failures_by_comparator_and_arm"] = dict(Counter(f"{f['comparator']}|{f['arm']}" for f in pc["failures"]))
    digest = C.write_json_atomic(R.A1 / "defect_review_evidence.json", ev)
    print(json.dumps({"sha256": digest, "failures": ev["failures_by_comparator_and_arm"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
