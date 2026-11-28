"""Tests of pkgb_decisions.py against the FROZEN corpus: the truth-free decision path must reproduce every frozen
decision and every frozen public traffic table; the exact membership must reproduce the frozen-engine labels where no
arithmetic tie exists; the witness thresholds are exercised on the frozen mixed records.




Run: python <run folder>/src/test_pkgb_decisions.py   (standard library only; exit code 0 means every test passed)
WHEN: before an attempt starts (development, L1, L2). These tests read private truth of the frozen corpus, so they
are never run between an attempt's exporter stage and the hashing of its decision files (0.3 (ii), S9).
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pkgb_compare as pc  # noqa: E402
import pkgb_decisions as pd  # noqa: E402

PROJECT = HERE.parents[2]
FROZEN = PROJECT / "<runs>" / "matched_coverage_comparison"
ARM = "reuse_gap"


def eight(row: dict) -> dict:
    """A frozen decision row in the canonical eight-field form of 2.7."""
    return {"seed": int(row["seed"]), "arm": row["arm"], "traffic_pipeline": row["traffic_pipeline"],
            "threat_engine": row["threat_engine"], "rule": row["rule"], "event_id": row["event_id"],
            "decision_class": pd.CANONICAL[row["outcome"]], "selected_traffic_id": row["selected_traffic_id"]}


class FrozenCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.analyzer = pd.load_analyzer(FROZEN)
        cls.jobs = json.loads((FROZEN / "in/corpus/inputs/jobs.json").read_text(encoding="utf-8"))
        cls.frozen_rows = defaultdict(list)
        for row in json.loads((FROZEN / "in/r3analysis/private/decision_rows.json").read_text(encoding="utf-8")):
            cls.frozen_rows[(int(row["seed"]), row["arm"])].append(row)
        cls.reuse_jobs = [job for job in cls.jobs if job["arm"] == ARM]

    def inputs(self, job: dict) -> tuple[dict, dict, dict]:
        seed, arm, pool_id = int(job["seed"]), job["arm"], str(job["pool_id"])
        records = {p: pd.traffic_table(self.analyzer, FROZEN / "in/r3run/raw" / str(seed) / arm / p.lower()
                                       / "nfdump_private.psv", pool_id, p) for p in pd.PIPELINES}
        events = {e: pd.threat_table_from_csv(FROZEN / "in/r3analysis/public_inputs" / pool_id / f"threat_{e}.csv")
                  for e in pd.ENGINES}
        contract = json.loads((FROZEN / "in/corpus" / job["contract"]).read_text(encoding="utf-8"))
        return records, events, contract

    def test_truth_free_path_reproduces_every_frozen_decision(self) -> None:
        """Positive control of the engine path of 2.7 and 3.6 over all 144 pools."""
        total = mismatches = 0
        classes: Counter = Counter()
        for job in self.jobs:
            records, events, contract = self.inputs(job)
            mine = {pd.unit_key(row): row for row in pd.decide_pool(self.analyzer, job["seed"], job["arm"], events,
                                                                   records, contract)}
            frozen = {pd.unit_key(eight(row)): eight(row) for row in self.frozen_rows[(int(job["seed"]), job["arm"])]}
            self.assertEqual(set(mine), set(frozen))
            for key, row in frozen.items():
                total += 1
                classes[row["decision_class"]] += 1
                if mine[key] != row:
                    mismatches += 1
        self.assertEqual(total, 55296)  # 144 pools x 24 events x 2 engines x 2 pipelines x 4 rules
        self.assertEqual(mismatches, 0)
        self.assertEqual(sum(classes.values()), total)
        self.assertEqual(set(classes) - set(pd.DECISION_CLASSES), set())

    def test_public_traffic_tables_are_reproduced_byte_for_byte(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            for job in self.reuse_jobs:
                pool_id = str(job["pool_id"])
                for pipeline in pd.PIPELINES:
                    table = pd.traffic_table(self.analyzer, FROZEN / "in/r3run/raw" / str(job["seed"]) / ARM
                                             / pipeline.lower() / "nfdump_private.psv", pool_id, pipeline)
                    target = Path(folder) / f"{pool_id}_{pipeline}.csv"
                    pd.write_traffic_csv(self.analyzer, target, table)
                    frozen = FROZEN / "in/r3analysis/public_inputs" / pool_id / f"traffic_{pipeline}.csv"
                    self.assertEqual(target.read_bytes(), frozen.read_bytes(), (pool_id, pipeline))

    def pool_truth(self, job: dict, ledger: list[dict], manifest: list[dict]) -> tuple[list[dict], dict]:
        seed = int(job["seed"])
        sessions = [{"session_id": row["session_id"], "nonce": row["nonce"], "key": pd.session_key(row["post"])}
                    for row in manifest if int(row["seed"]) == seed and row["arm"] == ARM]
        rows = [row for row in ledger if int(row["seed"]) == seed and row["arm"] == ARM and row["surface"] == "traffic"]
        capture = (FROZEN / "in/corpus" / job["traffic_pcap"]).read_bytes()
        return sessions, pd.session_packets(rows, capture)

    def test_exact_labels_and_witness_rules_on_the_frozen_reuse_gap_pools(self) -> None:
        ledger = json.loads((FROZEN / "in/corpus/private/packet_ledger.json").read_text(encoding="utf-8"))
        manifest = json.loads((FROZEN / "in/corpus/private/session_manifest.json").read_text(encoding="utf-8"))
        labelled = witness_units = 0
        witness: Counter = Counter()
        durations: Counter = Counter()
        for job in self.reuse_jobs:
            seed, pool_id = int(job["seed"]), str(job["pool_id"])
            sessions, packets = self.pool_truth(job, ledger, manifest)
            self.assertEqual(len(sessions), 48)
            self.assertEqual(sum(len(times) for times in packets.values()), 48 * 5)  # five forward packets a session
            tables = {p: {row["traffic_id"]: row for row in pd.read_csv(
                FROZEN / "in/r3analysis/public_inputs" / pool_id / f"traffic_{p}.csv")} for p in pd.PIPELINES}
            psv = {p: pc.parse_table((FROZEN / "in/r3run/raw" / str(seed) / ARM / p.lower()
                                      / "nfdump_private.psv").read_bytes()).rows for p in pd.PIPELINES}

            def resolve(row: dict) -> dict:
                return pd.resolve_selected(tables[row["traffic_pipeline"]], psv[row["traffic_pipeline"]],
                                           row["selected_traffic_id"])

            frozen = self.frozen_rows[(seed, ARM)]
            intended = {(row["threat_engine"], row["event_id"]): row["nonce"] for row in frozen}
            history = {pd.unit_key(eight(row)): row["outcome"] for row in frozen}
            result = pd.label_table([eight(row) for row in frozen], resolve, sessions, packets, intended, "frozen", history)
            self.assertEqual(result["defects"], [])
            self.assertEqual(len(result["rows"]), 384)
            for row in result["rows"]:
                if row["decision_class"] == pd.ACCEPTED:
                    labelled += 1
                    # no packet lies on a +-2 ms boundary in this corpus, so both arithmetics give one label
                    self.assertEqual(row["exact_label"], row["frozen_engine_label"], row)
                else:
                    self.assertIsNone(row["exact_label"])
            for row in (eight(item) for item in frozen):
                if row["rule"] != "declared_contract":
                    continue
                resolution = resolve(row) if row["decision_class"] == pd.ACCEPTED else None
                for rule, decision in pd.witness_decisions(row, resolution).items():
                    witness[(rule, decision["witness_class"])] += 1
                    witness_units += 1
                    if rule == "duration_filter":
                        durations[decision["duration_ms"]] += 1
        # every frozen acceptance was labelled; the expected number is counted from the frozen rows themselves
        # (the guarded contract abstains a different number of times in each seed)
        accepted = sum(row["outcome"].startswith("UNIQUE_") for job in self.reuse_jobs
                       for row in self.frozen_rows[(int(job["seed"]), ARM)])
        abstained = sum(not row["outcome"].startswith("UNIQUE_") for job in self.reuse_jobs
                        for row in self.frozen_rows[(int(job["seed"]), ARM)])
        self.assertEqual(labelled, accepted)
        self.assertEqual(accepted + abstained, 12 * 384)
        self.assertGreater(accepted, 0)
        self.assertEqual(witness_units, 2 * 1152)  # 1,152 units per witness rule (2.7)
        # the frozen mixed records: 10 forward packets and 720, 1120, 1320 or 1720 ms, every one rejected
        self.assertEqual(dict(witness), {("duration_filter", "rejected"): 1152, ("count_check", "rejected"): 1152})
        self.assertEqual(sorted(durations), [720, 1120, 1320, 1720])
        self.assertEqual(set(durations.values()), {288})


class ExactRules(unittest.TestCase):
    def test_format_before_precision(self) -> None:
        self.assertEqual(pd.time_format("1609509192.212"), "ok")
        self.assertEqual(pd.time_format(" 1609509192.212 "), "ok")
        for text in ("1609509192.21", "1609509192", "1609509192."):
            self.assertEqual(pd.time_format(text), "unavailable precision", text)
        for text in ("1609509192.2120", "1.6e9", "-1.000", "2021-01-01 13:53:12.212", ""):
            self.assertEqual(pd.time_format(text), "unexpected format", text)
        self.assertEqual(pd.milliseconds("1609509192.212"), 1609509192212)
        with self.assertRaises(ValueError):
            pd.milliseconds("1609509192.2")

    def test_duration_threshold_counts_equality_as_rejection(self) -> None:
        declared = {"decision_class": pd.ACCEPTED}
        base = {"resolved": True, "ipkt_text": "       9"}
        at = pd.witness_decisions(declared, base | {"start_ms": 1000, "end_ms": 1320})
        below = pd.witness_decisions(declared, base | {"start_ms": 1000, "end_ms": 1319})
        self.assertEqual(at["duration_filter"]["witness_class"], "rejected")
        self.assertEqual(below["duration_filter"]["witness_class"], pd.ACCEPTED)
        self.assertEqual(below["count_check"]["witness_class"], pd.ACCEPTED)  # 9 < 10
        ten = pd.witness_decisions(declared, base | {"start_ms": 0, "end_ms": 1, "ipkt_text": "      10"})
        self.assertEqual(ten["count_check"]["witness_class"], "rejected")  # equality rejects
        carried = pd.witness_decisions({"decision_class": "EMPTY_UNRESOLVED"}, None)
        self.assertEqual(carried["duration_filter"], {"witness_class": "not_applicable",
                                                      "carried_class": "EMPTY_UNRESOLVED", "post_hoc": True})

    def test_membership_is_closed_at_two_milliseconds(self) -> None:
        row = "1.000|1.220|10.0.0.1|10.0.0.2|1000|443|6|10|538|0|0|1"
        resolution = {"row": row, "start_ms": 1000, "end_ms": 1220}
        key = ("10.0.0.1", 1000, "10.0.0.2", 443, "TCP")
        sessions = [{"session_id": "a", "nonce": "A", "key": key}, {"session_id": "b", "nonce": "B", "key": key},
                    {"session_id": "c", "nonce": "C", "key": ("10.0.0.9", 1, "10.0.0.2", 443, "TCP")}]
        packets = {"a": [998000], "b": [1222001], "c": [1100000]}  # a: exactly start - 2 ms; b: 1 us past end + 2 ms
        self.assertEqual(pd.membership(resolution, sessions, packets), ["A"])
        packets["b"] = [1222000]  # exactly end + 2 ms: inside
        self.assertEqual(pd.membership(resolution, sessions, packets), ["A", "B"])
        self.assertEqual(pd.exact_label(pd.ACCEPTED, ["A"], "A"), "UNIQUE_CORRECT")
        self.assertEqual(pd.exact_label(pd.ACCEPTED, ["A", "B"], "A"), "UNIQUE_MIXED")
        self.assertEqual(pd.exact_label(pd.ACCEPTED, ["B"], "A"), "UNIQUE_WRONG")
        self.assertEqual(pd.exact_label(pd.ACCEPTED, [], "A"), "UNIQUE_WRONG")
        self.assertIsNone(pd.exact_label("MULTIPLE_ABSTAIN", None, "A"))

    def test_selected_record_resolves_to_exactly_one_row(self) -> None:
        row = "1609509192.212|1609509192.932|     10.11.10.10|    203.0.113.40| 24000|   443|6    |      10|     538|       0|       0|    1"
        table = {"T0001": {"src_ip": "10.11.10.10", "src_port": "24000", "dest_ip": "203.0.113.40", "dest_port": "443",
                           "proto": "TCP", "start_epoch": "1609509192.212", "end_epoch": "1609509192.932"}}
        one = pd.resolve_selected(table, [row], "T0001")
        self.assertTrue(one["resolved"])
        self.assertEqual((one["start_ms"], one["end_ms"], one["ipkt_text"]), (1609509192212, 1609509192932, "      10"))
        self.assertFalse(pd.resolve_selected(table, [row, row], "T0001")["resolved"])  # two rows: unresolved
        self.assertFalse(pd.resolve_selected(table, [], "T0001")["resolved"])
        self.assertFalse(pd.resolve_selected(table, [row], "T0002")["resolved"])
        self.assertFalse(pd.resolve_selected(table, [row.replace(".932|", ".93|", 1)], "T0001")["resolved"])  # short time

    def test_decision_comparison_defects_and_denominators(self) -> None:
        def unit(event: str, cls: str, selected: str = "") -> dict:
            return {"seed": 1, "arm": ARM, "traffic_pipeline": "F1", "threat_engine": "T1", "rule": "tuple_unique",
                    "event_id": event, "decision_class": cls, "selected_traffic_id": selected}

        resolved = {"T1": {"resolved": True, "identity": ["k", "s", "e"]}, "T2": {"resolved": True, "identity": ["k", "s", "x"]},
                    "T9": {"resolved": False, "reason": "0 exporter rows match the table row"}}
        resolve = lambda row: resolved[row["selected_traffic_id"]]  # noqa: E731
        variant = [unit("E1", pd.ACCEPTED, "T1"), unit("E2", "MULTIPLE_ABSTAIN"), unit("E3", pd.ACCEPTED, "T2"),
                   unit("E4", pd.ACCEPTED, "T9"), unit("E5", pd.ACCEPTED, "T1")]
        frozen = [unit("E1", pd.ACCEPTED, "T1"), unit("E2", "MULTIPLE_ABSTAIN"), unit("E3", pd.ACCEPTED, "T1"),
                  unit("E4", pd.ACCEPTED, "T1"), unit("E6", "EMPTY_UNRESOLVED")]
        result = pd.compare_decisions(variant, frozen, resolve, resolve)
        self.assertEqual((result["units_equal"], result["units_differing"]), (2, 1))  # E1, E2 equal; E3 differs
        self.assertEqual(sorted(d["event_id"] for d in result["defects"]), ["E4", "E5", "E6"])
        self.assertEqual(pd.decision_defects([unit("E1", pd.ACCEPTED), unit("E2", "OTHER"), unit("E3", "EMPTY_UNRESOLVED", "T1")]),
                         [{"row": 0, "reason": "contradictory identifier"}, {"row": 1, "reason": "class outside the vocabulary"},
                          {"row": 2, "reason": "contradictory identifier"}])

    def test_threat_tables_ignore_the_per_process_flow_id(self) -> None:
        a = {"event_id": "E0001", "flow_id": "1", "community_id": "1:x", "src_ip": "a", "src_port": "1", "dest_ip": "b",
             "dest_port": "2", "proto": "TCP", "timestamp_epoch": "1.5", "signature_id": "9"}
        self.assertTrue(pd.compare_threat_tables([a], [a | {"flow_id": "2"}])["equal"])
        moved = pd.compare_threat_tables([a], [a | {"timestamp_epoch": "1.6"}])
        self.assertFalse(moved["equal"])
        self.assertEqual(moved["differences"][0]["fields"], ["timestamp_epoch"])
        self.assertFalse(pd.compare_threat_tables([a], [])["equal"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
