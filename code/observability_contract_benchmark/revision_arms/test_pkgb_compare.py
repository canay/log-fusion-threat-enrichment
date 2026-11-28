"""Tests of pkgb_compare.py: the comparator fixtures X-1 to X-6 of protocol 3.4 on the frozen fixture file, and unit
tests of the matching rule (3.5) and of the pair classes (2.6).




Run: python <run folder>/src/test_pkgb_compare.py   (standard library only; exit code 0 means every test passed)
The fixture table is the frozen file named by 3.4: the reuse-gap pool of seed 20260901, pipeline F1.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pkgb_compare as pc  # noqa: E402

PROJECT = HERE.parents[2]
FIXTURE_FILE = (PROJECT / "<runs>" / "matched_coverage_comparison" / "in" / "r3run" / "raw"
                / "20260901" / "reuse_gap" / "f1" / "nfdump_private.psv")


def row(start: str, end: str, sport: str = " 24000", flows: str = "    1", ipkt: str = "      10") -> str:
    return "|".join([start, end, "     10.11.10.10", "    203.0.113.40", sport, "   443", "6    ", ipkt, "     538",
                     "       0", "       0", flows])


class FrozenFixtures(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(FIXTURE_FILE.is_file(), f"fixture file missing: {FIXTURE_FILE}")
        self.table = pc.parse_table(FIXTURE_FILE.read_bytes())

    def test_fixture_file_is_well_formed(self) -> None:
        self.assertEqual(self.table.malformed, ())
        self.assertEqual(self.table.blank_lines, 0)
        self.assertEqual(len(self.table.rows), 48)  # 24 reused pairs, one forward and one reverse row each

    def test_x1_to_x6_return_exactly_their_expected_classification(self) -> None:
        report = pc.run_fixtures(self.table.rows)
        for item in report["fixtures"]:
            self.assertTrue(item["pass"], item)
        self.assertTrue(report["all_pass"])
        self.assertEqual([item["id"] for item in report["fixtures"]], ["X-1", "X-2", "X-3", "X-4", "X-5", "X-6"])

    def test_fixtures_can_fail(self) -> None:
        """Positive control of the fixtures themselves: a comparator that ignores the end field must fail X-3/X-6."""
        original = pc.compare_rows

        def tolerant(rows_a, rows_b):
            def blank_end(text: str) -> str:
                parts = text.split("|")
                parts[1] = ""
                return "|".join(parts)
            return original([blank_end(r) for r in rows_a], [blank_end(r) for r in rows_b])

        pc.compare_rows = tolerant
        try:
            report = pc.run_fixtures(self.table.rows)
        finally:
            pc.compare_rows = original
        failed = [item["id"] for item in report["fixtures"] if not item["pass"]]
        self.assertFalse(report["all_pass"])
        self.assertIn("X-3", failed)

    def test_file_against_itself_through_tables(self) -> None:
        result = pc.compare_tables(self.table, pc.parse_table(FIXTURE_FILE.read_bytes()))
        self.assertTrue(result["identical"])
        self.assertEqual(result["matched_identical_rows"], 48)
        self.assertEqual(result["sha256_a"], result["sha256_b"])


class MatchingRule(unittest.TestCase):
    def test_identity_is_multiset_equality_and_ignores_order(self) -> None:
        a = [row("1.000", "1.220"), row("2.000", "2.220"), row("2.000", "2.220")]
        b = [a[2], a[0], a[1]]
        result = pc.compare_rows(a, b)
        self.assertTrue(result["identical"])
        self.assertFalse(result["order_equal"])
        self.assertEqual(result["matched_identical_rows"], 3)

    def test_no_tolerance_on_the_last_digit(self) -> None:
        result = pc.compare_rows([row("1.000", "1.220")], [row("1.000", "1.221")])
        self.assertFalse(result["identical"])
        self.assertEqual([pair["fields"] for pair in result["differing_pairs"]], [["ter"]])
        self.assertEqual(result["differing_field_counts"], {"ter": 1})

    def test_text_not_value_decides(self) -> None:
        """`1.220` and `1.22` name one number and are different emitted texts."""
        result = pc.compare_rows([row("1.000", "1.220")], [row("1.000", "1.22")])
        self.assertFalse(result["identical"])

    def test_start_change_leaves_both_rows_unpaired(self) -> None:
        result = pc.compare_rows([row("1.000", "1.220")], [row("1.001", "1.220")])
        self.assertEqual(result["differing_pairs"], [])
        self.assertEqual(len(result["only_in_a"]), 1)
        self.assertEqual(len(result["only_in_b"]), 1)

    def test_pairing_order_inside_a_group_is_by_end_then_remaining_fields(self) -> None:
        a = [row("1.000", "1.900"), row("1.000", "1.300")]
        b = [row("1.000", "1.400"), row("1.000", "1.800"), row("1.000", "1.950")]
        result = pc.compare_rows(a, b)
        self.assertEqual([(p["a"].split("|")[1], p["b"].split("|")[1]) for p in result["differing_pairs"]],
                         [("1.300", "1.400"), ("1.900", "1.800")])
        self.assertEqual([r.split("|")[1] for r in result["only_in_b"]], ["1.950"])

    def test_multiplicity_gives_min_matches(self) -> None:
        r = row("1.000", "1.220")
        result = pc.compare_rows([r, r, r], [r])
        self.assertEqual(result["matched_identical_rows"], 1)
        self.assertEqual(len(result["only_in_a"]), 2)
        self.assertFalse(result["identical"])

    def test_bump_keeps_width_and_carries(self) -> None:
        self.assertEqual(pc._bump_last_digit("  1.999 "), "  2.000 ")
        self.assertEqual(pc._bump_last_digit("1609509192.932"), "1609509192.933")


class PairClasses(unittest.TestCase):
    def test_identical(self) -> None:
        r, s = row("1.000", "1.220"), row("1.000", "1.720")
        out = pc.classify_sets([r, s], [s, r])
        self.assertEqual((out["class"], out["differing_fields"]), ("identical", []))  # the key exists in every class

    def test_multiplicity_only_has_no_differing_field(self) -> None:
        r, s = row("1.000", "1.220"), row("1.000", "1.720")
        out = pc.classify_sets([r, r, s], [r, s, s])  # equal distinct rows, different copies
        self.assertEqual(out["class"], "multiplicity_only")
        self.assertEqual(out["differing_fields"], [])
        self.assertEqual({(d["copies_a"], d["copies_b"]) for d in out["copy_differences"]}, {(2, 1), (1, 2)})
        self.assertNotIn("paired_field_differences", out)

    def test_field_value_names_fields_from_paired_rows(self) -> None:
        out = pc.classify_sets([row("1.000", "1.720")], [row("1.000", "1.220", ipkt="       5")])
        self.assertEqual(out["class"], "field_value")
        self.assertEqual(out["differing_fields"], ["ter", "ipkt"])
        self.assertFalse(out["unmatched_row_difference"])
        self.assertIsNone(out["unmatched_attribution"])

    def test_field_value_with_unmatched_rows_is_undetermined(self) -> None:
        out = pc.classify_sets([row("1.000", "1.720")], [row("1.000", "1.220"), row("1.500", "1.720")])
        self.assertEqual(out["class"], "field_value")
        self.assertEqual(out["differing_fields"], ["ter"])
        self.assertTrue(out["unmatched_row_difference"])
        self.assertEqual(out["unmatched_attribution"], "undetermined")
        self.assertEqual(len(out["unmatched_rows_b"]), 1)

    def test_every_differing_pair_is_in_exactly_one_class(self) -> None:
        r, s, t = row("1.000", "1.220"), row("1.000", "1.720"), row("3.000", "3.220")
        cases = [([r], [r]), ([r, r], [r]), ([r], [s]), ([r, s], [r, t]), ([r, r, s], [r, s, s])]
        classes = [pc.classify_sets(a, b)["class"] for a, b in cases]
        self.assertEqual(classes, ["identical", "multiplicity_only", "field_value", "field_value", "multiplicity_only"])


class TablesAndSelection(unittest.TestCase):
    def test_blank_and_malformed_lines(self) -> None:
        data = (row("1.000", "1.220") + "\n\n" + "not|a|row\n" + row("2.000", "2.220") + "\n").encode("ascii")
        table = pc.parse_table(data)
        self.assertEqual(len(table.rows), 2)
        self.assertEqual(table.blank_lines, 1)
        # a blank line is a line without the fields: listed as malformed, never skipped (evaluation packets)
        self.assertEqual([number for number, _ in table.malformed], [2, 3])
        only_blank = pc.parse_table((row("1.000", "1.220") + "\n\n").encode("ascii"))
        self.assertEqual([number for number, _ in only_blank.malformed], [2])
        good = pc.parse_table((row("1.000", "1.220") + "\n" + row("2.000", "2.220") + "\n").encode("ascii"))
        result = pc.compare_tables(good, table)
        self.assertTrue(result["structural_defect"])
        self.assertFalse(result["identical"])  # a malformed line never compares as identical

    def test_missing_final_newline_is_the_same_rows(self) -> None:
        with_newline = pc.parse_table((row("1.000", "1.220") + "\n").encode("ascii"))
        without = pc.parse_table(row("1.000", "1.220").encode("ascii"))
        self.assertEqual(with_newline.rows, without.rows)
        self.assertNotEqual(with_newline.sha256, without.sha256)

    def test_carriage_return_is_part_of_the_text(self) -> None:
        unix = pc.parse_table((row("1.000", "1.220") + "\n").encode("ascii"))
        dos = pc.parse_table((row("1.000", "1.220") + "\r\n").encode("ascii"))
        self.assertFalse(pc.compare_tables(unix, dos)["identical"])

    def test_select_rows_takes_forward_and_reverse(self) -> None:
        forward = row("1.000", "1.220")
        reverse = "|".join(["1.010", "1.210", "    203.0.113.40", "     10.11.10.10", "   443", " 24000", "6    ",
                            "       6", "     240", "       0", "       0", "    1"])
        other = row("1.000", "1.220", sport=" 24001")
        key = ("10.11.10.10", 24000, "203.0.113.40", 443, "TCP")
        self.assertEqual(pc.select_rows([forward, reverse, other], key), [forward, reverse])
        self.assertEqual(pc.normalized_key(reverse), ("203.0.113.40", 443, "10.11.10.10", 24000, "TCP"))

    def test_format_string_is_the_frozen_one(self) -> None:
        self.assertEqual(pc.FORMAT_STRING, "fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl")
        self.assertEqual(len(pc.FIELDS), 12)


if __name__ == "__main__":
    unittest.main(verbosity=1)
