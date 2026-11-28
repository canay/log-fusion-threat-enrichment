"""Record comparison of the package B protocol (MC-20261115-R1-PACKAGE-B, locked v10): the unit comparison rule of
3.5, the pair classes of 2.6 and the known-difference fixtures of 3.4.




One implementation serves E2 (replay control and default comparison, 288 units each) and E1 (the 288 pair
comparisons of 2.6). Everything is compared as EMITTED TEXT: no field is stripped, parsed or rounded for identity,
and there is no tolerance (3.5). Fields are named by the tokens of the frozen format string, because the twelfth
token is nfdump's `%fl`, whose emitted value this module compares without interpreting it.

Rules implemented, with the protocol sentence each comes from:
  rows       every line of the exporter's raw output; a row has exactly the 12 fields of the frozen format string
             (2.6 population check; evaluation packets: a line without them, a blank line included, is a structural
             input defect: it is listed, never skipped and never repaired)
  identical  same number of rows and same multiset of rows as full text; row order is recorded, not compared (3.5)
  matching   (1) rows identical as full text are matched one to one first (multiset intersection);
             (2) the remaining rows are grouped by key (addresses, ports, protocol) and start text, sorted inside a
                 group by end text and then by the remaining fields as text, and paired in that order;
             (3) rows left unpaired are rows only in one table (3.5)
  classes    identical; multiplicity-only (equal sets of distinct rows, different copy counts; no differing field);
             field-value (different sets of distinct rows; differing fields named by the paired rows, unpaired rows
             reported apart with attribution `undetermined`) (2.6)
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Iterable, Sequence

FORMAT_STRING = "fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl"
FIELDS = ("tsr", "ter", "sa", "da", "sp", "dp", "pr", "ipkt", "ibyt", "opkt", "obyt", "fl")
FIELD_MEANING = {
    "tsr": "start", "ter": "end", "sa": "source address", "da": "destination address", "sp": "source port",
    "dp": "destination port", "pr": "protocol", "ipkt": "input packets", "ibyt": "input bytes",
    "opkt": "output packets", "obyt": "output bytes", "fl": "nfdump %fl as emitted",
}
_GROUP_INDEX = (2, 3, 4, 5, 6, 0)  # key (addresses, ports, protocol) and start text
_SORT_INDEX = (1, 7, 8, 9, 10, 11)  # end text, then the remaining fields as text
_PAIRABLE = frozenset(FIELDS[i] for i in _SORT_INDEX)
assert tuple(FORMAT_STRING[len("fmt:"):].replace("%", "").split("|")) == FIELDS
assert sorted(_GROUP_INDEX + _SORT_INDEX) == list(range(len(FIELDS)))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


@dataclass(frozen=True)
class Table:
    """One exporter output file, read as text without interpretation."""

    rows: tuple[str, ...]  # well-formed rows in file order, full emitted text
    malformed: tuple[tuple[int, str], ...]  # (1-based line number, text) of every line without the 12 fields
    blank_lines: int  # how many of the malformed lines are blank (information only)
    sha256: str
    size: int


def parse_table(data: bytes) -> Table:
    """Split raw bytes into rows. latin-1 maps every byte to one character, so no byte is lost or altered."""
    text = data.decode("latin-1")
    lines = text.split("\n")
    if lines and lines[-1] == "":  # the newline that ends the last row
        lines.pop()
    rows: list[str] = []
    malformed: list[tuple[int, str]] = []
    blank = 0
    for number, line in enumerate(lines, start=1):
        # EVERY line is a row candidate (evaluation packets E1 P2 and E2: "every line of the unit's exporter
        # output"): a blank line lacks the fields and is malformed like any other, it is never skipped.
        if line.count("|") != len(FIELDS) - 1:
            malformed.append((number, line))
            blank += 0 if line.strip() else 1
        else:
            rows.append(line)
    assert len(rows) + len(malformed) == len(lines), "TOOL FAULT: the line partition is not exhaustive"
    return Table(tuple(rows), tuple(malformed), blank, sha256_bytes(data), len(data))


def split_fields(row: str) -> tuple[str, ...]:
    parts = tuple(row.split("|"))
    if len(parts) != len(FIELDS):
        raise ValueError(f"row without the {len(FIELDS)} fields of the frozen format string: {row!r}")
    return parts


def _group_key(row: str) -> tuple[str, ...]:
    parts = split_fields(row)
    return tuple(parts[i] for i in _GROUP_INDEX)


def _sort_key(row: str) -> tuple[str, ...]:
    parts = split_fields(row)
    return tuple(parts[i] for i in _SORT_INDEX)


def normalized_key(row: str) -> tuple[str, int, str, int, str]:
    """(source address, source port, destination address, destination port, protocol) under the normalization of the
    frozen analyzer's `parse_psv` (analyze_full_r3.py lines 121-130): fields stripped of surrounding spaces, ports as
    integers, protocol `6` as TCP, `17` as UDP, any other as its first token in upper case. Used only to SELECT the
    rows of a pair (2.6) and to resolve a selected record (2.7); identity is always decided on the emitted text."""
    parts = [part.strip() for part in split_fields(row)]
    token = parts[6].split()[0] if parts[6].split() else ""
    protocol = {"6": "TCP", "17": "UDP"}.get(token, token.upper())
    return (parts[2], int(parts[4]), parts[3], int(parts[5]), protocol)


def compare_rows(rows_a: Sequence[str], rows_b: Sequence[str]) -> dict[str, Any]:
    """The matching rule of 3.5 between table A (the frozen side) and table B (the other side)."""
    count_a, count_b = Counter(rows_a), Counter(rows_b)
    common = count_a & count_b
    matched = sum(common.values())
    groups_a: dict[tuple[str, ...], list[str]] = defaultdict(list)
    groups_b: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for row in (count_a - common).elements():
        groups_a[_group_key(row)].append(row)
    for row in (count_b - common).elements():
        groups_b[_group_key(row)].append(row)
    pairs: list[dict[str, Any]] = []
    only_a: list[str] = []
    only_b: list[str] = []
    for key in sorted(set(groups_a) | set(groups_b)):
        left = sorted(groups_a.get(key, []), key=_sort_key)
        right = sorted(groups_b.get(key, []), key=_sort_key)
        paired = min(len(left), len(right))
        for index in range(paired):
            fields_a, fields_b = split_fields(left[index]), split_fields(right[index])
            differing = [FIELDS[i] for i in range(len(FIELDS)) if fields_a[i] != fields_b[i]]
            assert differing, "TOOL FAULT: identical rows survived the multiset intersection"
            assert set(differing) <= _PAIRABLE, "TOOL FAULT: a pair differs in its own grouping key"
            pairs.append({"a": left[index], "b": right[index], "fields": differing})
        only_a.extend(left[paired:])
        only_b.extend(right[paired:])
    # internal invariants (a positive finding is reported only when the partition reconciles with both totals)
    assert matched + len(pairs) + len(only_a) == len(rows_a), "TOOL FAULT: table A does not reconcile"
    assert matched + len(pairs) + len(only_b) == len(rows_b), "TOOL FAULT: table B does not reconcile"
    identical = not pairs and not only_a and not only_b
    assert identical == (count_a == count_b), "TOOL FAULT: identity and multiset equality disagree"
    field_counts = Counter(name for pair in pairs for name in pair["fields"])
    return {
        "identical": identical,
        "rows_a": len(rows_a),
        "rows_b": len(rows_b),
        "matched_identical_rows": matched,
        "differing_pairs": pairs,
        "only_in_a": sorted(only_a),
        "only_in_b": sorted(only_b),
        "differing_field_counts": {name: field_counts[name] for name in FIELDS if field_counts[name]},
        "order_equal": list(rows_a) == list(rows_b),
    }


def compare_tables(table_a: Table, table_b: Table) -> dict[str, Any]:
    """Unit comparison of 3.5 with the structural facts of both files. A table with a malformed line is never
    identical to anything: the malformed lines are listed and the unit is marked `structural_defect`."""
    result = compare_rows(table_a.rows, table_b.rows)
    result["malformed_a"] = [{"line": number, "text": text} for number, text in table_a.malformed]
    result["malformed_b"] = [{"line": number, "text": text} for number, text in table_b.malformed]
    result["blank_lines_a"], result["blank_lines_b"] = table_a.blank_lines, table_b.blank_lines
    result["sha256_a"], result["sha256_b"] = table_a.sha256, table_b.sha256
    result["structural_defect"] = bool(table_a.malformed or table_b.malformed)
    if result["structural_defect"]:
        result["identical"] = False
    if table_a.sha256 == table_b.sha256:
        assert result["identical"] or result["structural_defect"], "TOOL FAULT: equal bytes compared as different"
    return result


def classify_sets(rows_a: Sequence[str], rows_b: Sequence[str]) -> dict[str, Any]:
    """The pair classes of 2.6 for two comparison sets (A the frozen pair, B the twin)."""
    result = compare_rows(rows_a, rows_b)
    distinct_a, distinct_b = set(rows_a), set(rows_b)
    if result["identical"]:
        difference_class = "identical"
    elif distinct_a == distinct_b:
        difference_class = "multiplicity_only"
    else:
        difference_class = "field_value"
    out: dict[str, Any] = {"class": difference_class, "rows_a": len(rows_a), "rows_b": len(rows_b),
                           "matched_identical_rows": result["matched_identical_rows"], "differing_fields": []}
    if difference_class == "multiplicity_only":
        count_a, count_b = Counter(rows_a), Counter(rows_b)
        out["copy_differences"] = [{"row": row, "copies_a": count_a[row], "copies_b": count_b[row]}
                                   for row in sorted(distinct_a) if count_a[row] != count_b[row]]
        assert out["copy_differences"], "TOOL FAULT: multiplicity-only without a copy difference"
        out["differing_fields"] = []  # a multiplicity-only difference has no differing field (2.6)
    elif difference_class == "field_value":
        out["paired_field_differences"] = result["differing_pairs"]
        out["differing_fields"] = sorted({name for pair in result["differing_pairs"] for name in pair["fields"]},
                                         key=FIELDS.index)
        out["unmatched_rows_a"], out["unmatched_rows_b"] = result["only_in_a"], result["only_in_b"]
        out["unmatched_row_difference"] = bool(result["only_in_a"] or result["only_in_b"])
        out["unmatched_attribution"] = "undetermined" if out["unmatched_row_difference"] else None
        assert result["differing_pairs"] or out["unmatched_row_difference"], "TOOL FAULT: empty field-value difference"
    return out


def select_rows(rows: Iterable[str], forward_key: tuple[str, int, str, int, str]) -> list[str]:
    """The comparison set of a pair (2.6): every row whose normalized key equals the forward key or its reverse."""
    source, source_port, destination, destination_port, protocol = forward_key
    reverse_key = (destination, destination_port, source, source_port, protocol)
    return [row for row in rows if normalized_key(row) in (forward_key, reverse_key)]


# ---------------------------------------------------------------------------------------------------------------------
# Comparator fixtures of 3.4 (known-difference controls), built from one frozen psv file.

def _bump_last_digit(text: str) -> str:
    """Increase a decimal text by one unit of its last emitted digit, keeping its width and padding."""
    stripped = text.strip()
    assert stripped and "." in stripped, f"fixture X-3 needs a decimal text, got {text!r}"
    digits = len(stripped.split(".", 1)[1])
    bumped = str(Decimal(stripped) + Decimal(1).scaleb(-digits))
    assert len(bumped.split(".", 1)[1]) == digits, "TOOL FAULT: the bumped text changed its number of decimals"
    leading = text[: len(text) - len(text.lstrip())]
    trailing = text[len(text.rstrip()):]
    return leading + bumped + trailing


def build_fixtures(rows: Sequence[str]) -> list[dict[str, Any]]:
    """The six fixtures X-1 to X-6 of 3.4 with the classification each must return. The changed row is the first row
    for which the constructed rows are new to the table, so that the expected result is exact."""
    rows = list(rows)
    assert len(rows) >= 2, "the fixture table needs at least two rows"
    present = set(rows)

    def with_field(row: str, index: int, value: str) -> str:
        parts = list(split_fields(row))
        parts[index] = value
        return "|".join(parts)

    def first(predicate) -> int:
        for index, row in enumerate(rows):
            if predicate(row):
                return index
        raise AssertionError("no row of the fixture table satisfies the fixture's precondition")

    x3 = first(lambda row: with_field(row, 1, _bump_last_digit(split_fields(row)[1])) not in present)
    x4 = first(lambda row: rows.count(row) == 1)
    x5 = first(lambda row: rows.count(row) == 1)
    x6 = first(lambda row: split_fields(row)[0] != split_fields(row)[1]
               and with_field(row, 1, split_fields(row)[0]) not in present
               and with_field(row, 0, split_fields(row)[1]) not in present)
    row3, row6 = rows[x3], rows[x6]
    r1 = with_field(row6, 1, split_fields(row6)[0])  # end text replaced by r's start text
    r2 = with_field(row6, 0, split_fields(row6)[1])  # start text replaced by r's end text
    return [
        {"id": "X-1", "what": "the file against itself", "other": list(rows),
         "expect": {"identical": True, "differing_pairs": 0, "only_in_a": 0, "only_in_b": 0, "order_equal": True,
                    "fields": []}},
        {"id": "X-2", "what": "its rows in reversed order", "other": list(reversed(rows)),
         "expect": {"identical": True, "differing_pairs": 0, "only_in_a": 0, "only_in_b": 0, "order_equal": False,
                    "fields": []}},
        {"id": "X-3", "what": "one row's end field increased by one unit of the last emitted decimal digit",
         "other": rows[:x3] + [with_field(row3, 1, _bump_last_digit(split_fields(row3)[1]))] + rows[x3 + 1:],
         "expect": {"identical": False, "differing_pairs": 1, "only_in_a": 0, "only_in_b": 0, "order_equal": False,
                    "fields": [["ter"]]}},
        {"id": "X-4", "what": "one row removed", "other": rows[:x4] + rows[x4 + 1:],
         "expect": {"identical": False, "differing_pairs": 0, "only_in_a": 1, "only_in_b": 0, "order_equal": False,
                    "fields": []}},
        {"id": "X-5", "what": "one row duplicated", "other": rows[:x5 + 1] + [rows[x5]] + rows[x5 + 1:],
         "expect": {"identical": False, "differing_pairs": 0, "only_in_a": 0, "only_in_b": 1, "order_equal": False,
                    "fields": []}},
        {"id": "X-6", "what": "a split: r replaced by r1 (end := r's start) and r2 (start := r's end)",
         "other": rows[:x6] + [r1, r2] + rows[x6 + 1:],
         "expect": {"identical": False, "differing_pairs": 1, "only_in_a": 0, "only_in_b": 1, "order_equal": False,
                    "fields": [["ter"]]}},
    ]


def run_fixtures(rows: Sequence[str]) -> dict[str, Any]:
    """Run X-1 to X-6. Each fixture must return exactly its expected classification (3.4); the fixtures are fixed
    by the protocol and are never changed to make the comparison code pass (7.3)."""
    results = []
    for fixture in build_fixtures(rows):
        got = compare_rows(list(rows), fixture["other"])
        observed = {"identical": got["identical"], "differing_pairs": len(got["differing_pairs"]),
                    "only_in_a": len(got["only_in_a"]), "only_in_b": len(got["only_in_b"]),
                    "order_equal": got["order_equal"], "fields": [pair["fields"] for pair in got["differing_pairs"]]}
        results.append({"id": fixture["id"], "what": fixture["what"], "expected": fixture["expect"],
                        "observed": observed, "pass": observed == fixture["expect"]})
    assert [item["id"] for item in results] == ["X-1", "X-2", "X-3", "X-4", "X-5", "X-6"]
    return {"fixtures": results, "all_pass": all(item["pass"] for item in results), "rows_in_fixture_table": len(rows)}
