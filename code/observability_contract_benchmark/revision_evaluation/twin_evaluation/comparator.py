"""Text-preserving multiset comparator and exact numeric field readers."""
from collections import Counter, defaultdict
from decimal import Decimal
from fractions import Fraction
import re

FIELDS = ('start', 'end', 'source_address', 'destination_address', 'source_port',
          'destination_port', 'protocol', 'input_packets', 'input_bytes',
          'output_packets', 'output_bytes', 'flags')
KEY_POS = (2, 4, 3, 5, 6)

def raw_key(row):
    return tuple(row[i] for i in KEY_POS)

def normalized_key(row):
    p = row[6].strip().split()[0]
    return (row[2].strip(), int(row[4].strip()), row[3].strip(),
            int(row[5].strip()), {'6': 'TCP', '17': 'UDP'}.get(p, p.upper()))

def rational(text):
    return Fraction(Decimal(text.strip()))

def time_field(text):
    s = text.strip()
    if re.fullmatch(r'[0-9]+\.[0-9]{3}', s):
        milliseconds = rational(s) * 1000
        assert milliseconds.denominator == 1
        return {'kind': 'available', 'milliseconds': milliseconds.numerator}
    if re.fullmatch(r'[0-9]+(?:\.[0-9]{0,2})?', s):
        return {'kind': 'unavailable precision'}
    return {'kind': 'unexpected format'}

def duration(row):
    a, b = time_field(row[0]), time_field(row[1])
    if a['kind'] == b['kind'] == 'available':
        return {'kind': 'available', 'milliseconds': b['milliseconds']-a['milliseconds']}
    return {'kind': 'no duration', 'fields': {k: v for k, v in [('start', a), ('end', b)] if v['kind'] != 'available'}}

def packets(row):
    if re.fullmatch(r'[0-9]+', row[7].strip()):
        return {'kind': 'available', 'count': int(row[7].strip())}
    return {'kind': 'unexpected format'}

def compare(frozen, twin):
    """P4(a)-(c). Strings retain every space inside each emitted field."""
    a, b = Counter(map(tuple, frozen)), Counter(map(tuple, twin))
    common = a & b
    left, right = a-common, b-common
    ga, gb = defaultdict(list), defaultdict(list)
    for counts, groups in [(left, ga), (right, gb)]:
        for row, n in counts.items():
            groups[(raw_key(row), row[0])].extend([row]*n)
    paired, only_a, only_b = [], [], []
    for key in sorted(ga.keys() | gb.keys()):
        aa = sorted(ga[key], key=lambda r: (r[1], r[7:]))
        bb = sorted(gb[key], key=lambda r: (r[1], r[7:]))
        n = min(len(aa), len(bb))
        for x, y in zip(aa[:n], bb[:n]):
            paired.append({'frozen': x, 'twin': y,
                           'differing_fields': [name for name, xx, yy in zip(FIELDS, x, y) if xx != yy]})
        only_a.extend(aa[n:])
        only_b.extend(bb[n:])
    identical = a == b
    classification = 'identical' if identical else ('multiplicity-only' if set(a) == set(b) else 'field-value')
    return {
        'identical': identical, 'classification': classification,
        'frozen_size': len(frozen), 'twin_size': len(twin),
        'identical_rows_matched': sum(common.values()),
        'differing_row_pairs': paired,
        'only_frozen': only_a, 'only_twin': only_b,
        'unmatched_field_attribution': 'undetermined',
        'copy_count_differences': [
            {'row': r, 'frozen_copies': a[r], 'twin_copies': b[r]}
            for r in sorted(a.keys() | b.keys()) if a[r] != b[r]
        ] if classification == 'multiplicity-only' else [],
    }

def fixtures(rows):
    """All six fixtures use the complete verified frozen table, unaltered base."""
    r = tuple(rows[0])
    assert time_field(r[1])['kind'] == 'available'
    assert r[0] != r[1]
    end = r[1]
    digits = len(end.strip().split('.')[1])
    bump = format(Decimal(end.strip()) + Decimal(1).scaleb(-digits), f'.{digits}f')
    bump = end[:len(end)-len(end.lstrip())] + bump + end[len(end.rstrip()):]
    changed = r[:1] + (bump,) + r[2:]
    split1 = r[:1] + (r[0],) + r[2:]
    split2 = (r[1],) + r[1:]
    scenarios = [
        ('X-1', list(rows), (True, 0, 0, 0, [])),
        ('X-2', list(reversed(rows)), (True, 0, 0, 0, [])),
        ('X-3', [changed]+list(rows[1:]), (False, 1, 0, 0, ['end'])),
        ('X-4', list(rows[1:]), (False, 0, 1, 0, [])),
        ('X-5', list(rows)+[r], (False, 0, 0, 1, [])),
        ('X-6', [split1, split2]+list(rows[1:]), (False, 1, 0, 1, ['end'])),
    ]
    results = []
    for identifier, other, expected in scenarios:
        result = compare(rows, other)
        fields = sorted({f for p in result['differing_row_pairs'] for f in p['differing_fields']})
        actual = (result['identical'], len(result['differing_row_pairs']), len(result['only_frozen']), len(result['only_twin']), fields)
        results.append({'identifier': identifier, 'expected_signature': expected,
                        'actual_signature': actual, 'passed': actual == expected,
                        'row_order_changed': list(rows) != other, 'comparison': result})
    return {'results': results, 'all_passed': all(r['passed'] for r in results),
            'base_table_size': len(rows), 'failure_and_fix_history': []}
