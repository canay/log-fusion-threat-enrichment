"""Independent P1-P8 evaluator. Standard library only; no input code is loaded."""
from pathlib import Path
from collections import Counter, defaultdict
import argparse
import hashlib
import json
import re
import shlex
import shutil
import sys

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent.parent
BINDING = '<audit-records>/package_b_protocol/eval_inputs/e2_eval_binding.json'
BINDING_SHA = '90105FA8546453B87F3116E525F0EEDD872601915F76A047E4E84BB7F9A0C0BE'
PACKET_SHA = '9ED8B8B1674B3D322A58071A4CBE4B51ABBBE08300DB9C69BBFC9ABAB48284E0'
JOBS = '<runs>/matched_coverage_comparison/in/corpus/inputs/jobs.json'
JOBS_SHA = '50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D'
PSV_LIST = '<audit-records>/package_b_protocol/recount_inputs/psv.sha256'
PSV_LIST_SHA = 'F48A885D93E1D4DC335A71C0D49DE43D8B8792BE4968215A6D525CAC3BE12241'
FROZEN_PREFIX = '<runs>/matched_coverage_comparison/in/r3run/raw'
FIELDS = ('start', 'end', 'source_address', 'destination_address', 'source_port',
          'destination_port', 'protocol', 'input_packets', 'input_bytes',
          'output_packets', 'output_bytes', 'flags')

def sha(data):
    return hashlib.sha256(data).hexdigest().upper()

def project_json(text, names):
    """Decode only named top-level fields; skip all other values lexically.

    Unselected values are never decoded, returned, logged, or inspected.
    This projection is mandatory for the input manifest and command record.
    """
    decoder = json.JSONDecoder()
    i = 0
    def whitespace(pos):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        return pos
    def skip_value(pos):
        depth = 0
        in_string = False
        escaped = False
        while pos < len(text):
            char = text[pos]
            if in_string:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in '[{':
                depth += 1
            elif char in ']}':
                if depth == 0:
                    break
                depth -= 1
            elif char == ',' and depth == 0:
                break
            pos += 1
        return pos
    i = whitespace(i)
    assert text[i] == '{', 'Projected input must be a JSON object'
    i += 1
    result = {}
    seen = set()
    while True:
        i = whitespace(i)
        if text[i] == '}':
            assert not text[i + 1:].strip()
            return result
        key, i = decoder.raw_decode(text, i)
        assert isinstance(key, str) and key not in seen
        seen.add(key)
        i = whitespace(i)
        assert text[i] == ':'
        i = whitespace(i + 1)
        if key in names:
            result[key], i = decoder.raw_decode(text, i)
        else:
            i = skip_value(i)
        i = whitespace(i)
        assert text[i] in ',}'
        if text[i] == ',':
            i += 1

def checked_direct(path, expected):
    data = (ROOT / path).read_bytes()
    assert sha(data) == expected.upper(), 'Integrity failure: ' + path
    return data

def inspection():
    binding = json.loads(checked_direct(BINDING, BINDING_SHA))
    assert binding['packet_sha256'] == PACKET_SHA
    assert (ROOT / binding['output_folder']).resolve() == HERE
    print('binding_schema', {k: type(v).__name__ for k, v in binding.items()})
    terminal = binding['terminal_status']
    status = project_json(checked_direct(terminal['path'], terminal['sha256']).decode('utf-8-sig'), {'status'})
    print('terminal', status)
    jobs = json.loads(checked_direct(JOBS, JOBS_SHA))
    print('jobs_schema', type(jobs).__name__)
    if isinstance(jobs, list):
        print('job_entry', jobs[0])
    else:
        print('jobs_keys', list(jobs))
        for k, v in jobs.items():
            print('jobs_field_schema', k, type(v).__name__, 'first', v[0] if isinstance(v, list) and v else None)
    listing = checked_direct(PSV_LIST, PSV_LIST_SHA).decode('utf-8-sig')
    hashes = {line.split('  ', 1)[1]: line.split('  ', 1)[0] for line in listing.splitlines()}
    fp = FROZEN_PREFIX + '/20260901/reuse_gap/f1/nfdump_private.psv'
    print('fixture_first_rows', checked_direct(fp, hashes[fp]).decode('utf-8').splitlines()[:3])
    manifest = binding['run_manifest']
    maps = project_json(checked_direct(manifest['path'], manifest['sha256']).decode('utf-8-sig'), {'outputs_sha256', 'logs_sha256'})
    for k, v in maps.items():
        print('manifest_map_schema', k, type(v).__name__, 'first', next(iter(v.items())) if isinstance(v, dict) else v[:1])
    command = binding['command_record']
    print('command_record_binding', command)
    if status.get('status') == 'COMPLETED':
        lines = checked_direct(command['path'], command['sha256']).decode('utf-8-sig').splitlines()
        selected = [project_json(line, set(command['field_names'].values())) for line in lines]
        print('command_examples', selected[:1] + [x for x in selected if x.get('variant') == 'default'][:1])

def unit_key(seed, arm, pipeline):
    return str(seed) + '/' + arm + '/' + pipeline.upper()

def listed(items):
    """Always enumerate small populations, and identify intentional list omission."""
    return {'count': len(items), 'items': items if len(items) <= 50 else None,
            'list_omitted_reason': 'more than 50 entries' if len(items) > 50 else None}

def read_rows(data, path):
    # Only record terminators are removed. No strip(), numeric conversion,
    # whitespace normalization, deduplication, header skipping, or tolerance.
    text = data.decode('utf-8')
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    rows = []
    for line_no, line in enumerate(lines, 1):
        if line.endswith('\r'):
            line = line[:-1]
        row = tuple(line.split('|'))
        if len(row) != 12:
            raise ValueError(f'{path}: line {line_no}: expected 12 fields, found {len(row)}')
        if not all(re.fullmatch(r'[0-9]{10}\.[0-9]+', row[i]) for i in (0, 1)):
            raise ValueError(f'{path}: line {line_no}: fields 1 and 2 are not decimal epoch timestamps')
        rows.append(row)
    return rows

def compare_rows(frozen, other):
    """P4(a)-(c), with line-number evidence and deterministic text-only pairing."""
    positions_a, positions_b = defaultdict(list), defaultdict(list)
    for i, row in enumerate(frozen, 1):
        positions_a[row].append(i)
    for i, row in enumerate(other, 1):
        positions_b[row].append(i)
    matched, remaining_a, remaining_b = [], [], []
    for row in sorted(set(positions_a) | set(positions_b)):
        aa, bb = positions_a[row], positions_b[row]
        shared = min(len(aa), len(bb))
        matched.extend({'frozen_line': a, 'other_line': b} for a, b in zip(aa[:shared], bb[:shared]))
        remaining_a.extend((row, i) for i in aa[shared:])
        remaining_b.extend((row, i) for i in bb[shared:])
    groups_a, groups_b = defaultdict(list), defaultdict(list)
    def group_key(row):
        return row[2:7] + (row[0],)
    def sort_key(item):
        row, line_no = item
        return (row[1],) + row[7:] + (line_no,)
    for row, i in remaining_a:
        groups_a[group_key(row)].append((row, i))
    for row, i in remaining_b:
        groups_b[group_key(row)].append((row, i))
    pairs, only_a, only_b = [], [], []
    by_field = defaultdict(list)
    for key in sorted(set(groups_a) | set(groups_b)):
        aa = sorted(groups_a[key], key=sort_key)
        bb = sorted(groups_b[key], key=sort_key)
        shared = min(len(aa), len(bb))
        for (ra, ia), (rb, ib) in zip(aa[:shared], bb[:shared]):
            differing = [field for field, va, vb in zip(FIELDS, ra, rb) if va != vb]
            assert differing, 'Identical rows must be consumed before differing pairs'
            pair = {'frozen_line': ia, 'other_line': ib, 'fields': differing,
                    'frozen_row': list(ra), 'other_row': list(rb)}
            pairs.append(pair)
            for field in differing:
                by_field[field].append({'frozen_line': ia, 'other_line': ib})
        only_a.extend({'line': i, 'row': list(r)} for r, i in aa[shared:])
        only_b.extend({'line': i, 'row': list(r)} for r, i in bb[shared:])
    counts = {'matched_identical_rows': len(matched), 'differing_pairs': len(pairs),
              'rows_only_in_frozen': len(only_a), 'rows_only_in_other': len(only_b)}
    identical = len(frozen) == len(other) and Counter(frozen) == Counter(other)
    return {'frozen_rows': len(frozen), 'other_rows': len(other),
            'identical': identical, 'row_order_differs': frozen != other,
            'pure_reordering': identical and frozen != other, 'counts': counts,
            'items': {'matched_identical_rows': listed(matched), 'differing_pairs': listed(pairs),
                      'rows_only_in_frozen': listed(only_a), 'rows_only_in_other': listed(only_b)},
            'differing_fields': {f: listed(by_field[f]) for f in FIELDS if by_field[f]},
            'frozen_row_ids': listed(list(range(1, len(frozen) + 1))),
            'other_row_ids': listed(list(range(1, len(other) + 1)))}

def plus_last_decimal(text):
    whole, fraction = text.split('.')
    digits = str(int(whole + fraction) + 1).zfill(len(whole) + len(fraction))
    return digits[:-len(fraction)] + '.' + digits[-len(fraction):]

def fixtures(rows):
    assert rows and rows[0][0] != rows[0][1], 'Fixture source row must have unequal start and end'
    r = rows[0]
    incremented = list(r)
    incremented[1] = plus_last_decimal(r[1])
    r1, r2 = list(r), list(r)
    r1[1], r2[0] = r[0], r[1]
    tables = [rows, list(reversed(rows)), [tuple(incremented)] + rows[1:],
              rows[1:], rows + [r], [tuple(r1), tuple(r2)] + rows[1:]]
    n = len(rows)
    expected = [(n, 0, 0, 0), (n, 0, 0, 0), (n - 1, 1, 0, 0),
                (n - 1, 0, 1, 0), (n, 0, 0, 1), (n - 1, 1, 0, 1)]
    results = []
    for index, (table, want) in enumerate(zip(tables, expected), 1):
        result = compare_rows(rows, table)
        correct = tuple(result['counts'].values()) == want
        correct = correct and result['identical'] == (index in (1, 2))
        if index == 1:
            correct = correct and not result['row_order_differs']
        if index == 2:
            correct = correct and result['row_order_differs']
        if index in (3, 6):
            pair = result['items']['differing_pairs']['items']
            correct = correct and len(pair) == 1 and pair[0]['fields'] == ['end']
            correct = correct and pair[0]['frozen_row'] == list(r)
        if index == 6:
            correct = correct and pair[0]['other_row'] == r1
            correct = correct and result['items']['rows_only_in_other']['items'][0]['row'] == r2
        results.append({'identifier': f'X-{index}', 'expected_counts': dict(zip(result['counts'], want)),
                        'expected_identical': index in (1, 2), 'result': result,
                        'failed': not correct, 'reason': None if correct else 'fixture classification mismatch'})
    return results

class Inputs:
    def __init__(self):
        self.records = {}
        self.cache = {}

    def get(self, path, expected, source, missing_reason=None, extra_expected=None):
        if path in self.records:
            return self.cache.get(path)
        target = (ROOT / path).resolve()
        assert target.is_relative_to(ROOT), 'Input path escapes the project root'
        record = {'path': path, 'expected_sha256': expected, 'sha256_source': source,
                  'actual_sha256': None, 'verified': False, 'reasons': []}
        self.records[path] = record
        if missing_reason:
            record['reasons'].append('binding explicit missing entry: ' + str(missing_reason))
            return None
        if not expected:
            record['reasons'].append('no expected SHA-256')
            return None
        try:
            data = target.read_bytes()
        except FileNotFoundError:
            record['reasons'].append('file absent')
            return None
        actual = sha(data)
        record['actual_sha256'] = actual
        record['bytes'] = len(data)
        if actual != expected.upper():
            record['reasons'].append('SHA-256 differs from ' + source)
        if extra_expected is not None:
            record['manifest_sha256'] = extra_expected
            if not extra_expected:
                record['reasons'].append('no verified exporter hash in run manifest')
            elif actual != extra_expected.upper():
                record['reasons'].append('SHA-256 differs from run manifest')
        record['verified'] = not record['reasons']
        if record['verified']:
            self.cache[path] = data
            return data
        return None

    def entry(self, entry, extra_expected=None):
        missing = entry.get('missing') or entry.get('status') == 'missing'
        return self.get(entry['path'], entry.get('sha256'), BINDING,
                        entry.get('reason', 'unspecified') if missing else None, extra_expected)

    def refs(self, paths):
        return [{'path': p, 'sha256': self.records[p]['actual_sha256'],
                 'expected_sha256': self.records[p]['expected_sha256'],
                 'verified': self.records[p]['verified']} for p in dict.fromkeys(paths)]

def extract_exporter_argv(command_line, executable):
    """Parse POSIX shell text; execute nothing. Reject ambiguous exporter calls."""
    lexer = shlex.shlex(command_line, posix=True, punctuation_chars=';&|<>()')
    lexer.whitespace_split = True
    lexer.commenters = ''
    tokens = list(lexer)
    separators = {';', '&', '&&', '||', '|', '(', ')'}
    segments, current = [], []
    for token in tokens:
        if token in separators:
            if current:
                segments.append(current)
            current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    found = []
    for segment in segments:
        if segment[0].rsplit('/', 1)[-1] != executable:
            continue
        argv = [segment[0]]
        i = 1
        while i < len(segment):
            token = segment[i]
            if re.fullmatch(r'[<>]+&?', token):
                if len(argv) > 1 and argv[-1].isdigit():
                    argv.pop()  # IO descriptor, e.g. 2>&1
                if i + 1 >= len(segment):
                    raise ValueError('redirection has no target')
                i += 2
            else:
                argv.append(token)
                i += 1
        found.append(argv)
    if len(found) != 1:
        raise ValueError(f'expected one {executable} invocation, found {len(found)}')
    return found[0]

def identity(checks, name, left, right, reason='partition or total mismatch'):
    checks.append({'identity': name, 'left': left, 'right': right,
                   'passed': left == right, 'failed': left != right,
                   'reason': reason if left != right else None})

def validate_comparison(checks, name, result):
    c = result['counts']
    m, d, a, b = (c[x] for x in ('matched_identical_rows', 'differing_pairs', 'rows_only_in_frozen', 'rows_only_in_other'))
    identity(checks, name + ': frozen row partition', m + d + a, result['frozen_rows'])
    identity(checks, name + ': other row partition', m + d + b, result['other_rows'])
    identity(checks, name + ': multiset identity iff all three difference counts zero', result['identical'], d == a == b == 0)
    for key, item in result['items'].items():
        identity(checks, name + ': ' + key + ' evidence count', item['count'], c[key])
        if item['items'] is not None:
            identity(checks, name + ': ' + key + ' list length', len(item['items']), c[key])
    for field, item in result['differing_fields'].items():
        if item['items'] is not None:
            identity(checks, name + ': ' + field + ' list length', len(item['items']), item['count'])

def as_text_numbers(value):
    # P6 asks for values as text. Booleans stay booleans for flags and checks.
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, dict):
        return {k: as_text_numbers(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [as_text_numbers(v) for v in value]
    return value

def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')

def bootstrap():
    inputs = Inputs()
    binding = json.loads(inputs.get(BINDING, BINDING_SHA, 'lead supplied SHA-256'))
    assert binding['packet_sha256'] == PACKET_SHA
    assert (ROOT / binding['output_folder']).resolve() == HERE
    # Terminal status is the first run file read, before any run-derived quantity.
    terminal_bytes = inputs.entry(binding['terminal_status'])
    terminal = project_json(terminal_bytes.decode('utf-8-sig'), {'status'}) if terminal_bytes is not None else {}
    terminal_record = {'status_found': terminal.get('status', 'unavailable'),
                       'completed': terminal.get('status') == 'COMPLETED',
                       'input': binding['terminal_status'],
                       'reason': None if terminal.get('status') == 'COMPLETED' else 'attempt not completed'}
    jobs = json.loads(inputs.get(JOBS, JOBS_SHA, 'P2'))
    listing = inputs.get(PSV_LIST, PSV_LIST_SHA, 'P2').decode('utf-8-sig')
    hashes = {}
    for line in listing.splitlines():
        digest, path = line.split('  ', 1)
        assert path not in hashes, 'Duplicate path in PSV hash list'
        assert re.fullmatch(r'[A-Fa-f0-9]{64}', digest)
        hashes[path] = digest.upper()
    fp = FROZEN_PREFIX + '/20260901/reuse_gap/f1/nfdump_private.psv'
    raw = inputs.get(fp, hashes.get(fp), PSV_LIST)
    fixture_rows = read_rows(raw, fp) if raw is not None else None
    return inputs, binding, terminal_record, jobs, hashes, fp, fixture_rows

def run_fixture_stage(rows, path):
    history_path = HERE / 'tmp' / 'fixture_history.json'
    history = json.loads(history_path.read_text(encoding='utf-8')) if history_path.exists() else []
    if rows is None:
        results = [{'identifier': f'X-{i}', 'value': 'unevaluable', 'failed': True,
                    'reason': 'fixture frozen input missing or differs from SHA-256'} for i in range(1, 7)]
    else:
        results = fixtures(rows)
    attempt = {'code_sha256': sha(Path(__file__).read_bytes()), 'source': path,
               'results': results, 'all_passed': not any(r['failed'] for r in results)}
    history.append(attempt)
    write_json(history_path, history)
    return results, history

def comparison_aggregate(unit_ids, unit_results, checks, label):
    compared = [u for u in unit_ids if unit_results[u]['state'] == 'compared']
    missing = [u for u in unit_ids if unit_results[u]['state'] == 'missing']
    excluded = [u for u in unit_ids if unit_results[u]['state'] == 'excluded']
    same = [u for u in compared if unit_results[u]['comparison']['identical']]
    different = [u for u in compared if not unit_results[u]['comparison']['identical']]
    order = [u for u in compared if unit_results[u]['comparison']['row_order_differs']]
    result = {'units': listed(unit_ids), 'compared_units': listed(compared),
              'missing_outputs': listed([{'unit': u, 'reasons': unit_results[u]['reasons']} for u in missing]),
              'excluded_units': listed([{'unit': u, 'reasons': unit_results[u]['reasons']} for u in excluded]),
              'identical_units': listed(same),
              'nonidentical_units': listed([{'unit': u, 'counts': unit_results[u]['comparison']['counts']} for u in different]),
              'row_order_differs_units': listed(order),
              'frozen_rows': sum(unit_results[u]['comparison']['frozen_rows'] for u in compared),
              'other_rows': sum(unit_results[u]['comparison']['other_rows'] for u in compared),
              'counts': {}, 'differing_fields': {}}
    for key in ('matched_identical_rows', 'differing_pairs', 'rows_only_in_frozen', 'rows_only_in_other'):
        count = sum(unit_results[u]['comparison']['counts'][key] for u in compared)
        items = []
        if count <= 50:
            for u in compared:
                items.extend({'unit': u, **x} for x in unit_results[u]['comparison']['items'][key]['items'])
        result['counts'][key] = {'count': count, 'items': items if count <= 50 else None,
                                 'list_omitted_reason': 'more than 50 entries' if count > 50 else None}
        if count <= 50:
            identity(checks, label + ': ' + key + ' aggregate list', count, len(items))
    for field in FIELDS:
        field_units = [u for u in compared if field in unit_results[u]['comparison']['differing_fields']]
        count = sum(unit_results[u]['comparison']['differing_fields'][field]['count'] for u in field_units)
        if not count:
            continue
        items = []
        if count <= 50:
            for u in field_units:
                items.extend({'unit': u, **x} for x in unit_results[u]['comparison']['differing_fields'][field]['items'])
        result['differing_fields'][field] = {'count': count, 'items': items if count <= 50 else None,
                                           'list_omitted_reason': 'more than 50 entries' if count > 50 else None}
        if count <= 50:
            identity(checks, label + ': field ' + field + ' aggregate list', count, len(items))
    identity(checks, label + ': units = compared + missing + excluded', len(unit_ids), len(compared) + len(missing) + len(excluded))
    identity(checks, label + ': compared = identical + nonidentical', len(compared), len(same) + len(different))
    counts = result['counts']
    identity(checks, label + ': aggregate frozen rows', result['frozen_rows'], sum(counts[k]['count'] for k in ('matched_identical_rows', 'differing_pairs', 'rows_only_in_frozen')))
    identity(checks, label + ': aggregate other rows', result['other_rows'], sum(counts[k]['count'] for k in ('matched_identical_rows', 'differing_pairs', 'rows_only_in_other')))
    return result

def summarize_comparisons(units, results, checks, identifier):
    groups = defaultdict(list)
    pipelines = defaultdict(list)
    for u, item in units.items():
        groups[item['arm'] + '/' + item['pipeline']].append(u)
        pipelines[item['pipeline']].append(u)
    by_group = {k: comparison_aggregate(v, results, checks, identifier + '/' + k) for k, v in sorted(groups.items())}
    by_pipeline = {k: comparison_aggregate(v, results, checks, identifier + '/' + k) for k, v in sorted(pipelines.items())}
    total = comparison_aggregate(list(units), results, checks, identifier + '/total')
    for level_name, level in [('arm_pipeline', by_group), ('pipeline', by_pipeline)]:
        for key in ('units', 'compared_units', 'missing_outputs', 'excluded_units', 'identical_units', 'nonidentical_units', 'row_order_differs_units'):
            identity(checks, identifier + ': total ' + key + ' equals sum by ' + level_name,
                     total[key]['count'], sum(x[key]['count'] for x in level.values()))
        for key in total['counts']:
            identity(checks, identifier + ': total ' + key + ' equals sum by ' + level_name,
                     total['counts'][key]['count'], sum(x['counts'][key]['count'] for x in level.values()))
        for key in ('frozen_rows', 'other_rows'):
            identity(checks, identifier + ': total ' + key + ' equals sum by ' + level_name,
                     total[key], sum(x[key] for x in level.values()))
        for field, item in total['differing_fields'].items():
            identity(checks, identifier + ': field ' + field + ' equals sum by ' + level_name,
                     item['count'], sum(x['differing_fields'].get(field, {'count': 0})['count'] for x in level.values()))
    return {'per_unit': results, 'per_arm_pipeline': by_group, 'per_pipeline': by_pipeline, 'total': total}

def argument_check(data, spec, units, checks):
    invocations, excluded = [], []
    defaults_by_unit = defaultdict(list)
    fields = spec['field_names']
    assert set(fields) == {'variant', 'seed', 'arm', 'pipeline', 'command_line'}
    for line_no, line in enumerate(data.decode('utf-8-sig').splitlines(), 1):
        selected = project_json(line, set(fields.values()))
        item = {key: selected.get(value) for key, value in fields.items()}
        entry = {'line': line_no, 'fields': item}
        if any(value is None for value in item.values()):
            entry.update({'failed': True, 'reason': 'missing required command-record field'})
            excluded.append(entry)
            continue
        unit = unit_key(item['seed'], item['arm'], item['pipeline'])
        entry['unit'] = unit
        if item['variant'] != 'default':
            entry.update({'failed': False, 'reason': 'non-default invocation outside E2-A argument-check population'})
            excluded.append(entry)
            continue
        defaults_by_unit[unit].append(line_no)
        pipeline = item['pipeline'].upper()
        try:
            if pipeline not in ('F1', 'F2'):
                raise ValueError('unknown pipeline')
            argv = extract_exporter_argv(item['command_line'], 'nfpcapd' if pipeline == 'F1' else 'softflowd')
            forbidden = '-e' if pipeline == 'F1' else '-t'
            offending = [arg for arg in argv[1:] if arg.startswith(forbidden)]
            entry.update({'exporter_argv': argv, 'offending_arguments': offending,
                          'pass': not offending, 'failed': bool(offending),
                          'reason': 'forbidden timeout/expiry argument reaches exporter' if offending else None})
        except ValueError as error:
            entry.update({'exporter_argv': None, 'offending_arguments': [], 'pass': False,
                          'failed': True, 'reason': str(error)})
        entry['outside_job_list'] = unit not in units
        invocations.append(entry)
    coverage = {u: {'invocation_lines': defaults_by_unit[u], 'count': len(defaults_by_unit[u]),
                    'failed': len(defaults_by_unit[u]) != 1,
                    'reason': 'no default-profile invocation' if not defaults_by_unit[u] else
                              'more than one default-profile invocation' if len(defaults_by_unit[u]) > 1 else None} for u in units}
    def aggregate(records, members, label):
        passed = [r['line'] for r in records if r['pass']]
        failed = [{'line': r['line'], 'unit': r['unit'], 'offending_arguments': r['offending_arguments'], 'reason': r['reason']} for r in records if r['failed']]
        absent = [u for u in members if coverage[u]['count'] == 0]
        multiple = [{'unit': u, 'invocation_lines': coverage[u]['invocation_lines']} for u in members if coverage[u]['count'] > 1]
        identity(checks, label + ': invocations = pass + fail', len(records), len(passed) + len(failed))
        identity(checks, label + ': unit coverage partition', len(members), len(absent) + len(multiple) + sum(coverage[u]['count'] == 1 for u in members))
        return {'invocations': listed([r['line'] for r in records]), 'pass': listed(passed), 'fail': listed(failed),
                'units': listed(members), 'units_without_invocation': listed(absent),
                'units_with_multiple_invocations': listed(multiple)}
    by_group = {}
    for arm, pipeline in sorted({(u['arm'], u['pipeline']) for u in units.values()}):
        group_units = [k for k, u in units.items() if u['arm'] == arm and u['pipeline'] == pipeline]
        records = [r for r in invocations if r['fields']['arm'] == arm and r['fields']['pipeline'].upper() == pipeline]
        by_group[arm + '/' + pipeline] = aggregate(records, group_units, 'E2-A/' + arm + '/' + pipeline)
    by_pipeline = {}
    for pipeline in ('F1', 'F2'):
        members = [u for u, info in units.items() if info['pipeline'] == pipeline]
        records = [r for r in invocations if r['fields']['pipeline'].upper() == pipeline]
        by_pipeline[pipeline] = aggregate(records, members, 'E2-A/' + pipeline)
    total = aggregate(invocations, list(units), 'E2-A/total')
    identity(checks, 'E2-A: command lines = default invocations + excluded lines', len(data.decode('utf-8-sig').splitlines()), len(invocations) + len(excluded))
    for level_name, level in [('arm_pipeline', by_group), ('pipeline', by_pipeline)]:
        for key in ('invocations', 'pass', 'fail', 'units', 'units_without_invocation', 'units_with_multiple_invocations'):
            identity(checks, 'E2-A: total ' + key + ' equals sum by ' + level_name, total[key]['count'], sum(x[key]['count'] for x in level.values()))
    valid = bool(invocations) and all(r['pass'] for r in invocations) and all(not x['failed'] for x in coverage.values())
    valid = valid and not any(r['outside_job_list'] for r in invocations) and not any(r['failed'] for r in excluded)
    return {'passed': valid, 'command_record_lines': len(invocations) + len(excluded),
            'default_invocations': len(invocations), 'no_default_invocations': not invocations,
            'excluded_invocations_count': len(excluded), 'excluded_invocations': excluded,
            'invocations': invocations, 'per_unit_coverage': coverage,
            'per_arm_pipeline': by_group, 'per_pipeline': by_pipeline, 'total': total}

def quantity(identifier, definition, value, inputs, paths, results, failed=False, reasons=None):
    return {'identifier': identifier, 'definition_reference': definition, 'value': value,
            'inputs': inputs.refs(paths), 'code_path': 'src/evaluate.py',
            'failed': failed, 'reasons': reasons or [], 'results': results}

def evaluation():
    assert not (HERE / 'RUN_MANIFEST.json').exists(), 'Frozen evaluation may not be changed'
    inputs, binding, terminal, jobs, hashes, fixture_path, fixture_rows = bootstrap()
    fixture_results, fixture_history = run_fixture_stage(fixture_rows, fixture_path)
    checks = []
    for fixture in fixture_results:
        if 'result' in fixture:
            validate_comparison(checks, fixture['identifier'], fixture['result'])
    fixture_pass = all(not f['failed'] for f in fixture_results)
    # No real comparison is reachable unless all six unchanged fixtures pass.
    assert fixture_pass, 'Fix and log fixture failure, rerun all fixtures before evaluation'
    units, pools, pool_ids = {}, [], set()
    for job_no, job in enumerate(jobs, 1):
        seed, arm = str(job['seed']), job['arm']
        pid = seed + '/' + arm
        assert pid not in pool_ids, 'Duplicate job-list pool must be resolved before evaluation'
        pool_ids.add(pid)
        pools.append({'pool': pid, 'seed': seed, 'arm': arm, 'job_line_index': job_no, 'pool_id': job['pool_id']})
        for pipeline in ('F1', 'F2'):
            uid = unit_key(seed, arm, pipeline)
            units[uid] = {'seed': seed, 'arm': arm, 'pipeline': pipeline, 'pool': pid}
    pools_by_arm = {arm: listed([p['pool'] for p in pools if p['arm'] == arm]) for arm in sorted({p['arm'] for p in pools})}
    units_by_group = {arm + '/' + pipeline: listed([u for u, x in units.items() if x['arm'] == arm and x['pipeline'] == pipeline]) for arm in pools_by_arm for pipeline in ('F1', 'F2')}
    identity(checks, 'Population: pools equal sum over arms', len(pools), sum(p['count'] for p in pools_by_arm.values()))
    identity(checks, 'Population: two pipeline units per pool', len(units), 2 * len(pools))
    identity(checks, 'Population: units equal sum over arm/pipeline', len(units), sum(u['count'] for u in units_by_group.values()))
    for key, group in units_by_group.items():
        identity(checks, 'Population: ' + key + ' units equal arm pools', group['count'], pools_by_arm[key.rsplit('/', 1)[0]]['count'])
    manifest_data = inputs.entry(binding['run_manifest'])
    maps = project_json(manifest_data.decode('utf-8-sig'), {'outputs_sha256', 'logs_sha256'}) if manifest_data is not None else {}
    manifest_outputs = maps.get('outputs_sha256', {})
    run_prefix = binding['run_folder'] + '/'
    command_data = inputs.entry(binding['command_record'])
    frozen, frozen_paths, format_checks = {}, {}, []
    frozen_errors = {}
    for uid, item in units.items():
        path = f"{FROZEN_PREFIX}/{item['seed']}/{item['arm']}/{item['pipeline'].lower()}/nfdump_private.psv"
        frozen_paths[uid] = path
        data = inputs.get(path, hashes.get(path), PSV_LIST)
        if data is None:
            frozen_errors[uid] = inputs.records[path]['reasons']
            continue
        try:
            frozen[uid] = read_rows(data, path)
            format_checks.append({'path': path, 'field_count': 12, 'start_end_format': 'decimal epoch seconds in fields 1 and 2', 'passed': True, 'failed': False, 'reason': None})
        except (ValueError, UnicodeDecodeError) as error:
            frozen_errors[uid] = [str(error)]
            format_checks.append({'path': path, 'passed': False, 'failed': True, 'reason': str(error)})
    output_entries, output_rows, output_missing, output_format_errors = {}, {}, {}, {}
    extra_entries = []
    for variant, list_key in [('replay', 'replay_psv'), ('default', 'default_psv')]:
        output_entries[variant], output_rows[variant], output_missing[variant], output_format_errors[variant] = {}, {}, {}, {}
        for entry in binding[list_key]:
            uid = unit_key(entry['seed'], entry['arm'], entry['pipeline'])
            assert uid not in output_entries[variant], 'Duplicate binding unit'
            output_entries[variant][uid] = entry
            path = entry['path']
            assert path.startswith(run_prefix)
            manifest_hash = manifest_outputs.get(path[len(run_prefix):], '')
            data = inputs.entry(entry, extra_expected=manifest_hash)
            if uid not in units:
                extra_entries.append({'variant': variant, 'unit': uid, 'path': path, 'reason': 'not a job-list unit'})
            if data is None:
                output_missing[variant][uid] = inputs.records[path]['reasons']
            elif terminal['completed']:
                try:
                    output_rows[variant][uid] = read_rows(data, path)
                    format_checks.append({'path': path, 'field_count': 12, 'start_end_format': 'decimal epoch seconds in fields 1 and 2', 'passed': True, 'failed': False, 'reason': None})
                except (ValueError, UnicodeDecodeError) as error:
                    output_format_errors[variant][uid] = [str(error)]
                    format_checks.append({'path': path, 'passed': False, 'failed': True, 'reason': str(error)})
        for uid in units:
            if uid not in output_entries[variant]:
                output_missing[variant][uid] = ['unit has no entry in binding record']
    # Only hash-map values are used from the run manifest. No other section is decoded.
    manifest_log_checks = []
    for name in ('terminal_status', 'command_record'):
        path = binding[name]['path']
        relative = path[len(run_prefix):]
        for map_name in ('outputs_sha256', 'logs_sha256'):
            if relative in maps.get(map_name, {}):
                expected = maps[map_name][relative].upper()
                actual = inputs.records[path]['actual_sha256']
                manifest_log_checks.append({'path': path, 'map': map_name, 'expected_sha256': expected,
                                            'actual_sha256': actual, 'failed': actual != expected,
                                            'reason': 'log hash differs from run manifest' if actual != expected else None})
    core_paths = [BINDING, binding['terminal_status']['path'], binding['run_manifest']['path'], JOBS, PSV_LIST]
    replay_paths = core_paths + list(frozen_paths.values()) + [e['path'] for e in binding['replay_psv']]
    argument_paths = [BINDING, binding['terminal_status']['path'], JOBS, binding['command_record']['path']]
    default_paths = replay_paths + [binding['command_record']['path']] + [e['path'] for e in binding['default_psv']]
    f = quantity('F', 'P4 identical outputs, row matching with multiplicity, difference counts; P5 F',
                 'pass', inputs, [BINDING, PSV_LIST, fixture_path],
                 {'source_unit': '20260901/reuse_gap/F1', 'selected_row': 1,
                  'fixtures': fixture_results, 'execution_history': fixture_history,
                  'failure_and_fix_log': [], 'real_comparisons_started_only_after_all_fixtures_passed': True})
    quantities = [f]
    if not terminal['completed']:
        for identifier, paths in [('E2-R', replay_paths), ('E2-A', argument_paths), ('E2-D', default_paths)]:
            quantities.append(quantity(identifier, 'P5 terminal status prerequisite; P4 missing output', 'unevaluable', inputs, paths,
                                       {'status_found': terminal['status_found'], 'affected_units': list(units)},
                                       True, ['attempt not completed']))
    else:
        replay_results = {}
        for uid in units:
            if uid in output_missing['replay']:
                replay_results[uid] = {'state': 'missing', 'failed': True, 'reasons': output_missing['replay'][uid]}
            elif uid in frozen_errors or uid in output_format_errors['replay']:
                replay_results[uid] = {'state': 'excluded', 'failed': True, 'reasons': frozen_errors.get(uid, []) + output_format_errors['replay'].get(uid, [])}
            else:
                result = compare_rows(frozen[uid], output_rows['replay'][uid])
                validate_comparison(checks, 'E2-R/' + uid, result)
                replay_results[uid] = {'state': 'compared', 'comparison': result, 'failed': not result['identical'],
                                       'reasons': [] if result['identical'] else ['replay output not identical to frozen output']}
        replay_pass = all(not r['failed'] for r in replay_results.values())
        replay_summary = summarize_comparisons(units, replay_results, checks, 'E2-R')
        replay_summary['passed'] = replay_pass
        quantities.append(quantity('E2-R', 'P4 unit, identical outputs, row matching, difference counts, replay output, missing output; P5 E2-R',
                                   'pass' if replay_pass else 'fail', inputs, replay_paths, replay_summary,
                                   not replay_pass, [] if replay_pass else ['replay control did not pass']))
        if command_data is None:
            arguments = {'passed': False, 'affected_units': list(units), 'reason': 'command record missing or differs from SHA-256'}
            argument_value = 'unevaluable'
        else:
            arguments = argument_check(command_data, binding['command_record'], units, checks)
            argument_value = 'pass' if arguments['passed'] else 'fail'
        quantities.append(quantity('E2-A', 'P4 argument check of a default-profile invocation; P5 E2-A', argument_value,
                                   inputs, argument_paths, arguments, not arguments['passed'],
                                   [] if arguments['passed'] else [arguments.get('reason', 'argument or invocation coverage check did not pass')]))
        gates = []
        if not replay_pass:
            gates.append({'condition': 'replay control must pass', 'units': [{'unit': u, 'reasons': r['reasons']} for u, r in replay_results.items() if r['failed']]})
        if not arguments['passed']:
            gates.append({'condition': 'every default invocation passes with exactly one per unit',
                          'units': [{'unit': u, 'reason': r['reason']} for u, r in arguments.get('per_unit_coverage', {}).items() if r['failed']],
                          'invocations': [{'line': r['line'], 'unit': r['unit'], 'reason': r['reason'], 'offending_arguments': r['offending_arguments']} for r in arguments.get('invocations', []) if r['failed']],
                          'reason': arguments.get('reason')})
        if output_missing['default']:
            gates.append({'condition': 'no default-profile output missing', 'units': [{'unit': u, 'reasons': reasons} for u, reasons in output_missing['default'].items()]})
        if output_format_errors['default']:
            gates.append({'condition': 'default-profile format must be confirmed before use', 'units': [{'unit': u, 'reasons': reasons} for u, reasons in output_format_errors['default'].items()]})
        if gates:
            quantities.append(quantity('E2-D', 'P4 default-profile output, missing output; P5 E2-D prerequisite gates',
                                       'unevaluable', inputs, default_paths, {'failed_conditions': gates, 'default_comparison_counts_formed': False},
                                       True, [g['condition'] for g in gates]))
        else:
            default_results = {}
            for uid in units:
                result = compare_rows(frozen[uid], output_rows['default'][uid])
                validate_comparison(checks, 'E2-D/' + uid, result)
                default_results[uid] = {'state': 'compared', 'comparison': result, 'failed': False, 'reasons': []}
            default_summary = summarize_comparisons(units, default_results, checks, 'E2-D')
            quantities.append(quantity('E2-D', 'P4 unit, identical outputs, row matching, difference counts, default-profile output; P5 E2-D',
                                       'evaluated', inputs, default_paths, default_summary))
    integrity_failures = [r for r in inputs.records.values() if not r['verified']]
    result = {'packet_sha256_supplied': PACKET_SHA, 'binding_sha256': BINDING_SHA,
              'method': {'comparison': 'exact emitted field text, including spaces; no tolerance or numeric conversion',
                         'row_terminators': 'LF or CRLF delimit records and are not fields',
                         'row_order_differs': 'true iff emitted sequences of full rows differ; can reflect content changes as well as ordering',
                         'pure_reordering': 'identical multiset and different emitted row sequence',
                         'matching': 'full-row multiset intersection first; leftovers grouped by address/port/protocol/start text, sorted by end and remaining fields as text; deterministic line-number tie break for identical leftovers',
                         'numeric_values': 'counts and indices serialized as text; flags are booleans',
                         'invocation_parser': 'POSIX shell lexical parsing only; redirections excluded; only nfpcapd or softflowd argv checked',
                         'decision_engine_used': False, 'input_code_used': False, 'network_used': False,
                         'source_manifest_projection': ['outputs_sha256', 'logs_sha256'],
                         'command_record_projection': list(binding['command_record']['field_names']),
                         'computation_order': ['F', 'E2-R', 'E2-A', 'E2-D']},
              'terminal_status': terminal,
              'populations': {'pool_count': len(pools), 'pools': pools, 'pools_per_arm': pools_by_arm,
                              'unit_count': len(units), 'units': units, 'units_per_arm_pipeline': units_by_group,
                              'excluded_binding_outputs_count': len(extra_entries), 'excluded_binding_outputs': extra_entries,
                              'frozen_inputs_missing_or_excluded_count': len(frozen_errors), 'frozen_inputs_missing_or_excluded': frozen_errors,
                              'missing_output_units': output_missing,
                              'missing_output_counts': {v: len(items) for v, items in output_missing.items()},
                              'output_format_exclusions': output_format_errors},
              'input_integrity': {'files_checked': len(inputs.records), 'records': list(inputs.records.values()),
                                  'failed_files_count': len(integrity_failures), 'failed_files': integrity_failures,
                                  'manifest_log_crosschecks': manifest_log_checks},
              'format_checks': format_checks, 'quantities': quantities,
              'identities': {'checked': len(checks), 'failed': any(x['failed'] for x in checks),
                             'failed_count': sum(x['failed'] for x in checks), 'checks': checks}}
    result = as_text_numbers(result)
    write_json(HERE / 'tmp' / 'E2_EVAL.draft.json', result)
    print(json.dumps({'draft_written': True, 'fixture_stage': 'pass',
                      'failed_or_unevaluable': [{'identifier': q['identifier'], 'value': q['value'], 'reasons': q['reasons']} for q in quantities if q['failed']],
                      'integrity_failures': [{'path': r['path'], 'reasons': r['reasons']} for r in integrity_failures],
                      'identity_failures': [x for x in checks if x['failed']]}))

def summary_from_json(result):
    lines = ['Independent E2 evaluation, computed solely from the packet-authorized inputs.', '',
             'Terminal status: ' + result['terminal_status']['status_found'] + '.',
             'Populations: ' + result['populations']['pool_count'] + ' pools; ' + result['populations']['unit_count'] + ' units.', '']
    for q in result['quantities']:
        lines.append(q['identifier'] + ': ' + q['value'] + '.')
        for reason in q['reasons']:
            lines.append('Reason: ' + reason + '.')
        if q['identifier'] == 'F':
            lines.append('All six packet fixtures precede every real comparison; their complete results and execution history are retained in the JSON.')
        elif q['identifier'] == 'E2-A' and 'total' in q['results']:
            total = q['results']['total']
            lines.append('Default invocations: ' + total['invocations']['count'] + '; passing: ' + total['pass']['count'] + '; failing: ' + total['fail']['count'] + '.')
        elif q['identifier'] in ('E2-R', 'E2-D') and 'total' in q['results']:
            total = q['results']['total']
            lines.append('Identical units: ' + total['identical_units']['count'] + '; missing outputs: ' + total['missing_outputs']['count'] + '.')
            for name, item in total['counts'].items():
                lines.append(name + ': ' + item['count'] + '.')
        lines.append('')
    lines.extend(['Input integrity failures: ' + result['input_integrity']['failed_files_count'] + '.',
                  'Partition/total identities checked: ' + result['identities']['checked'] + '; failed: ' + result['identities']['failed_count'] + '.',
                  'Full per-unit, per-arm/pipeline, invocation, field, missing/excluded-item and identity evidence is in E2_EVAL.json. Counts are serialized as text; emitted field whitespace is preserved.',
                  'Row-order difference means unequal full emitted sequences; pure_reordering separately identifies order-only changes.',
                  'No decision-engine code, prior result, external comparison value, network, or other agent was used.'])
    return '\n'.join(lines) + '\n'

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--inspect', action='store_true')
    parser.add_argument('--fixtures', action='store_true')
    parser.add_argument('--evaluate', action='store_true')
    args = parser.parse_args()
    if args.inspect:
        inspection()
    elif args.fixtures:
        _, _, _, _, _, path, rows = bootstrap()
        results, _ = run_fixture_stage(rows, path)
        print(json.dumps({'fixture_stage_passed': all(not r['failed'] for r in results), 'failures': [r for r in results if r['failed']]}))
    elif args.evaluate:
        evaluation()
    else:
        parser.error('choose --inspect, --fixtures, or --evaluate')
