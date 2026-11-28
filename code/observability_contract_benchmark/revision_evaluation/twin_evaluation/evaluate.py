"""Independent P1-P8 evaluation. Run with python -B src/evaluate.py.

Writes candidates only under tmp; freeze.py validates and freezes them later.
No input Python file is executed/imported; AST is used only to inspect text.
"""
import ast
from collections import Counter, defaultdict
import csv
from fractions import Fraction
import io
import json
from pathlib import Path

from inputs import OUTPUT, ROOT, BASE, BINDING, FIXED, PACKET_HASH, Reader, decode, digest, hash_list, manifest_maps
from comparator import FIELDS, raw_key, normalized_key, rational, time_field, duration, packets, compare, fixtures

RULES = ('tuple_unique', 'nearest_time', 'declared_contract', 'guarded_contract')
CLASSES = ('accepted', 'EMPTY_UNRESOLVED', 'MULTIPLE_ABSTAIN', 'CONTRACT_ABSTAIN')
PIPES = ('F1', 'F2')
ENGINES = ('T1', 'T2')
VARIANTS = ('frozen', 'twin')
WITNESSES = ('duration_filter', 'count_check')
FROZEN_FIELDS = ('seed', 'arm', 'traffic_pipeline', 'threat_engine', 'rule', 'event_id', 'outcome', 'selected_traffic_id')
TWIN_FIELDS = set(FROZEN_FIELDS)-{'outcome'} | {'decision_class'}
LABEL_MAP = {x: 'accepted' for x in ('UNIQUE_CORRECT', 'UNIQUE_MIXED', 'UNIQUE_WRONG')}
LABEL_MAP.update({x: x for x in CLASSES if x != 'accepted'})
CHECKS = []

def check(name, lhs, rhs, scope=None):
    ok = lhs == rhs
    CHECKS.append({'identity': name, 'scope': scope, 'left': lhs, 'right': rhs,
                   'passed': ok, 'failed': not ok, 'reason': None if ok else 'identity does not hold'})
    return ok

def counted(items, selector=None):
    items = list(items)
    d = {'count': len(items)}
    if len(items) <= 50:
        d['items'] = items
    else:
        d['items_reference'] = selector or 'corresponding detailed item table in this quantity'
        d['list_omission_reason'] = 'more than fifty entries; detailed population is retained'
    return d

def share(n, d):
    return {'numerator': n, 'denominator': d, 'value': Fraction(n, d) if d else 'undefined',
            'reason': None if d else 'empty population', 'population_size': d}

def exact_strings(obj):
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return obj
    if isinstance(obj, Fraction):
        return f'{obj.numerator}/{obj.denominator}'
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): exact_strings(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [exact_strings(v) for v in obj]
    raise TypeError(type(obj).__name__)

def dump(path, obj):
    path.write_text(json.dumps(exact_strings(obj), ensure_ascii=False, indent=2)+'\n', encoding='utf-8', newline='\n')

def unit_id(unit):
    return '/'.join(map(str, unit))

def source_confirmation(data):
    source = data.decode('utf-8-sig')
    tree = ast.parse(source)
    assignments = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign)
                   for t in node.targets if isinstance(t, ast.Name)}
    rules = ast.literal_eval(assignments['RULES'])
    vocabulary = ast.literal_eval(assignments['OUTCOMES'])
    functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    decision = functions['outcome']
    truth = next(n for n in decision.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'truth' for t in n.targets))
    before = '\n'.join(source.splitlines()[decision.lineno-1:truth.lineno-1])
    source_fields = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assertions = {
        'four_rules_confirmed': rules == RULES,
        'six_labels_confirmed_without_reporting_labels': set(vocabulary) == set(LABEL_MAP),
        'eight_frozen_fields_confirmed': set(FROZEN_FIELDS) <= source_fields,
        'truth_read_after_selection': '_truth_nonces' not in before and 'chosen =' in before,
        'normalization_confirmed': all(x in ast.get_source_segment(source, functions['parse_psv']) for x in ['part.strip()', 'int(parts[4])', 'int(parts[5])', '"6": "TCP", "17": "UDP"']),
    }
    for name, ok in assertions.items():
        check('source '+name, ok, True)
    return {'assertions': assertions, 'decision_function_line': decision.lineno,
            'truth_only_boundary_line': truth.lineno,
            'policy': 'Existing engine decisions canonicalized only; no truth labeling or engine execution.'}

class Exporter:
    def __init__(self, data, path):
        self.path = path
        self.rows = []
        self.malformed = []
        self.key_index = defaultdict(list)
        self.resolution_index = defaultdict(list)
        self.format_issues = []
        self.line_count = 0
        self.present = data is not None
        if data is None:
            return
        for line_no, line in enumerate(data.decode('utf-8-sig').splitlines(), 1):
            self.line_count += 1
            row = tuple(line.split('|'))
            if len(row) != 12:
                self.malformed.append({'line': line_no, 'reason': 'field count is not twelve', 'field_count': len(row), 'emitted_text': line})
                continue
            record = {'line': line_no, 'fields': row}
            self.rows.append(record)
            try:
                key = normalized_key(row)
                self.key_index[key].append(record)
            except (ValueError, IndexError):
                self.malformed.append({'line': line_no, 'reason': 'five-tuple cannot be normalized', 'fields': row})
                continue
            for field, pos in [('start', 0), ('end', 1)]:
                status = time_field(row[pos])
                if status['kind'] != 'available':
                    self.format_issues.append({'line': line_no, 'field': field, 'text': row[pos], 'reason': status['kind']})
            if packets(row)['kind'] != 'available':
                self.format_issues.append({'line': line_no, 'field': 'input_packets', 'text': row[7], 'reason': 'unexpected format'})
            try:
                k = (key, rational(row[0]), rational(row[1]))
                self.resolution_index[k].append(record)
            except (ValueError, ArithmeticError):
                pass  # Already reported above; any selected ID fails resolution.
        width_bad = sum(x['reason'] == 'field count is not twelve' for x in self.malformed)
        check('exporter lines = twelve-field rows + malformed-width rows', self.line_count, len(self.rows)+width_bad, path)

    def metadata(self):
        return {'path': self.path, 'present_and_verified': self.present,
                'emitted_line_population': counted(range(1, self.line_count+1)),
                'twelve_field_record_population': counted([x['line'] for x in self.rows]),
                'malformed_records': self.malformed, 'format_issues': self.format_issues,
                'format_issue_count': len(self.format_issues),
                'distinct_records_with_format_issue': counted(sorted({x['line'] for x in self.format_issues})),
                'start_end_three_decimal_format_confirmed': self.present and not any(x['field'] in ('start', 'end') for x in self.format_issues),
                'field_order': FIELDS}

class PublicTable:
    def __init__(self, data, path):
        self.path, self.present = path, data is not None
        self.by_id, self.rows, self.defects = defaultdict(list), [], []
        if data is None:
            return
        reader = csv.DictReader(io.StringIO(data.decode('utf-8-sig'), newline=''))
        header = ['traffic_id', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto', 'start_epoch', 'end_epoch']
        if reader.fieldnames != header:
            self.defects.append({'reason': 'public traffic header differs', 'path': path})
        for i, row in enumerate(reader, 2):
            self.rows.append(row)
            if set(row) != set(header) or any(x is None for x in row.values()):
                self.defects.append({'reason': 'public traffic row schema differs', 'line': i})
            self.by_id[row.get('traffic_id')].append(row)

def resolve(identifier, exporter, public):
    if not exporter.present or not public.present:
        return None, None, 'missing file'
    if exporter.malformed or public.defects:
        return None, None, 'malformed exporter output or public table'
    matches = public.by_id.get(identifier, [])
    if len(matches) != 1:
        return None, None, 'selected record unresolved: public identifier does not name exactly one row'
    t = matches[0]
    try:
        key = (t['src_ip'], int(t['src_port']), t['dest_ip'], int(t['dest_port']), t['proto'])
        rows = exporter.resolution_index.get((key, rational(t['start_epoch']), rational(t['end_epoch'])), [])
    except (ValueError, ArithmeticError):
        rows = []
    if len(rows) != 1:
        return None, None, 'selected record unresolved: exact key/start/end does not name exactly one exporter row'
    record = rows[0]
    r = record['fields']
    identity = {'selected_traffic_id': identifier, 'key': raw_key(r), 'start': r[0], 'end': r[1]}
    return identity, record, None

def identity_key(decision):
    s = decision['selected_record']
    return (tuple(s['key']), s['start'], s['end'])

def equal_decisions(a, b):
    return a['decision_class'] == b['decision_class'] and (a['decision_class'] != 'accepted' or identity_key(a) == identity_key(b))

def build_pairs(jobs, sessions, ledger, levels):
    seeds = [j['seed'] for j in jobs]
    by_session = defaultdict(list)
    ledger_scope = []
    for i, row in enumerate(ledger):
        if row['arm'] == 'reuse_gap' and row['seed'] in seeds and row['surface'] == 'traffic':
            by_session[(row['seed'], row['session_id'])].append({'time': Fraction(row['timestamp']), 'direction': row['direction'], 'source_row': i+1})
            ledger_scope.append(i+1)
    session_scope = [s for s in sessions if s['arm'] == 'reuse_gap' and s['seed'] in seeds]
    pairs, defects, pools, candidates = [], [], [], []
    def manifest_key(d):
        return (d['src_ip'], int(d['src_port']), d['dest_ip'], int(d['dest_port']), d['proto'])
    keys, starts = {}, {}
    join_failures = {}
    counts = Counter((s['seed'], s['session_id']) for s in session_scope)
    for s in session_scope:
        k = (s['seed'], s['session_id'])
        # The ledger stores session_id, not tuple columns. Resolve its forward
        # tuple via that foreign key in the supplied session manifest. Require
        # pre==post, so no surface/NAT choice is inferred for reuse-gap data.
        if counts[k] != 1:
            join_failures[k] = 'duplicate session identifier in manifest'
        elif manifest_key(s['pre']) != manifest_key(s['post']):
            join_failures[k] = 'ambiguous forward five-tuple: pre and post differ'
        elif not by_session[k] or not any(p['direction'] == 'forward' for p in by_session[k]):
            join_failures[k] = 'missing traffic-surface forward ledger packets'
        else:
            keys[k] = manifest_key(s['post'])
            starts[k] = min(p['time'] for p in by_session[k])
    for job in jobs:
        seed = job['seed']
        ss = [s for s in session_scope if s['seed'] == seed]
        benign = [s for s in ss if s['threat'] is not True]
        threats = [s for s in ss if s['threat'] is True]
        for s in threats:
            k = (seed, s['session_id'])
            candidate = {'seed': seed, 'threat_session_id': s['session_id']}
            candidates.append(candidate)
            if k in join_failures:
                defects.append(candidate | {'reason': join_failures[k]})
                continue
            unknown_benign = [x['session_id'] for x in benign if (seed, x['session_id']) in join_failures]
            matches = [x for x in benign if keys.get((seed, x['session_id'])) == keys[k]]
            if unknown_benign:
                defects.append(candidate | {'reason': 'benign tuple unresolved; uniqueness cannot be established', 'sessions': unknown_benign})
                continue
            if len(matches) != 1:
                defects.append(candidate | {'reason': 'no matching benign session' if not matches else 'more than one matching benign session', 'matching_sessions': [x['session_id'] for x in matches]})
                continue
            b = matches[0]
            delta = starts[(seed, b['session_id'])] - starts[k]
            distances = {level: abs(delta-level) for level in levels}
            nearest = [level for level in levels if distances[level] == min(distances.values())]
            if len(nearest) != 1:
                defects.append(candidate | {'reason': 'start difference exactly midway between gap levels', 'start_difference_s': delta})
                continue
            level = nearest[0]
            forward = keys[k]
            pairs.append(candidate | {'pair_id': f'{seed}/{s["session_id"]}/{b["session_id"]}',
                'benign_session_id': b['session_id'], 'forward_key': forward,
                'reverse_key': (forward[2], forward[3], forward[0], forward[1], forward[4]),
                'threat_first_traffic_packet_s': starts[k], 'benign_first_traffic_packet_s': starts[(seed, b['session_id'])],
                'start_difference_s': delta, 'gap_level_s': level, 'absolute_deviation_s': abs(delta-level)})
        pool_pairs = [p for p in pairs if p['seed'] == seed]
        pool_defects = [d for d in defects if d['seed'] == seed]
        check('threat-session candidates = paired + defective', len(threats), len(pool_pairs)+len(pool_defects), seed)
        gaps = [{'gap_level_s': g, 'pairs': counted([p['pair_id'] for p in pool_pairs if p['gap_level_s'] == g])} for g in levels]
        check('pool pairs = sum over gap levels', len(pool_pairs), sum(g['pairs']['count'] for g in gaps), seed)
        pools.append({'seed': seed, 'pool_id': job['pool_id'], 'sessions': counted([s['session_id'] for s in ss]),
                      'threat_session_candidates': counted([s['session_id'] for s in threats]),
                      'benign_sessions': counted([s['session_id'] for s in benign]),
                      'paired': counted([p['pair_id'] for p in pool_pairs]), 'by_gap_level': gaps,
                      'structural_defect_count': len(pool_defects), 'structural_defects': pool_defects})
    deviations = []
    for level in levels:
        pp = [p for p in pairs if p['gap_level_s'] == level]
        maximum = max((p['absolute_deviation_s'] for p in pp), default=None)
        deviations.append({'gap_level_s': level, 'population_size': len(pp),
            'population': counted([p['pair_id'] for p in pp]),
            'maximum_absolute_deviation_s': maximum if maximum is not None else 'undefined',
            'reason': None if pp else 'empty gap-level population',
            'maximizers': counted([p['pair_id'] for p in pp if p['absolute_deviation_s'] == maximum])})
    check('all candidates = pairs + pair-definition defects', len(candidates), len(pairs)+len(defects))
    scope = {'ledger_traffic_rows_used': counted(ledger_scope),
             'ledger_rows_outside_reuse_traffic_scope': len(ledger)-len(ledger_scope),
             'session_rows_used': len(session_scope), 'session_rows_outside_reuse_pools': len(sessions)-len(session_scope),
             'exclusion_reason': 'P2/P4 restrict private truth use to reuse-gap pair construction and traffic-surface gap times',
             'tuple_join': 'ledger (seed, session_id) -> unique session manifest row; pre and post forward keys required equal',
             'join_failures': [{'seed': k[0], 'session_id': k[1], 'reason': v} for k,v in join_failures.items()]}
    return pairs, defects, pools, deviations, scope

def record_comparisons(pairs, pair_defects, pools, deviations, levels, exporters, scope):
    results, defective = [], []
    for bad in pair_defects:
        for pipe in PIPES:
            defective.append(bad | {'pipeline': pipe, 'failed': True})
    for pair in pairs:
        for pipe in PIPES:
            seed = pair['seed']
            item = {'pair_id': pair['pair_id'], 'seed': seed, 'pipeline': pipe, 'gap_level_s': pair['gap_level_s']}
            tables = {v: exporters[(v, seed, pipe)] for v in VARIANTS}
            errors = []
            for v, table in tables.items():
                if not table.present:
                    errors.append({'variant': v, 'reason': 'missing file', 'path': table.path})
                elif table.malformed:
                    errors.append({'variant': v, 'reason': 'malformed exporter output', 'path': table.path})
            sets = {v: sorted([r for k in {pair['forward_key'], pair['reverse_key']} for r in t.key_index.get(k, [])], key=lambda r:r['line']) for v,t in tables.items()}
            if not errors and not sets['frozen']:
                errors.append({'variant': 'frozen', 'reason': 'empty frozen comparison set'})
            populations = {v: {'size': len(rr) if tables[v].present else 'unevaluable',
                               'reason': None if tables[v].present else 'missing file',
                               'rows': rr} for v,rr in sets.items()}
            if errors:
                defective.append(item | {'reasons': errors, 'comparison_sets': populations, 'failed': True})
                continue
            comp = compare([r['fields'] for r in sets['frozen']], [r['fields'] for r in sets['twin']])
            check('frozen multiset partition', comp['frozen_size'], comp['identical_rows_matched']+len(comp['differing_row_pairs'])+len(comp['only_frozen']), unit_id((pair['pair_id'], pipe)))
            check('twin multiset partition', comp['twin_size'], comp['identical_rows_matched']+len(comp['differing_row_pairs'])+len(comp['only_twin']), unit_id((pair['pair_id'], pipe)))
            part = None
            if comp['classification'] == 'field-value':
                part = {'paired_differing_fields': sorted({f for p in comp['differing_row_pairs'] for f in p['differing_fields']}),
                        'paired_field_differences': comp['differing_row_pairs'],
                        'unmatched_rows_frozen': comp['only_frozen'], 'unmatched_rows_twin': comp['only_twin'],
                        'unmatched_field_attribution': 'undetermined'}
                check('field-value pair has paired differences or unmatched rows', bool(part['paired_field_differences'] or part['unmatched_rows_frozen'] or part['unmatched_rows_twin']), True, item)
            results.append(item | {'comparison_sets': populations, 'identical': comp['identical'],
                'difference_class': comp['classification'], 'field_value_parts': part,
                'row_matching': comp, 'failed': False})
    groups = []
    for pipe in PIPES:
        for level in levels:
            rr = [r for r in results if r['pipeline'] == pipe and r['gap_level_s'] == level]
            dd = [d for d in defective if d['pipeline'] == pipe and d.get('gap_level_s') == level]
            parts = {c: counted([r['pair_id'] for r in rr if r['difference_class'] == c]) for c in ('identical', 'multiplicity-only', 'field-value')}
            fields = {f: counted([r['pair_id'] for r in rr if r['field_value_parts'] and f in r['field_value_parts']['paired_differing_fields']]) for f in FIELDS}
            unmatched = [r['pair_id'] for r in rr if r['field_value_parts'] and (r['field_value_parts']['unmatched_rows_frozen'] or r['field_value_parts']['unmatched_rows_twin'])]
            check('record classes partition eligible pairs', sum(x['count'] for x in parts.values()), len(rr), [pipe, level])
            groups.append({'pipeline': pipe, 'gap_level_s': level, 'formed_pairs_with_this_level': len(rr)+len(dd),
                           'eligible_pairs': counted([r['pair_id'] for r in rr]), 'classes': parts,
                           'paired_field_pair_counts': fields, 'field_value_pairs_with_unmatched_rows': counted(unmatched),
                           'identical_share': share(parts['identical']['count'], len(rr)),
                           'structural_defect_count': len(dd), 'structural_defects': dd})
    formed = 2*(len(pairs)+len(pair_defects))
    check('formed pair-pipeline units = eligible + defective', formed, len(results)+len(defective))
    check('record eligible total = pipeline/gap subtotals', len(results), sum(g['eligible_pairs']['count'] for g in groups))
    return {'pool_population': counted([p['seed'] for p in pools]), 'pools': pools,
            'pairs': pairs, 'pair_definition_defects': pair_defects,
            'pair_count': len(pairs), 'maximum_deviation_by_gap': deviations,
            'private_input_scope': scope, 'formed_pair_pipeline_count': formed,
            'eligible_pair_pipeline_count': len(results), 'comparisons': results, 'by_pipeline_gap': groups,
            'structural_defect_count': len(defective), 'structural_defects': defective,
            'structural_defects_per_pool': [{'seed': p['seed'], 'count': sum(d['seed']==p['seed'] for d in defective), 'items': [d for d in defective if d['seed']==p['seed']]} for p in pools]}

def prepare_decisions(frozen_bytes, twin_bytes, seeds, exporters, publics):
    rows = {v: defaultdict(list) for v in VARIANTS}
    scope = {}
    source_errors = []
    frozen = decode(frozen_bytes) if frozen_bytes is not None else []
    scoped = []
    excluded = []
    for i, row in enumerate(frozen):
        if row.get('arm') == 'reuse_gap':
            # Only these eight fields are ever used from an in-scope frozen row.
            scoped.append(({k: row.get(k) for k in FROZEN_FIELDS}, i+1, set(FROZEN_FIELDS) <= set(row)))
        else:
            excluded.append(i+1)
    scope['frozen_source_rows'] = len(frozen)
    scope['frozen_reuse_rows'] = len(scoped)
    scope['frozen_outside_scope'] = counted(excluded, 'source row indices with arm other than reuse_gap')
    scope['exclusion_reason'] = 'P2: only reuse-gap frozen decisions are read'
    check('frozen source rows = reuse-gap + excluded scope', len(frozen), len(scoped)+len(excluded))
    streams = [('frozen', None, scoped)]
    for seed in seeds:
        obj = decode(twin_bytes[seed]) if twin_bytes[seed] is not None else []
        streams.append(('twin', seed, [(r, i+1, set(r) == TWIN_FIELDS) for i,r in enumerate(obj)]))
    for variant, file_seed, stream in streams:
        for row, line, schema_ok in stream:
            unit = (row.get('seed'), row.get('traffic_pipeline'), row.get('threat_engine'), row.get('rule'), row.get('event_id'))
            errors = []
            if not schema_ok:
                errors.append('decision row schema differs')
            if row.get('arm') != 'reuse_gap':
                errors.append('decision row arm is not reuse_gap')
            if row.get('seed') not in seeds or (file_seed is not None and row.get('seed') != file_seed):
                errors.append('decision row seed differs from its pool')
            if unit[1] not in PIPES or unit[2] not in ENGINES or unit[3] not in RULES or not unit[4]:
                errors.append('invalid pipeline, engine, rule or event identifier')
            cls = LABEL_MAP.get(row.get('outcome')) if variant == 'frozen' else row.get('decision_class')
            if cls not in CLASSES:
                errors.append('decision class outside fixed vocabulary')
                cls = None
            selected = row.get('selected_traffic_id')
            if (cls == 'accepted' and (not isinstance(selected, str) or not selected)) or (cls in CLASSES and cls != 'accepted' and selected != ''):
                errors.append('selected-record identifier contradicts decision class')
            decision = {'decision_class': cls}
            record = None
            if cls == 'accepted' and not errors:
                identity, record, error = resolve(selected, exporters[(variant, unit[0], unit[1])], publics[(variant, unit[0], unit[1])])
                if error:
                    errors.append(error)
                else:
                    decision['selected_record'] = identity
            if cls == 'accepted' and 'selected_record' not in decision:
                decision['unresolved_selected_traffic_id'] = selected
            rows[variant][unit].append({'source_row': line, 'decision': decision, 'record': record, 'errors': errors})
    # All completeness and uniqueness assertions are performed before counts.
    completeness = []
    for seed in seeds:
        for pipe in PIPES:
            for engine in ENGINES:
                for rule in RULES:
                    group = (seed, pipe, engine, rule)
                    event_counts = {v: {u[4]: len(rr) for u,rr in rows[v].items() if u[:4] == group} for v in VARIANTS}
                    reasons = []
                    for v in VARIANTS:
                        if not event_counts[v]:
                            reasons.append(f'{v}: group has no decision rows')
                        if any(n != 1 for n in event_counts[v].values()):
                            reasons.append(f'{v}: duplicate units')
                    if set(event_counts['frozen']) != set(event_counts['twin']):
                        reasons.append('event identifier sets differ')
                    if twin_bytes[seed] is None or frozen_bytes is None:
                        reasons.append('missing file')
                    completeness.append({'seed': seed, 'pipeline': pipe, 'engine': engine, 'rule': rule,
                         'event_counts': event_counts, 'passed': not reasons, 'failed': bool(reasons), 'reasons': reasons})
    universe = sorted(rows['frozen'].keys() | rows['twin'].keys(), key=lambda u: tuple(map(str,u)))
    units, internal = [], {}
    for unit in universe:
        reasons = []
        missing_file = frozen_bytes is None or (unit[0] in twin_bytes and twin_bytes[unit[0]] is None)
        if missing_file:
            reasons.append({'reason': 'missing file'})
        for v in VARIANTS:
            rr = rows[v].get(unit, [])
            if not missing_file and not rr:
                reasons.append({'variant': v, 'reason': 'unmatched unit'})
            elif len(rr) > 1:
                reasons.append({'variant': v, 'reason': 'duplicated unit', 'row_count': len(rr), 'source_rows': [r['source_row'] for r in rr]})
            for row in rr:
                reasons.extend({'variant': v, 'reason': error, 'source_row': row['source_row']} for error in row['errors'])
        output = {'unit_id': unit_id(unit), 'seed': unit[0], 'pipeline': unit[1], 'engine': unit[2], 'rule': unit[3], 'event_id': unit[4],
                  'row_occurrences': {v: len(rows[v].get(unit, [])) for v in VARIANTS},
                  'failed': bool(reasons), 'reasons': reasons}
        if reasons:
            output['decisions'] = {v: [r['decision'] for r in rows[v].get(unit, [])] for v in VARIANTS}
        else:
            output['decisions'] = {v: rows[v][unit][0]['decision'] for v in VARIANTS}
            output['equal'] = equal_decisions(output['decisions']['frozen'], output['decisions']['twin'])
            internal[unit_id(unit)] = {v: rows[v][unit][0]['record'] for v in VARIANTS}
        units.append(output)
    return units, internal, completeness, scope

def decision_summary(units, completeness, scope, seeds):
    groups, by_pool = [], []
    for rule in RULES:
        for engine in ENGINES:
            for pipe in PIPES:
                rr = [u for u in units if (u['rule'],u['engine'],u['pipeline']) == (rule,engine,pipe)]
                valid, bad = [u for u in rr if not u['failed']], [u for u in rr if u['failed']]
                classes = {v: {c: counted([u['unit_id'] for u in valid if u['decisions'][v]['decision_class'] == c]) for c in CLASSES} for v in VARIANTS}
                eq = [u['unit_id'] for u in valid if u['equal']]
                neq = [u for u in valid if not u['equal']]
                group = [rule, engine, pipe]
                check('decision formed = eligible + defective', len(rr), len(valid)+len(bad), group)
                check('decision eligible = equal + unequal', len(valid), len(eq)+len(neq), group)
                for v in VARIANTS:
                    check('canonical classes partition eligible decision units', len(valid), sum(c['count'] for c in classes[v].values()), group+[v])
                for seed in seeds:
                    ss = [u for u in rr if u['seed'] == seed]
                    by_pool.append({'seed': seed, 'rule': rule, 'engine': engine, 'pipeline': pipe,
                        'formed': counted([u['unit_id'] for u in ss]), 'eligible': counted([u['unit_id'] for u in ss if not u['failed']]),
                        'defective': counted([u['unit_id'] for u in ss if u['failed']]),
                        'source_row_occurrences': {v:sum(u['row_occurrences'][v] for u in ss) for v in VARIANTS}})
                groups.append({'rule': rule, 'engine': engine, 'pipeline': pipe,
                    'formed_units': len(rr), 'eligible_units': counted([u['unit_id'] for u in valid]),
                    'canonical_classes': classes, 'equal_units': counted(eq), 'equal_share': share(len(eq),len(valid)),
                    'unequal_unit_count': len(neq), 'unequal_units': neq,
                    'structural_defect_count': len(bad), 'structural_defects': bad})
    valid = [u for u in units if not u['failed']]
    bad = [u for u in units if u['failed']]
    check('decision formed total = eligible + defective', len(units), len(valid)+len(bad))
    check('decision group total = eligible units', sum(g['eligible_units']['count'] for g in groups), len(valid))
    check('decision pool total = formed units', sum(g['formed']['count'] for g in by_pool), len(units))
    return {'completeness_asserted_before_counts': True, 'completeness_assertions': completeness,
            'source_scope': scope, 'formed_unit_count': len(units), 'eligible_unit_count': len(valid),
            'structural_defect_count': len(bad), 'structural_defects': bad,
            'units': units, 'by_rule_engine_pipeline': groups, 'by_pool_rule_engine_pipeline': by_pool}

def witness_decision(base, record, rule):
    cls = base['decision_class']
    if cls in ('EMPTY_UNRESOLVED', 'MULTIPLE_ABSTAIN'):
        return {'decision': 'not_applicable', 'carried_class': cls}, None
    if cls == 'CONTRACT_ABSTAIN':
        return None, 'declared contract has CONTRACT_ABSTAIN'
    row = record['fields']
    dur, count = duration(row), packets(row)
    details = dict(base['selected_record'])
    details['duration_milliseconds'] = dur['milliseconds'] if dur['kind'] == 'available' else 'undefined'
    details['duration_status'] = dur
    details['input_packets_field'] = row[7]
    details['input_packets_status'] = count
    if rule == 'duration_filter':
        if dur['kind'] != 'available':
            return {'selected_record': details}, 'duration field gives no decision: '+', '.join(f+': '+x['kind'] for f,x in dur['fields'].items())
        rejected = dur['milliseconds'] >= 320
    else:
        if count['kind'] != 'available':
            return {'selected_record': details}, 'input-packets field gives no decision: unexpected format'
        rejected = count['count'] >= 10
    return {'decision': 'rejected' if rejected else 'accepted', 'selected_record': details}, None

def equal_witness(a, b):
    if a['decision'] != b['decision']:
        return False
    if a['decision'] == 'rejected':
        return True
    if a['decision'] == 'not_applicable':
        return a['carried_class'] == b['carried_class']
    return identity_key(a) == identity_key(b)

def witness_summary(decision_units, records, seeds):
    units = []
    for base in decision_units:
        if base['rule'] != 'declared_contract':
            continue
        for rule in WITNESSES:
            uid = '/'.join(map(str,(base['seed'],base['pipeline'],base['engine'],rule,base['event_id'])))
            item = {k: base[k] for k in ('seed','pipeline','engine','event_id')}
            item.update({'unit_id': uid, 'rule': rule, 'declared_contract_unit_id': base['unit_id'], 'decisions': {}})
            reasons = []
            if base['failed']:
                reasons.append({'reason': 'declared-contract unit is a structural input defect', 'underlying_reasons': base['reasons']})
            else:
                for v in VARIANTS:
                    decision, error = witness_decision(base['decisions'][v], records[base['unit_id']][v], rule)
                    item['decisions'][v] = decision
                    if error:
                        reasons.append({'variant': v, 'reason': error})
            item['failed'], item['reasons'] = bool(reasons), reasons
            if not reasons:
                item['equal'] = equal_witness(item['decisions']['frozen'], item['decisions']['twin'])
            units.append(item)
    groups, by_pool = [], []
    for rule in WITNESSES:
        for engine in ENGINES:
            for pipe in PIPES:
                rr = [u for u in units if (u['rule'],u['engine'],u['pipeline']) == (rule,engine,pipe)]
                valid, bad = [u for u in rr if not u['failed']], [u for u in rr if u['failed']]
                classes = {v: {c: counted([u['unit_id'] for u in valid if u['decisions'][v]['decision'] == c]) for c in ('accepted','rejected','not_applicable')} for v in VARIANTS}
                carried = {v: {c: counted([u['unit_id'] for u in valid if u['decisions'][v].get('carried_class') == c]) for c in ('EMPTY_UNRESOLVED','MULTIPLE_ABSTAIN')} for v in VARIANTS}
                eq = [u['unit_id'] for u in valid if u['equal']]
                neq = [u for u in valid if not u['equal']]
                context = [rule,engine,pipe]
                check('witness formed = eligible + defective', len(rr), len(valid)+len(bad), context)
                check('witness eligible = equal + unequal', len(valid), len(eq)+len(neq), context)
                for v in VARIANTS:
                    check('witness classes partition eligible units', len(valid), sum(c['count'] for c in classes[v].values()), context+[v])
                    check('not_applicable = carried-class subtotal', classes[v]['not_applicable']['count'], sum(c['count'] for c in carried[v].values()), context+[v])
                for seed in seeds:
                    ss = [u for u in rr if u['seed'] == seed]
                    by_pool.append({'seed': seed, 'rule': rule, 'engine': engine, 'pipeline': pipe,
                        'formed': counted([u['unit_id'] for u in ss]), 'eligible': counted([u['unit_id'] for u in ss if not u['failed']]),
                        'defective': counted([u['unit_id'] for u in ss if u['failed']])})
                groups.append({'rule': rule, 'post_hoc': True, 'engine': engine, 'pipeline': pipe,
                    'formed_units': len(rr), 'eligible_units': counted([u['unit_id'] for u in valid]),
                    'decisions_by_variant': classes, 'not_applicable_carried_classes': carried,
                    'equal_units': counted(eq), 'equal_share': share(len(eq),len(valid)),
                    'unequal_unit_count': len(neq), 'unequal_units': neq,
                    'structural_defect_count': len(bad), 'structural_defects': bad})
    check('witness formed total = twice declared-contract units', len(units), 2*sum(u['rule']=='declared_contract' for u in decision_units))
    valid, bad = [u for u in units if not u['failed']], [u for u in units if u['failed']]
    check('witness group total = eligible units', sum(g['eligible_units']['count'] for g in groups), len(valid))
    check('witness pool total = formed units', sum(g['formed']['count'] for g in by_pool), len(units))
    check('witness formed total = eligible + defective', len(units), len(valid)+len(bad))
    return {'thresholds': {'duration_filter': {'post_hoc': True, 'reject_when': 'duration_milliseconds >= 320', 'equality_rejects': True},
                           'count_check': {'post_hoc': True, 'reject_when': 'input_packets >= 10', 'equality_rejects': True}},
            'formed_unit_count': len(units), 'eligible_unit_count': len(valid), 'structural_defect_count': len(bad),
            'structural_defects': bad, 'units': units, 'by_rule_engine_pipeline': groups, 'by_pool_rule_engine_pipeline': by_pool}

def summary_from_json(data):
    lines = ['# Independent E1 evaluation', '',
             'Computed only from the packet inputs. Emitted text is preserved; new time arithmetic uses exact fractions. No truth labels were assigned or compared.', '',
             'Terminal status: '+str(data['terminal_status']['status'])+'.', '']
    for q in data['quantities']:
        lines.append('## '+q['identifier'])
        value = q['value']
        if isinstance(value, str):
            lines.append(value+': '+str(q.get('reason')))
        elif q['identifier'] == 'F':
            lines.append('Comparator fixtures: '+('all passed.' if value['all_passed'] else 'FAILED; see JSON.'))
        elif q['identifier'] == 'E1-R':
            lines.extend(['| Pipeline | Gap (s, exact) | Eligible | Identical | Multiplicity only | Field value |',
                          '|---|---:|---:|---:|---:|---:|'])
            for g in value['by_pipeline_gap']:
                c = g['classes']
                lines.append(f"| {g['pipeline']} | {g['gap_level_s']} | {g['eligible_pairs']['count']} | {c['identical']['count']} | {c['multiplicity-only']['count']} | {c['field-value']['count']} |")
            lines.append('Structural pair/pipeline defects: '+value['structural_defect_count']+'.')
            lines.append('Ledger session identifiers join to manifest tuples; equality of pre/post keys is required. Maximum gap deviations and all pair populations are in JSON.')
        else:
            lines.extend(['| Rule | Eligible | Equal | Unequal | Defective |', '|---|---:|---:|---:|---:|'])
            gg = value['by_rule_engine_pipeline']
            for rule in dict.fromkeys(g['rule'] for g in gg):
                rr = [g for g in gg if g['rule'] == rule]
                totals = [sum(int(g[k]['count']) for g in rr) for k in ('eligible_units','equal_units')]
                totals += [sum(int(g[k]) for g in rr) for k in ('unequal_unit_count','structural_defect_count')]
                lines.append('| '+rule+' | '+' | '.join(map(str,totals))+' |')
            if q['identifier'] == 'E1-W':
                lines.append('Both witnesses are post hoc: duration ≥320 ms and input packets ≥10 reject, including equality. Abstentions remain in denominators.')
        lines.append('')
    failed = [c for c in data['identity_checks'] if c['failed']]
    lines.append('Identity checks: '+('all passed.' if not failed else 'FAILED; see JSON.'))
    lines.append('Input integrity defects: '+str(len(data['input_integrity']['defects']))+'.')
    lines.append('Detailed populations, unequal units, record identities, format issues, input hashes and structural defects are retained in E1_EVAL.json.')
    return '\n'.join(lines)+'\n'

def main():
    if (OUTPUT/'RUN_MANIFEST.json').exists():
        raise RuntimeError('Outputs are already frozen; refusing to recompute.')
    tmp = OUTPUT/'tmp'
    tmp.mkdir(exist_ok=True)
    reader = Reader()
    binding_bytes = reader.fixed(BINDING)
    if binding_bytes is None:
        raise RuntimeError('Binding integrity failure; no other run input can be authorized.')
    binding = decode(binding_bytes)
    assert binding['packet_sha256'] == PACKET_HASH
    assert (ROOT/binding['output_folder']).resolve() == OUTPUT
    status_bytes = reader.bound(binding['terminal_status'])
    status = decode(status_bytes).get('status') if status_bytes is not None else 'missing or differing file'
    completed = status == 'COMPLETED'
    terminal = {'status': status, 'completed': completed, 'verified': status_bytes is not None}
    # Fixtures precede every real multiset, decision, and witness comparison.
    psv_list_path = '<audit-records>/package_b_protocol/recount_inputs/psv.sha256'
    psv_hashes = hash_list(reader.fixed(psv_list_path))
    fixture_path = BASE+'r3run/raw/20260901/reuse_gap/f1/nfdump_private.psv'
    fixture_data = reader.read(fixture_path, psv_hashes.get(fixture_path), psv_list_path)
    fixture_exporter = Exporter(fixture_data, fixture_path)
    if fixture_exporter.present and not fixture_exporter.malformed and fixture_exporter.rows:
        fvalue = fixtures([r['fields'] for r in fixture_exporter.rows])
        fvalue['source_path'] = fixture_path
    else:
        fvalue = {'all_passed': False, 'results': [], 'reason': 'fixture source absent or malformed', 'failure_and_fix_history': []}
    dump(tmp/'fixture_results.json', fvalue)
    if not fvalue['all_passed']:
        raise RuntimeError('Comparator fixtures did not pass; no real comparisons were performed. Retained tmp/fixture_results.json.')
    values = {'F': fvalue}
    provenance = {}
    metadata = []
    if not completed:
        for identifier in ('E1-R','E1-D','E1-W'):
            values[identifier] = 'unevaluable'
    else:
        # Extract only the four authorized hash maps from the input run manifest.
        manifest_bytes = reader.bound(binding['run_manifest'])
        maps = manifest_maps(manifest_bytes) if manifest_bytes is not None else {}
        hash_bytes = reader.bound(binding['decision_hash_file'])
        decision_hashes = decode(hash_bytes).get('files', {}) if hash_bytes is not None else {}
        run_prefix = binding['run_folder'].rstrip('/')+'/'
        def secondary(entry, data, mapping, authority, required=True):
            if data is None or not entry:
                return None
            path = entry['path']
            rel = path.removeprefix(run_prefix)
            expected = mapping.get(rel, mapping.get(path))
            if expected is None:
                if required:
                    reader.defects.append({'path': path, 'reason': 'missing secondary hash entry', 'authority': authority})
                    return None
                return data
            actual = digest(data)
            ok = actual == expected.upper()
            reader.records.append({'path': path, 'sha256': actual, 'expected_sha256': expected.upper(), 'authority': authority, 'verified': ok})
            if not ok:
                reader.defects.append({'path': path, 'reason': 'SHA-256 differs', 'authority': authority})
                return None
            return data
        hash_bytes = secondary(binding['decision_hash_file'], hash_bytes, maps.get('decision_hash_files', {}), 'run manifest decision_hash_files')
        if hash_bytes is None:
            decision_hashes = {}
        bound_data = {}
        for category in ('twin_psv', 'twin_decisions', 'twin_public_traffic_tables'):
            for entry in binding[category]:
                data = reader.bound(entry)
                if category == 'twin_psv':
                    data = secondary(entry, data, maps.get('outputs_sha256', {}), 'run manifest outputs_sha256')
                if category == 'twin_decisions':
                    data = secondary(entry, data, decision_hashes, 'decision-hash file')
                    data = secondary(entry, data, maps.get('decision_files_sha256', {}), 'run manifest decision_files_sha256')
                if category == 'twin_public_traffic_tables':
                    data = secondary(entry, data, maps.get('outputs_sha256', {}), 'run manifest outputs_sha256', required=False)
                bound_data[(category, entry.get('seed'), entry.get('pipeline'))] = (entry.get('path'), data)
        def bound_for(category, seed, pipe=None):
            k = (category, seed, pipe)
            if k not in bound_data:
                reader.defects.append({'category': category, 'seed': seed, 'pipeline': pipe, 'reason': 'missing file: no binding entry'})
                return None, None
            return bound_data[k]
        config = decode(reader.fixed('r3pkg/configs/full_r3_execution_relaunch2.json'))
        levels = sorted(Fraction(x) for x in config['reuse_gap_support_s'])
        check('gap-level support has no duplicates', len(levels), len(set(levels)))
        all_jobs = decode(reader.fixed('corpus/inputs/jobs.json'))
        jobs = [j for j in all_jobs if j['arm'] == 'reuse_gap']
        seeds = [j['seed'] for j in jobs]
        check('reuse-gap pool has one job per seed', len(seeds), len(set(seeds)))
        for j in jobs:
            check('job pool ID equals P2 SHA-derived pool ID', j['pool_id'], digest(f"pool:{j['seed']}:reuse_gap".encode('ascii'))[:20], j['seed'])
        sessions = decode(reader.fixed('corpus/private/session_manifest.json'))
        ledger = decode(reader.fixed('corpus/private/packet_ledger.json'))
        pairs, pair_defects, pools, deviations, scope = build_pairs(jobs, sessions, ledger, levels)
        scope['job_rows_outside_reuse_gap'] = len(all_jobs)-len(jobs)
        scope['job_rows_in_scope'] = len(jobs)
        provenance = source_confirmation(reader.fixed('r3pkg/src/analyze_full_r3.py'))
        public_list_path = '<audit-records>/package_b_protocol/recount_inputs/public_tables.sha256'
        public_hashes = hash_list(reader.fixed(public_list_path))
        exporters, publics = {}, {}
        for job in jobs:
            seed = job['seed']
            for pipe in PIPES:
                frozen_path = BASE+f'r3run/raw/{seed}/reuse_gap/{pipe.lower()}/nfdump_private.psv'
                frozen_data = reader.read(frozen_path, psv_hashes.get(frozen_path), psv_list_path)
                twin_path, twin_data = bound_for('twin_psv', seed, pipe)
                public_path = BASE+f"r3analysis/public_inputs/{job['pool_id']}/traffic_{pipe}.csv"
                public_data = reader.read(public_path, public_hashes.get(public_path), public_list_path)
                twin_public_path, twin_public_data = bound_for('twin_public_traffic_tables', seed, pipe)
                for v, path, data, tp, td in [('frozen',frozen_path,frozen_data,public_path,public_data),('twin',twin_path,twin_data,twin_public_path,twin_public_data)]:
                    exporters[(v,seed,pipe)] = Exporter(data,path)
                    publics[(v,seed,pipe)] = PublicTable(td,tp)
                    metadata.append({'variant': v, 'seed': seed, 'pipeline': pipe,
                        'exporter': exporters[(v,seed,pipe)].metadata(),
                        'public_table': {'path': tp, 'present_and_verified': td is not None,
                            'population': counted([r.get('traffic_id') for r in publics[(v,seed,pipe)].rows]),
                            'structural_defects': publics[(v,seed,pipe)].defects}})
        values['E1-R'] = record_comparisons(pairs,pair_defects,pools,deviations,levels,exporters,scope)
        frozen_decisions = reader.fixed('r3analysis/private/decision_rows.json')
        twin_decisions = {seed: bound_for('twin_decisions',seed)[1] for seed in seeds}
        units, records, completeness, dscope = prepare_decisions(frozen_decisions,twin_decisions,seeds,exporters,publics)
        values['E1-D'] = decision_summary(units,completeness,dscope,seeds)
        values['E1-W'] = witness_summary(units,records,seeds)
    inputs = sorted({(r['path'],r['sha256']) for r in reader.records if r['verified']})
    inputs = [{'path':p,'sha256':h} for p,h in inputs]
    quantities = []
    references = {'F':'P5 F; P4 identical sets and row matching with multiplicity',
                  'E1-R':'P4 reused pairs, forward/reverse keys, gap levels, comparison sets, identical sets, row matching, difference classes',
                  'E1-D':'P4 canonical decision class, decision rows/units, completeness/uniqueness, selected record, decision equality',
                  'E1-W':'P4 duration filter, count check, witness decision equality, witness units'}
    for identifier, value in values.items():
        fail = (not value['all_passed']) if identifier == 'F' else (isinstance(value,dict) and value['structural_defect_count']>0)
        if identifier == 'E1-D' and isinstance(value,dict):
            fail = fail or any(a['failed'] for a in value['completeness_assertions'])
        if identifier != 'F' and reader.defects:
            fail = True
        quantities.append({'identifier':identifier, 'definition_reference':references[identifier], 'value':value,
            'inputs':inputs if identifier != 'F' else [x for x in inputs if x['path'] in (fixture_path,psv_list_path)],
            'code':['src/comparator.py'] if identifier == 'F' else ['src/inputs.py','src/comparator.py','src/evaluate.py'],
            'failed':fail, 'failure_reason':'structural input defects; see detailed input/unit defects' if fail else None,
            'reason':'attempt not completed' if value == 'unevaluable' else None,
            'status_found':status if value == 'unevaluable' else None})
    data = {'schema':'independent-e1-evaluation-v1', 'packet_sha256':PACKET_HASH,
        'binding':{'path':BINDING,'sha256':FIXED[BINDING]}, 'terminal_status':terminal,
        'execution_order':['binding hash','terminal status hash and status','frozen fixture table hash','all six fixtures','remaining input validation','pairs and exact gaps','real record comparison','decision completeness and uniqueness','canonical decision comparison','post hoc witnesses','partition/denominator/total validation'],
        'arithmetic':'Decimal JSON number parsing and Fraction throughout every new time computation; no binary floating point.',
        'raw_text_policy':'Field whitespace retained for comparisons and selected-record identity. Tuple normalization used only for membership/resolution.',
        'input_integrity':{'checks':reader.records,'defects':reader.defects},
        'source_confirmation':provenance, 'table_populations_and_format_checks':metadata,
        'quantities':quantities, 'identity_checks':CHECKS,
        'scope_policy':'Only P2 and binding-named inputs read; no network, no input code execution/import, no earlier results or manuscript access.'}
    serial = exact_strings(data)
    dump(tmp/'E1_EVAL.candidate.json', data)
    # Summary is generated from the serialized JSON, never from another result.
    serialized = json.loads((tmp/'E1_EVAL.candidate.json').read_text(encoding='utf-8'))
    (tmp/'RESULTS_SUMMARY.candidate.md').write_text(summary_from_json(serialized),encoding='utf-8',newline='\n')
    print(json.dumps({'candidate_written':True,'fixtures_passed':fvalue['all_passed'],
                      'failed_identities':[x for x in serial['identity_checks'] if x['failed']],
                      'input_defects':serial['input_integrity']['defects'],
                      'failed_quantities':[q['identifier'] for q in serial['quantities'] if q['failed']]}))

if __name__ == '__main__':
    main()
