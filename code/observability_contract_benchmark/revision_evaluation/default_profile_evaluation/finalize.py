"""Validate serialized results, then freeze outputs. Reads only our own draft/code.

Run with --check first. --freeze performs the same checks, writes P6 outputs,
removes the exact temporary files, writes the manifest last, and stops.
"""
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
import argparse
import json
import sys

import evaluate as e

HERE = Path(__file__).resolve().parents[1]
COUNT_KEYS = ('matched_identical_rows', 'differing_pairs', 'rows_only_in_frozen', 'rows_only_in_other')

def validate(result):
    checks = []
    def check(label, condition):
        checks.append({'identity': label, 'passed': bool(condition), 'failed': not condition,
                       'reason': None if condition else 'serialized output validation failed'})

    def walk(value, path='root'):
        if isinstance(value, dict):
            if set(('count', 'items', 'list_omitted_reason')).issubset(value):
                n = int(value['count'])
                if n <= 50:
                    check(path + ': population fully listed when at most 50', isinstance(value['items'], list) and len(value['items']) == n)
                    check(path + ': no omission reason for listed population', value['list_omitted_reason'] is None)
                else:
                    check(path + ': large population omission explained', value['items'] is None and value['list_omitted_reason'] == 'more than 50 entries')
            for key, item in value.items():
                walk(item, path + '/' + key)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, path + '/' + str(index))
    walk(result)
    quantities = {q['identifier']: q for q in result['quantities']}
    check('quantity identifiers and computation order', list(quantities) == ['F', 'E2-R', 'E2-A', 'E2-D'])
    check('all quantity values are text', all(isinstance(q['value'], str) for q in quantities.values()))
    check('packet binding consistent', result['packet_sha256_supplied'] == e.PACKET_SHA and result['binding_sha256'] == e.BINDING_SHA)
    for q in quantities.values():
        for ref in q['inputs']:
            if ref['verified']:
                check(q['identifier'] + ': verified input hash ' + ref['path'], ref['sha256'] == ref['expected_sha256'].upper())
    for item in result['identities']['checks']:
        check('recorded identity truth: ' + item['identity'], item['passed'] == (item['left'] == item['right']) and item['failed'] == (item['left'] != item['right']))
    check('identity count equals identity records', int(result['identities']['checked']) == len(result['identities']['checks']))
    check('identity failure count equals flags', int(result['identities']['failed_count']) == sum(c['failed'] for c in result['identities']['checks']))
    check('fixture set unchanged', [r['identifier'] for r in quantities['F']['results']['fixtures']] == [f'X-{i}' for i in range(1, 7)])
    check('every fixture passed before real comparison', all(not r['failed'] for r in quantities['F']['results']['fixtures']))
    units = result['populations']['units']
    check('population unit count', int(result['populations']['unit_count']) == len(units))
    check('population pool count', int(result['populations']['pool_count']) == len(result['populations']['pools']))
    check('two distinct units per pool', all(n == 2 for n in Counter(x['pool'] for x in units.values()).values()))
    for qid in ('E2-R', 'E2-D'):
        q = quantities[qid]
        if q['value'] == 'unevaluable':
            check(qid + ': no comparison counts when unevaluable', 'per_unit' not in q['results'] and 'total' not in q['results'])
            continue
        values = q['results']['per_unit']
        check(qid + ': unit membership', set(values) == set(units))
        for uid, value in values.items():
            if value['state'] != 'compared':
                check(qid + '/' + uid + ': exclusion reason present', bool(value['reasons']))
                continue
            c = value['comparison']
            m, d, a, b = (int(c['counts'][k]) for k in COUNT_KEYS)
            check(qid + '/' + uid + ': frozen row partition', m + d + a == int(c['frozen_rows']))
            check(qid + '/' + uid + ': other row partition', m + d + b == int(c['other_rows']))
            check(qid + '/' + uid + ': identity equivalence', c['identical'] == (d == 0 and a == 0 and b == 0))
            check(qid + '/' + uid + ': order-only classification', c['pure_reordering'] == (c['identical'] and c['row_order_differs']))
            for k in COUNT_KEYS:
                check(qid + '/' + uid + ': ' + k + ' evidence count', c['counts'][k] == c['items'][k]['count'])
            pair_list = c['items']['differing_pairs']['items']
            if pair_list is not None:
                observed = Counter()
                for pair in pair_list:
                    fields = [field for field, va, vb in zip(e.FIELDS, pair['frozen_row'], pair['other_row']) if va != vb]
                    check(qid + '/' + uid + ': pair differs in exactly named fields', fields == pair['fields'] and bool(fields))
                    check(qid + '/' + uid + ': pair shares text key and start', pair['frozen_row'][0] == pair['other_row'][0] and pair['frozen_row'][2:7] == pair['other_row'][2:7])
                    observed.update(fields)
                check(qid + '/' + uid + ': field counts independently recount pairs', observed == Counter({k: int(v['count']) for k, v in c['differing_fields'].items()}))
        for level in ('per_arm_pipeline', 'per_pipeline', 'total'):
            groups = q['results'][level] if level != 'total' else {'total': q['results']['total']}
            for group_name, aggregate in groups.items():
                if level == 'per_arm_pipeline':
                    arm, pipeline = group_name.rsplit('/', 1)
                    members = [u for u, x in units.items() if x['arm'] == arm and x['pipeline'] == pipeline]
                elif level == 'per_pipeline':
                    members = [u for u, x in units.items() if x['pipeline'] == group_name]
                else:
                    members = list(units)
                compared = [values[u]['comparison'] for u in members if values[u]['state'] == 'compared']
                label = qid + '/' + level + '/' + group_name
                check(label + ': unit count', int(aggregate['units']['count']) == len(members))
                check(label + ': compared count', int(aggregate['compared_units']['count']) == len(compared))
                check(label + ': identical count', int(aggregate['identical_units']['count']) == sum(c['identical'] for c in compared))
                for key in COUNT_KEYS:
                    check(label + ': ' + key + ' equals sum of units', int(aggregate['counts'][key]['count']) == sum(int(c['counts'][key]) for c in compared))
                for key in ('frozen_rows', 'other_rows'):
                    check(label + ': ' + key + ' equals sum of units', int(aggregate[key]) == sum(int(c[key]) for c in compared))
                summed = Counter()
                for c in compared:
                    summed.update({k: int(v['count']) for k, v in c['differing_fields'].items()})
                check(label + ': field totals equal sum of units', summed == Counter({k: int(v['count']) for k, v in aggregate['differing_fields'].items()}))
    args = quantities['E2-A']['results']
    if quantities['E2-A']['value'] != 'unevaluable':
        invocations = args['invocations']
        line_ids = [i['line'] for i in invocations] + [i['line'] for i in args['excluded_invocations']]
        check('E2-A: command line identifiers exhaust input record', set(line_ids) == {str(i) for i in range(1, int(args['command_record_lines']) + 1)} and len(line_ids) == len(set(line_ids)))
        check('E2-A: default invocation count', int(args['default_invocations']) == len(invocations))
        coverage = Counter(i['unit'] for i in invocations)
        for uid, value in args['per_unit_coverage'].items():
            check('E2-A/' + uid + ': independently recounted coverage', int(value['count']) == coverage[uid] == len(value['invocation_lines']))
        for invocation in invocations:
            if invocation['exporter_argv'] is not None:
                forbidden = '-e' if invocation['fields']['pipeline'] == 'F1' else '-t'
                offending = [a for a in invocation['exporter_argv'][1:] if a[:2] == forbidden]
                check('E2-A/' + invocation['line'] + ': independently checked arguments', offending == invocation['offending_arguments'] and invocation['pass'] == (not offending))
    if quantities['E2-D']['value'] == 'evaluated':
        check('E2-D: terminal prerequisite', result['terminal_status']['status_found'] == 'COMPLETED')
        check('E2-D: replay prerequisite', quantities['E2-R']['value'] == 'pass' and quantities['E2-R']['results']['passed'])
        check('E2-D: argument prerequisite', quantities['E2-A']['value'] == 'pass' and args['passed'])
        check('E2-D: exact invocation coverage prerequisite', all(int(x['count']) == 1 for x in args['per_unit_coverage'].values()))
        check('E2-D: output completeness prerequisite', not result['populations']['missing_output_units']['default'])
    return {'checked': str(len(checks)), 'failed': any(x['failed'] for x in checks),
            'failed_count': str(sum(x['failed'] for x in checks)), 'checks': checks,
            'code_path': 'src/finalize.py'}

def finalize(freeze=False):
    assert not (HERE / 'RUN_MANIFEST.json').exists(), 'Outputs already frozen'
    draft_path = HERE / 'tmp' / 'E2_EVAL.draft.json'
    result = json.loads(draft_path.read_text(encoding='utf-8'))
    report = validate(result)
    if report['failed']:
        print(json.dumps({'validation_failures': [c for c in report['checks'] if c['failed']]}))
        raise SystemExit('Validation failed; draft and inputs left unchanged')
    summary = e.summary_from_json(result)
    assert len(summary.split()) <= 600 and len(summary.encode('utf-8')) <= 6000
    if not freeze:
        print(json.dumps({'serialized_output_validation': 'pass', 'freeze_ready': True}))
        return
    result['serialized_output_validation'] = report
    tmp = (HERE / 'tmp').resolve()
    assert tmp.parent == HERE and tmp.is_relative_to(HERE) and not tmp.is_symlink()
    expected_tmp = {tmp / 'fixture_history.json', tmp / 'E2_EVAL.draft.json'}
    assert set(tmp.iterdir()) == expected_tmp, 'Unexpected temporary file: inspect before deleting'
    assert all(p.is_file() and not p.is_symlink() and p.resolve().parent == tmp for p in expected_tmp)
    code_files = sorted((HERE / 'src').glob('*.py'))
    code_hashes = {p.relative_to(HERE).as_posix(): e.sha(p.read_bytes()) for p in code_files}
    e.write_json(HERE / 'out' / 'E2_EVAL.json', result)
    # Summary comes from the actual P6 JSON after serialization.
    persisted = json.loads((HERE / 'out' / 'E2_EVAL.json').read_text(encoding='utf-8'))
    summary = e.summary_from_json(persisted)
    (HERE / 'out' / 'RESULTS_SUMMARY.md').write_text(summary, encoding='utf-8', newline='\n')
    output_hashes = {p.relative_to(HERE).as_posix(): e.sha(p.read_bytes()) for p in sorted((HERE / 'out').iterdir())}
    for path in expected_tmp:
        path.unlink()
    tmp.rmdir()
    assert not tmp.exists()
    # Hash and verify every authored file before writing the final freeze record.
    authored = set(code_hashes) | set(output_hashes)
    actual_files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*') if p.is_file()}
    assert actual_files == authored, 'An output/code file would be omitted from the manifest'
    for path, digest in {**code_hashes, **output_hashes}.items():
        assert e.sha((HERE / path).read_bytes()) == digest
    manifest = {'schema': 'independent-E2-evaluation-manifest-v1',
                'frozen_at_utc': datetime.now(timezone.utc).isoformat(),
                'output_folder': HERE.relative_to(e.ROOT).as_posix(),
                'binding_record': {'path': e.BINDING, 'sha256': result['binding_sha256']},
                'packet_sha256_supplied': e.PACKET_SHA,
                'code_sha256': code_hashes, 'outputs_sha256': output_hashes,
                'commands': ['python -B src/evaluate.py --evaluate', 'python -B src/finalize.py --check', 'python -B src/finalize.py --freeze'],
                'runtime': {'python_version': sys.version, 'dependencies': 'Python standard library only'},
                'temporary_files_removed_before_manifest': True,
                'freeze_rule': 'No result, code, or output modification after this manifest is written.',
                'manifest_self_hash': 'Provided in final response; self-referential hashing is excluded.'}
    e.write_json(HERE / 'RUN_MANIFEST.json', manifest)
    # No recomputation or mutation follows the manifest. Only its byte hash is read.
    all_hashes = {**code_hashes, **output_hashes, 'RUN_MANIFEST.json': e.sha((HERE / 'RUN_MANIFEST.json').read_bytes())}
    print(json.dumps({'files_sha256': all_hashes,
                      'failed_or_unevaluable_quantities': [{'identifier': q['identifier'], 'value': q['value'], 'reasons': q['reasons']} for q in result['quantities'] if q['failed'] or q['value'] in ('unevaluable', 'undefined')],
                      'failed_identity_or_validation_checks': [x for x in result['identities']['checks'] + report['checks'] if x['failed']]}))

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check', action='store_true')
    group.add_argument('--freeze', action='store_true')
    args = parser.parse_args()
    finalize(freeze=args.freeze)
