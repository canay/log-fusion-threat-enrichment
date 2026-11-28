"""Schema inspection only; no quantities, input execution, or real comparisons."""
import ast
import json
from inputs import Reader, decode, manifest_maps, hash_list, BASE

r = Reader()
b = decode(r.fixed('<audit-records>/package_b_protocol/eval_inputs/e1_eval_binding.json'))
status = decode(r.bound(b['terminal_status']))
print('terminal_status:', status)
assert status.get('status') == 'COMPLETED'
maps = manifest_maps(r.bound(b['run_manifest']))
for name, value in maps.items():
    print('manifest map schema:', name, type(value).__name__, list(value.items())[:2] if isinstance(value, dict) else value[:2])
dh = decode(r.bound(b['decision_hash_file']))
print('decision hash schema:', type(dh).__name__, list(dh.items())[:2] if isinstance(dh, dict) else dh[:2])
for suffix in ['corpus/private/packet_ledger.json', 'corpus/private/session_manifest.json']:
    obj = decode(r.fixed(suffix))
    print('SCHEMA', suffix, type(obj).__name__)
    if isinstance(obj, dict):
        print('keys:', list(obj))
        for k, v in obj.items():
            if isinstance(v, list):
                print(k, 'list element:', v[:1])
            elif isinstance(v, dict):
                print(k, 'dict keys:', list(v))
            else:
                print(k, v)
    else:
        subset = [x for x in obj if x.get('arm') == 'reuse_gap' and x.get('seed') == 20260901 and (x.get('surface') == 'traffic' or 'threat' in x)]
        print('relevant keys:', list(subset[0]))
        allowed = {'seed', 'arm', 'surface', 'direction', 'session_id', 'timestamp', 'tuple', 'five_tuple', 'pre', 'post', 'threat'}
        print('pair inputs:', [{k: v for k, v in x.items() if k in allowed} for x in subset[:2]])
        if suffix.endswith('packet_ledger.json'):
            print('traffic key sets:', sorted({tuple(sorted(x)) for x in subset}))
source = r.fixed('r3pkg/src/analyze_full_r3.py').decode('utf-8-sig')
tree = ast.parse(source)
for node in tree.body:
    if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in ['parse_psv', 'outcome', 'assign_ids', 'tuple_unique', 'nearest_time', 'declared_contract', 'guarded_contract']) or (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ['OUTCOMES', 'RULES'] for t in node.targets)):
        print(ast.get_source_segment(source, node))
for i, line in enumerate(source.splitlines()):
    if 'selected_traffic_id' in line or 'decision_rows.append' in line:
        print('writer:', i+1, '\n'.join(source.splitlines()[max(0,i-5):i+8]))
assert not r.defects, r.defects
checks = hash_list(r.fixed('<audit-records>/package_b_protocol/recount_inputs/psv.sha256'))
path = BASE+'r3run/raw/20260901/reuse_gap/f1/nfdump_private.psv'
print('frozen PSV format:', r.read(path, checks[path], 'psv.sha256').decode().splitlines()[:2])
