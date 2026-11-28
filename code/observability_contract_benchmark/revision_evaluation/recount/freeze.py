"""Final freeze: verify completed checks, hash every retained code/output file, stop."""
from common import *

def main():
    r=json.loads((O/'R_items.json').read_text(encoding='utf-8'))
    assert {x['identifier'] for x in r['items']}=={'Q1a','Q1b','Q1c','Q1d','Q1e','Q2a','Q2b','Q2c','Q3','Q4a','Q4b','Q4c','Q4d','Q5','Z'}
    assert r['independent_validation']['results']
    assert all(x['result']=='passed' for x in r['identities'])
    assert all(x['verified'] for x in r['inputs_integrity']['files'])
    assert not r['inputs_integrity']['missing_or_different_files']
    assert not r['inputs_integrity']['provenance_list_defects']
    prior=json.loads((O/'pre_private_freeze.json').read_text(encoding='utf-8'))
    assert prior['phase']=='A2 pre-private freeze' and prior['private_truth_opened'] is False
    for rel,digest in prior['files'].items():assert sha((OUT/rel).read_bytes())==digest
    temp=OUT/'tmp'
    # No extraction or temporary files were needed; refuse to freeze if any remain.
    assert not temp.exists() or not any(p.is_file() for p in temp.rglob('*'))
    paths=sorted([p for folder in [OUT/'src',OUT/'out'] for p in folder.rglob('*') if p.is_file()])
    assert all(p.suffix!='.pyc' for p in paths)
    files={p.relative_to(OUT).as_posix():{'sha256':sha(p.read_bytes()),'bytes':str(p.stat().st_size),'role':'code' if p.is_relative_to(OUT/'src') else 'output'} for p in paths}
    manifest={'phase':'FINAL_FROZEN','packet_sha256':r['packet_sha256'],'files':files,'inputs':r['inputs_integrity']['files'],'pre_private_capture_freeze':prior['files'],'pre_private_manifest_sha256':files['out/recount/pre_private_freeze.json']['sha256'],'arithmetic':r['arithmetic'],'execution_order':['python -B src/derive.py','python -B src/evaluate.py','python -B src/validate_outputs.py','python -B src/freeze.py'],'constraints':{'network_used':False,'input_code_executed_or_imported':False,'other_agents_started':False,'archive_members_extracted':False,'temporary_files_remaining':False},'self_hash_convention':'RUN_MANIFEST.json is excluded from its own digest map; its SHA-256 is reported in the final response.','stop_rule':'All quantities and files are frozen. No subsequent computation or mutation is part of this run.'}
    write_json(OUT/'RUN_MANIFEST.json',manifest)
    for path,info in files.items():print(path,info['sha256'])
    print('RUN_MANIFEST.json',sha((OUT/'RUN_MANIFEST.json').read_bytes()))

if __name__=='__main__':main()
