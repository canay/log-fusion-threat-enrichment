"""Finalize validated candidates, delete only this run's tmp, write manifest last.

Usage after evaluate.py and validate_output.py:
    python -B src/freeze.py
No evaluation value is modified. After the manifest exists, reruns are refused.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil

from inputs import OUTPUT, ROOT, BINDING, FIXED, PACKET_HASH, digest
from evaluate import dump, exact_strings, summary_from_json

def main():
    manifest_path = OUTPUT/'RUN_MANIFEST.json'
    if manifest_path.exists():
        raise RuntimeError('Already frozen; refusing all output writes.')
    tmp = (OUTPUT/'tmp').resolve()
    assert tmp == OUTPUT.resolve()/'tmp' and tmp.is_relative_to(OUTPUT.resolve())
    candidate = (tmp/'E1_EVAL.candidate.json').read_bytes()
    validation = json.loads((tmp/'validation.json').read_text(encoding='utf-8'))
    assert validation['checked_candidate_sha256'] == digest(candidate)
    assert validation['all_passed']
    data = json.loads(candidate)
    # Keep the independently recounted identities, not just a success flag.
    data['independent_validation'] = {
        'code':'src/validate_output.py', 'checked_candidate_sha256':digest(candidate),
        'all_passed':validation['all_passed'], 'exceptions':validation['exceptions'],
        'identity_results_location':'identity_checks; entries after original evaluation checks',
    }
    data['identity_checks'].extend(validation['checks'])
    out = OUTPUT/'out'
    out.mkdir(exist_ok=True)
    assert not (out/'E1_EVAL.json').exists() and not (out/'RESULTS_SUMMARY.md').exists()
    dump(out/'E1_EVAL.json', data)
    written = json.loads((out/'E1_EVAL.json').read_text(encoding='utf-8'))
    (out/'RESULTS_SUMMARY.md').write_text(summary_from_json(written),encoding='utf-8',newline='\n')
    # Bind the hash actually checked, including the lead's expected digest.
    binding_sha = digest((ROOT/BINDING).read_bytes())
    assert binding_sha == FIXED[BINDING]
    # Every temporary member must resolve inside this exact run's tmp folder.
    for path in tmp.rglob('*'):
        assert path.resolve().is_relative_to(tmp), 'Refuse deletion through an external link'
    shutil.rmtree(tmp)
    assert not tmp.exists()
    code = {p.relative_to(OUTPUT).as_posix():digest(p.read_bytes()) for p in sorted((OUTPUT/'src').rglob('*')) if p.is_file()}
    outputs = {p.relative_to(OUTPUT).as_posix():digest(p.read_bytes()) for p in sorted(out.rglob('*')) if p.is_file()}
    assert set(outputs) == {'out/E1_EVAL.json','out/RESULTS_SUMMARY.md'}
    manifest = {
        'schema':'independent-e1-evaluation-manifest-v1',
        'frozen_at_utc':datetime.now(timezone.utc).isoformat(),
        'packet_sha256':PACKET_HASH,
        'binding_sha256':{BINDING:binding_sha},
        'code_sha256':code, 'outputs_sha256':outputs,
        'inputs_sha256':{r['path']:r['sha256'] for r in written['input_integrity']['checks'] if r['verified']},
        'reproduction_commands':['python -B src/evaluate.py','python -B src/validate_output.py','python -B src/freeze.py'],
        'temporary_files_removed_before_manifest':True,
        'freeze_policy':'Manifest written last; all values frozen. Manifest digest reported externally to avoid self-reference.',
    }
    dump(manifest_path, manifest)
    # No reads of scientific inputs or further computations after this point.
    print(json.dumps({'files_sha256':code|outputs|{'RUN_MANIFEST.json':digest(manifest_path.read_bytes())},
                      'unevaluable_undefined_failed':validation['exceptions']},ensure_ascii=False,indent=2))

if __name__=='__main__':
    main()
