from pathlib import Path
import hashlib, json
from decimal import Decimal

OUT = Path(__file__).resolve().parents[1]
ROOT = OUT.parents[1]
RUN = '<runs>/matched_coverage_comparison/'
AUD = '<audit-records>/package_b_protocol/recount_inputs/'
FIXED = {
 RUN+'in/r3pkg/src/generate_full_r3.py':'BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8',
 RUN+'in/r3pkg/configs/full_r3_execution_relaunch2.json':'912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0',
 RUN+'in/corpus/inputs/jobs.json':'50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D',
 RUN+'in/corpus/inputs/packet_checks.json':'69B975CD263D3490EC5566D255753A018C93679AB84C327D21EB21F85C2EE0D5',
 RUN+'in/corpus/private/packet_ledger.json':'B8C209CA63E7A64DE22F856ADBD18728067F761F7ED872CD24C3361F097B91C5',
 RUN+'in/corpus/private/session_manifest.json':'87DDF2A5A79A5C701207D3AC7A771D8B8A0EBDD6764C12EC88CB76E2213876B8',
 RUN+'out/a1/results/decisions_evaluated.csv':'0A8DBCF294F9FC154D2ACEC64AE43B63A69AFC072A24D77410096F9A525D2A10',
 AUD+'psv.sha256':'F48A885D93E1D4DC335A71C0D49DE43D8B8792BE4968215A6D525CAC3BE12241',
 AUD+'public_tables.sha256':'486FD8CE3D3117F72A2641BA74E2827DD512D7D68DA718FC8756E1ACF09FEA46',
 AUD+'eve_members.sha256':'F61CFB8D3C93DE47C73B613E7B35DA482A5485E43395EBC9D1D84C75A30F80D3',
 AUD+'src/sources.sha256':'E0796D4292F7311CE26B0EEB4C36EAF445AA4FB82DE7F6DAC6D0C06ED48CAFEE',
 RUN+'in/r3run/RAW_HASHES.sha256':'3FAC2D0F7BFC90139F9A58AF679FEA8187696E3F0CF2F3E557965284C7197CE5',
 RUN+'inputs/INPUT_MANIFEST.sha256':'169082F545AE516BEB2485BF9B541E326505FCA52ECF0AE6D2B62F252DE340EC',
}

def verified(path):
    data = (ROOT/path).read_bytes()
    sha = hashlib.sha256(data).hexdigest().upper()
    assert sha == FIXED[path], (path,sha,FIXED[path])
    return data

if __name__ == '__main__':
    for rel in ['in/r3pkg/src/generate_full_r3.py','in/r3pkg/configs/full_r3_execution_relaunch2.json','in/corpus/inputs/jobs.json','in/corpus/inputs/packet_checks.json']:
        path=RUN+rel
        data=verified(path).decode('utf-8-sig')
        print('\nFILE',path)
        if rel.endswith('.py'):
            for i,line in enumerate(data.splitlines(),1): print(f'{i:04}: {line}')
        else:
            obj=json.loads(data,parse_float=Decimal)
            if isinstance(obj,list): print('count',len(obj),'first',json.dumps(obj[:2],default=str))
            else:
                print('keys',list(obj))
                for k,v in obj.items():
                    print(k, json.dumps(v,default=str)[:4500])
