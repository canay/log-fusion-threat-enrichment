import common as c
from common import *

def enable_private():
    m=json.loads((OUT/'RUN_MANIFEST.json').read_text())
    assert m['phase']=='A2 pre-private freeze'
    for path,h in m['files'].items():assert sha((OUT/path).read_bytes())==h
    p=O/'pre_private_freeze.json'
    if not p.exists():p.write_bytes((OUT/'RUN_MANIFEST.json').read_bytes())
    c.PRIVATE_ENABLED=True

if __name__=='__main__':
    enable_private()
    for name in ['packet_ledger.json','session_manifest.json']:
        data=jread(RUN+'in/corpus/private/'+name)
        print(name,type(data).__name__,len(data))
        print(json.dumps(data[:2] if isinstance(data,list) else data,default=jsondefault)[:4500])
    register_lists()
    for pattern in ['traffic_F1.csv','traffic_F2.csv','decisions_evaluated.csv','suricata_7/eve.json','suricata_8/eve.json']:
        path=next(p for p in EXPECTED if p.endswith(pattern))
        print(path,read(path)[:1700].decode())
