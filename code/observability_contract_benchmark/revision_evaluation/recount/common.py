"""Independent exact-arithmetic readers; no input code is executed or imported."""
from pathlib import Path
from collections import defaultdict, Counter
from fractions import Fraction as F
from decimal import Decimal
import hashlib, json, csv, io, re, struct, socket
from inspect_inputs import OUT, ROOT, RUN, AUD, FIXED

EXPECTED = dict(FIXED)
READS = {}
ISSUES = []
PRIVATE_ENABLED = False
O = OUT/'out/recount'
O.mkdir(parents=True, exist_ok=True)

def sha(b): return hashlib.sha256(b).hexdigest().upper()
def read(path):
    assert path in EXPECTED, ('not allow-listed',path)
    if '/private/' in path: assert PRIVATE_ENABLED, 'private truth read before freeze'
    try: b=(ROOT/path).read_bytes()
    except FileNotFoundError:
        ISSUES.append({'path':path,'reason':'missing input'})
        raise
    actual=sha(b)
    READS[path]={'path':path,'sha256':actual,'expected_sha256':EXPECTED[path],'verified':actual==EXPECTED[path]}
    if actual!=EXPECTED[path]:
        ISSUES.append({'path':path,'reason':'SHA-256 mismatch','actual':actual,'expected':EXPECTED[path]})
        raise ValueError(ISSUES[-1])
    return b
def jread(path): return json.loads(read(path),parse_float=Decimal)
def table(path): return list(csv.DictReader(io.StringIO(read(path).decode('utf-8-sig'))))
def register_lists():
    for name in ['psv.sha256','public_tables.sha256','eve_members.sha256','src/sources.sha256']:
        for line in read(AUD+name).decode().splitlines():
            digest,path=line.split(None,1); path=path.strip().replace('\\','/')
            assert '..' not in Path(path).parts and not Path(path).is_absolute()
            valid=(re.fullmatch(re.escape(RUN)+r'in/r3run/raw/\d+/[a-z_]+/f[12]/nfdump_private\.psv',path) if name=='psv.sha256' else
                   re.fullmatch(re.escape(RUN)+r'in/r3analysis/public_inputs/[A-F0-9]{20}/traffic_F[12]\.csv',path) if name=='public_tables.sha256' else
                   re.fullmatch(re.escape(AUD)+r'eve/\d+/[a-z_]+/suricata_[78]/eve\.json',path) if name=='eve_members.sha256' else
                   path in [AUD+'src/nfdump-v1.7.3/nfdump-1.7.3.tar.gz',AUD+'src/softflowd-222999df/softflowd-222999df35407b834c8549549e5878875d8ca8f4.tar.gz',AUD+'src/suricata-7.0.17/suricata-7.0.17.tar.gz',AUD+'src/suricata-8.0.6/suricata-8.0.6.tar.gz'])
            assert valid, ('bad list path',path)
            EXPECTED[path]=digest.upper()
def jobs_and_pcaps():
    jobs=jread(RUN+'in/corpus/inputs/jobs.json')
    checks=jread(RUN+'in/corpus/inputs/packet_checks.json')
    for c in checks:
        path=RUN+f"in/corpus/inputs/pcap/{c['seed']}/{c['arm']}/{c['surface']}.pcap"
        assert c['surface'] in ('threat','traffic')
        EXPECTED[path]=c['pcap_sha256']
    return jobs,checks
def poolid(seed,arm): return sha(f'pool:{seed}:{arm}'.encode('ascii'))[:20]
def rev(k): return (k[2],k[3],k[0],k[1],k[4])
def key(d): return (d['src_ip'],int(d['src_port']),d['dest_ip'],int(d['dest_port']),{'TCP':6,'UDP':17}.get(d['proto'],d['proto']))
def frac(x): return F(Decimal(x)) if isinstance(x,str) and '/' not in x else F(x)
def exact(x): return f'{x.numerator}/{x.denominator}' if isinstance(x,F) else str(x)
def jsondefault(x):
    if isinstance(x,(F,Decimal)): return exact(F(x))
    if isinstance(x,set): return sorted(x)
    raise TypeError(type(x))
def write_json(path,obj): path.write_text(json.dumps(obj,ensure_ascii=False,indent=2,default=jsondefault)+'\n',encoding='utf-8')
def count(items,all_items=False):
    items=list(items); r={'value':str(len(items))}
    if all_items or 0<len(items)<=50:r['items']=items
    return r
def undefined(n=0): return {'status':'undefined','population_size':str(n)}
def uv(items,n,**extra):
    return {'status':'unevaluable','failed':True,'reasons':sorted(set(x['reason'] for x in items)), 'population_size':str(n),'items':items,**extra}
def exp_time(s):
    s=s.strip()
    if re.fullmatch(r'[0-9]+\.[0-9]{3}',s):return F(Decimal(s)),None
    if re.fullmatch(r'[0-9]+(?:\.[0-9]{1,2})?',s):return None,'unavailable precision'
    return None,'structural defect'
def counter(s):return (int(s.strip()),None) if re.fullmatch(r'[0-9]+',s.strip()) else (None,'structural defect')
def psv(path,seed,arm,pipeline):
    rows=[]
    for i,line in enumerate(read(path).decode().splitlines(),1):
        f=[x.strip() for x in line.split('|')]
        ident=f'{seed}/{arm}/{pipeline}/{i}'
        assert len(f)==12,(path,i,'field count',len(f))
        a,ae=exp_time(f[0]); b,be=exp_time(f[1]); ip,ipe=counter(f[7]); op,ope=counter(f[9])
        k=(f[2],int(f[4]),f[3],int(f[5]),int(f[6]))
        for addr in (k[0],k[2]):socket.inet_aton(addr)
        errors=[{'record':ident,'field':field,'text':text,'reason':reason,'format_class':'unavailable precision' if reason=='unavailable precision' else 'unexpected format'} for field,text,reason in [('start',f[0],ae),('end',f[1],be),('input_packets',f[7],ipe),('output_packets',f[9],ope)] if reason]
        rows.append({'id':ident,'seed':seed,'arm':arm,'pipeline':pipeline,'line':i,'source':path,'key':k,'start_text':f[0],'end_text':f[1],'a':a,'b':b,'duration_ms':None if ae or be else (b-a)*1000,'ipkt':ip,'opkt':op,'errors':errors})
    return rows

NONCE=re.compile(rb'(?:FW3THREAT2|FW3THREAT|FW3BENIGN)\|NONCE=([0-9A-F]{32})\|PAD=0000000000000000')
def pcap(path):
    b=read(path)
    assert b[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4')
    endian='<' if b[:4]==b'\xd4\xc3\xb2\xa1' else '>'
    assert struct.unpack_from(endian+'I',b,20)[0]==1
    off=24; packets=[]
    while off<len(b):
        sec,usec,inc,orig=struct.unpack_from(endian+'IIII',b,off); pos=off; off+=16
        assert usec<1000000 and inc==orig and off+inc<=len(b)
        raw=b[off:off+inc];off+=inc
        assert raw[12:14]==b'\x08\x00'
        ip=raw[14:]; ihl=(ip[0]&15)*4; length=struct.unpack_from('!H',ip,2)[0]; proto=ip[9]
        assert ip[0]>>4==4 and len(ip)==length and (struct.unpack_from('!H',ip,6)[0]&0x3fff)==0
        src=socket.inet_ntoa(ip[12:16]); dst=socket.inet_ntoa(ip[16:20]); layer=ip[ihl:]
        sp,dp=struct.unpack_from('!HH',layer)
        if proto==6: payload=layer[(layer[12]>>4)*4:]; flags=layer[13]
        elif proto==17: payload=layer[8:]; flags=0
        else:raise ValueError(('unsupported protocol',proto))
        match=NONCE.fullmatch(payload)
        packets.append({'index':len(packets)+1,'time':F(sec)+F(usec,1000000),'key':(src,sp,dst,dp,proto),'ip_length':length,'payload_length':len(payload),'nonce':match[1].decode() if match else None,'flags':flags,'frame_sha256':sha(raw),'pcap_file_offset':pos})
    return packets
