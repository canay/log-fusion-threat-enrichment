"""Run phase B after verifying the frozen capture-only phase A artifacts."""
import common as c
from common import *
from inspect_data import enable_private
import measurements, linkage, alerts

IDENTITIES=[]
def identity(name,left,right,errors=None,failure=None):
    if errors:
        IDENTITIES.append({'identity':name,**uv(errors,right if right is not None else len(errors)),'registered_right_side':None if right is None else str(right),'result':'unevaluable'})
    else:
        ok=left==right and not failure
        IDENTITIES.append({'identity':name,'left':str(left),'right':str(right),'result':'passed' if ok else 'failed','failed':not ok,'reason':failure if failure else None if ok else 'partition, denominator or total equality does not hold'})

def context():
    enable_private()
    d=json.loads((O/'capture_derivation.json').read_text(encoding='utf-8'))
    register_lists();jobs,checks=jobs_and_pcaps()
    read(RUN+'in/r3pkg/src/generate_full_r3.py')
    read(RUN+'in/r3pkg/configs/full_r3_execution_relaunch2.json')
    ledger=jread(RUN+'in/corpus/private/packet_ledger.json')
    sessions=jread(RUN+'in/corpus/private/session_manifest.json')
    pools=d['pools'];poolindex={(p['seed'],p['arm']):p for p in pools}
    identity('job pools versus derived pools',len(pools),len(jobs))
    allrecords=[]
    for p in pools:
        p['sessions']=[];p['by_sid']={};p['nonce_map']=defaultdict(list);p['session_id_counts']=Counter()
        for r in p['records']:
            r['key']=tuple(r['key'])
            for f in ('a','b','duration_ms'):
                if r[f] is not None:r[f]=frac(r[f])
            r['pool']=p
            allrecords.append(r)
        for pkt in p['packets']:pkt['time']=frac(pkt['time']);pkt['key']=tuple(pkt['key'])
        # Verify every capture against its generator record, including threat captures.
        reread=pcap(p['traffic_capture'])
        identity(f"traffic capture frozen packet count {p['seed']}/{p['arm']}",len(reread),len(p['packets']))
        for a,b in zip(reread,p['packets']):assert (a['index'],a['time'],a['key'],a['frame_sha256'])==(b['index'],b['time'],b['key'],b['frame_sha256'])
        p['threat_packets']=pcap(RUN+f"in/corpus/inputs/pcap/{p['seed']}/{p['arm']}/threat.pcap")
        p['packet_index']={'traffic':{x['index']:x for x in p['packets']},'threat':{x['index']:x for x in p['threat_packets']}}
        for pi in ('F1','F2'):read(RUN+f"in/r3run/raw/{p['seed']}/{p['arm']}/{pi.lower()}/nfdump_private.psv")
    for s in sessions:
        p=poolindex[s['seed'],s['arm']];s['uid']=f"{s['seed']}/{s['arm']}/{s['session_id']}";s['traffic']=[];s['threat_packets']=[]
        p['sessions'].append(s);p['by_sid'][s['session_id']]=s;p['nonce_map'][s['nonce']].append(s);p['session_id_counts'][s['session_id']]+=1
    seen=set(); ledger_join_defects=[]
    for l in ledger:
        p=poolindex[l['seed'],l['arm']];index=(l['seed'],l['arm'],l['surface'],l['packet_index'])
        assert index not in seen,('duplicate ledger packet',index)
        seen.add(index)
        pkt=p['packet_index'][l['surface']][l['packet_index']];s=p['by_sid'][l['session_id']]
        assert pkt['frame_sha256']==l['frame_sha256'],('ledger frame mismatch',index)
        assert pkt['pcap_file_offset']==l['pcap_file_offset'],('ledger offset mismatch',index)
        k=key(s['post' if l['surface']=='traffic' else 'pre'])
        assert pkt['key']==(k if l['direction']=='forward' else rev(k)),('ledger direction mismatch',index)
        pkt.update(session_id=l['session_id'],direction=l['direction'],role=l['role'],ledger_time=F(l['timestamp']))
        pkt['q2_time']=pkt['time'] if l['arm'] in measurements.SURF else pkt['ledger_time']
        s['traffic' if l['surface']=='traffic' else 'threat_packets'].append(pkt)
    for p in pools:
        for surface in ('traffic','threat'):
            cp=p['packet_index'][surface];lc=sum((p['seed'],p['arm'],surface,i) in seen for i in cp)
            identity(f"ledger capture packet bijection {p['seed']}/{p['arm']}/{surface}",lc,len(cp))
        forwards=defaultdict(list)
        for s in p['sessions']:
            for pkt in s['traffic']:
                if pkt['direction']=='forward':forwards[key(s['post'])].append(pkt)
        for r in p['records']:
            errors=[e for e in r['errors'] if e['field'] in ('start','end')]
            r['membership_errors']=errors
            r['T']=None if errors else {pkt['session_id'] for pkt in forwards[r['key']] if r['a']-F(1,500)<=pkt['time']<=r['b']+F(1,500)}
            r['membership_status']='unevaluable' if errors else 'mixed' if len(r['T'])>=2 else 'pure' if r['T'] else 'non_member'
    for check in checks:
        p=poolindex[check['seed'],check['arm']]
        identity(f"generator capture count {check['seed']}/{check['arm']}/{check['surface']}",len(p['packet_index'][check['surface']]),check['packet_count'])
    identity('ledger population equals complete captures',len(ledger),sum(len(p['packets'])+len(p['threat_packets']) for p in pools))
    return {'pools':pools,'sessions':sessions,'records':allrecords,'derivation':d,'identity':identity,'ledger_join_defects':ledger_join_defects}

def provenance():
    raw=read(RUN+'in/r3run/RAW_HASHES.sha256').decode().splitlines()
    inp=read(RUN+'inputs/INPUT_MANIFEST.sha256').decode().splitlines()
    rawmap={};inmap={}
    for line in raw:
        h,p=line.split(None,1);p=p.strip().replace('\\','/')
        if '/raw/' in '/'+p:rawmap[p[p.index('raw/'):]]=h.upper()
    for line in inp:
        h,p=line.split(None,1);inmap[p.strip().replace('\\','/').lstrip('./')]=h.upper()
    errors=[]
    for p,h in EXPECTED.items():
        if p.endswith('nfdump_private.psv'):other=rawmap.get(p[p.index('raw/'):])
        elif p.startswith(AUD+'eve/'):other=rawmap.get('raw/'+p[len(AUD+'eve/'):])
        elif p.endswith(('traffic_F1.csv','traffic_F2.csv')):other=inmap.get(p[len(RUN):])
        else:continue
        if other!=h:errors.append({'path':p,'listed_sha256':h,'provenance_sha256':other,'reason':'hash list provenance mismatch'})
    identity('project-root lists equal frozen provenance entries',len(errors),0)
    return errors

def walk_status(x,path=''):
    out=[]
    if isinstance(x,dict):
        if x.get('status') in ('unevaluable','undefined') or x.get('failed') is True:out.append({'json_path':path,'status':x.get('status','failed'),'reasons':x.get('reasons',x.get('failure_reasons',x.get('reason'))),'population_size':x.get('population_size',x.get('registered_denominator'))})
        for k,v in x.items():out.extend(walk_status(v,path+'/'+str(k)))
    elif isinstance(x,list):
        for i,v in enumerate(x):out.extend(walk_status(v,path+'/'+str(i)))
    return out

def main():
    ctx=context();print('Verified input joins.',flush=True)
    values=measurements.run(ctx);print('Computed record and packet quantities.',flush=True)
    values.update(linkage.run(ctx));print('Computed linkage and validity quantities.',flush=True)
    values.update(alerts.run(ctx));print('Computed alert quantities.',flush=True)
    prov=provenance()
    try:
        import source_answers
        values['Q5']=source_answers.run()
    except ModuleNotFoundError:
        print('Q5 module pending; not final')
    # Every named/allow-listed input is checked before producing final artifacts.
    for p in EXPECTED:
        if p not in READS:read(p)
    definitions={'Q1a':'P4 Session / forward packets; P5 Q1a','Q1b':'P4 Membership T(r), packet counter; P2 A2.0/A2.2/A2.3(i)','Q1c':'P3 exporter time precision; P4 mixed/pure records','Q1d':'P4 Unevaluable decision / Filter decision; P5 Q1d','Q1e':'P2 A1.3 and A1.7.1; P4 Filter decision; P5 Q1e','Q2a':'P4 Membership / packet time / last packet','Q2b':'P4 Membership / last packet; P5 Q2b record and session endpoints','Q2c':'P3 record duration; P4 sessionization arms','Q3':'P4 boundary rule / reconciliation / idle gap','Z':'P4 Membership; P5 Z','Q4a':'P4 threat session / marker / alert assignment / termination level','Q4b':'P4 threat session / alert assignment','Q4c':'P4 FIN / marker / alert assignment','Q4d':'P4 threat session / FIN / marker / alert assignment','Q5':'P5 Q5 source questions at pinned versions'}
    files={'Q1d':'src/linkage.py','Q1e':'src/linkage.py','Q5':'src/source_answers.py'}
    items=[]
    for name,value in values.items():
        flags=[s for s in walk_status(value) if s['status']!='undefined']
        items.append({'identifier':name,'definition_reference':definitions[name],'value':value,'inputs':[{'path':p,'sha256':v['sha256']} for p,v in sorted(READS.items())],'code':files.get(name,'src/alerts.py' if name.startswith('Q4') else 'src/measurements.py'),'failed':bool(flags),'failure_reasons':sorted({r for s in flags for r in (s['reasons'] if isinstance(s['reasons'],list) and all(isinstance(v,str) for v in s['reasons']) else [str(s['reasons'])])}),'affected_quantities':flags})
    obj={'packet_sha256':'70E4270EEE020F5DCEDE05C0AB6D98F7AB7BA2E4533C0DB2763E6773E1EAA84A','arithmetic':'Decimal text to Fraction; p/q exact values. No binary floating-point times and no display rounding.','record_identifier':'seed/arm/pipeline/one-based PSV line; packet indices are one-based per capture','inputs_integrity':{'files':list(READS.values()),'missing_or_different_files':ISSUES,'provenance_list_defects':prov},'A2_freeze':json.loads((O/'pre_private_freeze.json').read_text()),'exporter_format_check':{'field_order':'start,end,source,destination,source port,destination port,protocol,input packets,input bytes,output packets,output bytes,flags','records_checked':str(len(ctx['records'])),'field_count':'12','first_two_fields':'decimal epoch seconds with exactly three fractional digits','invalid_fields':[e for r in ctx['records'] for e in r['errors']]},'items':items,'identities':IDENTITIES}
    write_json(O/'R_items.json',obj)
    # Generate the concise summary exclusively from the serialized JSON.
    obj=json.loads((O/'R_items.json').read_text(encoding='utf-8'))
    lines=['Independent recount; all exact values and item-level audit trails are in R_items.json.','',f"Input hashes: {len(obj['inputs_integrity']['files'])} checked; missing or differing: {len(obj['inputs_integrity']['missing_or_different_files'])}.",'','| Quantity | Failed flag | Unevaluable / undefined nodes |','|---|---|---|']
    for item in obj['items']:
        sts=walk_status(item['value']);lines.append(f"| {item['identifier']} | {str(item['failed']).lower()} | {sum(x['status']=='unevaluable' for x in sts)} / {sum(x['status']=='undefined' for x in sts)} |")
    cc=Counter(x['result'] for x in obj['identities']);lines+=['', 'Identity results: '+', '.join(f'{k}={v}' for k,v in sorted(cc.items()))+'.','', 'Unevaluable quantities retain their full populations and list every affected decision. Undefined extrema have empty populations. Non-equal A2 comparisons and unassigned alerts are counted categories, not silently excluded records.','', 'The A2 capture derivation and note were written and hashed before either private input was opened; the pre-private manifest is preserved in pre_private_freeze.json.']
    (O/'RESULTS_SUMMARY.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('Evaluation outputs written, not yet finally frozen.')
    print('Identity results:',dict(cc))
    print('Quantity failure flags:',{i['identifier']:i['failed'] for i in obj['items']})

if __name__=='__main__':main()
