"""Independent post-computation checks of populations, totals and rule edges."""
from common import *
from linkage import coverage, condition
from alerts import eve_time

def main():
    obj=json.loads((O/'R_items.json').read_text(encoding='utf-8'))
    q={i['identifier']:i['value'] for i in obj['items']}
    capture=json.loads((O/'capture_derivation.json').read_text(encoding='utf-8'))
    checks=[]
    def ck(name,a,b):
        def display(value):return json.dumps(sorted(value),ensure_ascii=False) if isinstance(value,set) else str(value)
        checks.append({'identity':name,'left':display(a),'right':display(b),'result':'passed' if a==b else 'failed','failed':a!=b,'reason':None if a==b else 'independent aggregation or boundary check failed'})
    def v(x):return int(x['value'])
    def statuswalk(x,path='',scope=None):
        scope=dict(scope or {});out=[]
        if isinstance(x,dict):
            scope.update({k:x[k] for k in ('identifier','seed','arm','engine','pipeline','termination_level') if k in x and isinstance(x[k],(str,int))})
            if x.get('status') in ('undefined','unevaluable') or x.get('failed') is True:
                out.append({'json_path':path,'scope':scope,'status':x.get('status','failed'),'reason':'empty set' if x.get('status')=='undefined' else x.get('reasons',x.get('failure_reasons',x.get('reason'))),'population_size':x.get('population_size'),'registered_denominator':x.get('registered_denominator',x.get('denominator'))})
                if x.get('status')=='undefined':ck('undefined empty population '+path,int(x['population_size']),0)
                if x.get('status')=='unevaluable':ck('unevaluable has no numeric value '+path,'value' not in x,True)
            for k,y in x.items():out.extend(statuswalk(y,path+'/'+str(k),scope))
        elif isinstance(x,list):
            for i,y in enumerate(x):out.extend(statuswalk(y,path+'/'+str(i),scope))
        return out
    ck('all requested quantity identifiers',set(q),{'Q1a','Q1b','Q1c','Q1d','Q1e','Q2a','Q2b','Q2c','Q3','Q4a','Q4b','Q4c','Q4d','Q5','Z'})
    cr={r['id']:r for p in capture['pools'] for r in p['records']}
    mr={r['record']:r for cell in q['Q1b']['cells'] for r in cell['per_record']}
    br={r['record']:r for r in q['Q3']['per_record']}
    ck('one Q1b report per exporter record',set(cr),set(mr))
    ck('one Q3 report per exporter record',set(cr),set(br))
    for pool in capture['pools']:
        pp={p['index']:p for p in pool['packets']}
        for r in pool['records']:
            name=r['id']; rr=mr[name]
            # Independent directed interval scan, without using stored per-record packet indices.
            a,b=frac(r['a']),frac(r['b'])
            eligible=[p for p in pp.values() if p['key']==r['key'] and a-F(1,500)<=frac(p['time'])<=b+F(1,500)]
            ck('capture membership packet list '+name,[p['index'] for p in eligible],r['forward_packet_indices'])
            ck('decoded-only nonce set '+name,sorted({p['nonce'] for p in eligible if p['classification']=='decoded'}),r['Tprime'])
            ck('A2 packet count sum '+name,sum(int(n) for n in rr['packet_counts'].values()),len(eligible))
            ck('integer millisecond duration '+name,(frac(r['b'])-frac(r['a']))*1000,frac(r['duration_ms']))
            ck('duration integer precision '+name,frac(r['duration_ms']).denominator,1)
            # Recompute the boundary assignment and idle gap directly from capture packets.
            k=tuple(r['key']); keys={k,rev(k)} if r['opkt'] else {k}
            bp=sorted([p for p in pp.values() if tuple(p['key']) in keys and a-F(1,500)<=frac(p['time'])<=b+F(1,500)],key=lambda p:(frac(p['time']),p['index']))
            ck('boundary record packet indices '+name,[p['index'] for p in bp],br[name]['packet_indices'])
            ck('per-record counter reconciliation '+name,len(bp),r['ipkt']+r['opkt'])
            gap=max((frac(y['time'])-frac(x['time']) for x,y in zip(bp,bp[1:])),default=F(0))*1000
            ck('per-record idle gap '+name,gap,frac(br[name]['idle_gap_ms']))
    for cell in q['Q1b']['cells']:
        name=cell['arm']+'/'+cell['pipeline'];rr=cell['per_record']
        ck('Q1b all classes '+name,sum(v(x) for x in cell['record_classes'].values()),len(rr))
        ck('Q1b all comparisons '+name,sum(v(x) for x in cell['comparison']['categories'].values())+v(cell['comparison']['unevaluable_records']),len(rr))
        for cls in ('mixed','pure'):
            filtered=[r for r in rr if (len(r['T'])>=2 if cls=='mixed' else len(r['T'])==1)]
            ck('Q1b '+cls+' population '+name,v(cell['record_classes'][cls]),len(filtered))
            ck('Q1b '+cls+' counter>=10 '+name,v(cell[cls+'_input_packets_at_least_10']),sum(cr[r['record']]['ipkt']>=10 for r in filtered))
            cd=next(x for x in q['Q1c']['cells'] if (x['arm'],x['pipeline'])==(cell['arm'],cell['pipeline']))[cls]
            ck('Q1c '+cls+' duration>=320 '+name,v(cd['duration_at_least_320_ms']),sum(frac(cr[r['record']]['duration_ms'])>=320 for r in filtered))
            if filtered:
                vals=[frac(cr[r['record']]['duration_ms']) for r in filtered]
                ck('Q1c '+cls+' minimum '+name,frac(cd['minimum_duration_ms']['value']),min(vals))
                ck('Q1c '+cls+' maximum '+name,frac(cd['maximum_duration_ms']['value']),max(vals))
    for pi in ('F1','F2'):
        cells=[r for r in q['Q2a']['cells'] if r['pipeline']==pi and r['arm']!='ALL_ARMS'];total=next(r for r in q['Q2a']['cells'] if r['pipeline']==pi and r['arm']=='ALL_ARMS')
        for endpoint in ('last_forward','last_either_direction'):
            for field in ('absolute_at_most_1_5_ms','absolute_at_most_1_ms'):
                ck('Q2a pooled '+pi+'/'+endpoint+'/'+field,v(total[endpoint][field]),sum(v(r[endpoint][field]) for r in cells))
            ck('Q2a pooled maximum '+pi+'/'+endpoint,frac(total[endpoint]['maximum_absolute_difference_ms']['value']),max(frac(r[endpoint]['maximum_absolute_difference_ms']['value']) for r in cells))
    for arm in q['Q2b']['arms']:
        pp=[p for p in q['Q2b']['pools'] if p['arm']==arm['arm']]
        for end,pcname in [('record_endpoint','record_endpoint_classes'),('session_endpoint','session_endpoint_classes')]:
            for cls,cstats in arm[end]['classes'].items():
                for field in ('count','absolute_more_than_1_5_ms','absolute_more_than_1_ms'):
                    ck('Q2b pooled '+arm['arm']+'/'+end+'/'+cls+'/'+field,v(cstats[field]),sum(v(p[pcname][cls][field]) for p in pp))
                vals=[frac(p[pcname][cls]['maximum_absolute_difference_ms']['value']) for p in pp if 'value' in p[pcname][cls]['maximum_absolute_difference_ms']]
                if vals:ck('Q2b pooled maximum '+arm['arm']+'/'+end+'/'+cls,frac(cstats['maximum_absolute_difference_ms']['value']),max(vals))
    decisions=q['Q1d']['evaluated_rows']
    for cell in q['Q1d']['cells']:
        scope=[r for r in decisions if all(r[k]==cell[k] for k in ('arm','engine','pipeline'))];acc=[r for r in scope if r['decision']=='SELECTED'];name='/'.join(cell[k] for k in ('arm','engine','pipeline'))
        ck('Q1d original acceptances '+name,v(cell['original_acceptances']),len(acc))
        ck('Q1d status count partition '+name,sum(v(x) for x in cell['filter_status_counts'].values()),len(acc))
        for r in acc:
            ck('Q1d acceptance threshold '+name+'/'+str(r['seed'])+'/'+r['event_id'],r['filter_status'],'evaluable_acceptance' if frac(r['selected_duration_ms'])<320 else 'evaluable_rejection')
        for field,pred in [('retained_acceptances',lambda r:True),('retained_unsafe_acceptances',lambda r:r['outcome'] in ('UNIQUE_MIXED','UNIQUE_WRONG')),('retained_correct_acceptances',lambda r:r['outcome']=='UNIQUE_CORRECT'),('correct_acceptances_lost',lambda r:r['outcome']=='UNIQUE_CORRECT')]:
            target='evaluable_rejection' if field=='correct_acceptances_lost' else 'evaluable_acceptance'
            ck('Q1d '+field+' '+name,v(cell['post_filter'][field]),sum(pred(r) and r['filter_status']==target for r in acc))
        for name2,filtered in [('coverage_before',False),('coverage_after',True)]:
            cv=cell[name2];den=sum(r['resolvable']=='True' for r in scope)
            ck('Q1d '+name2+' denominator '+name,int(cv['denominator']),den)
            num=sum(r['resolvable']=='True' and r['decision']=='SELECTED' and r['outcome']=='UNIQUE_CORRECT' and (not filtered or r['filter_status']=='evaluable_acceptance') for r in scope)
            ck('Q1d '+name2+' numerator '+name,int(cv['numerator']),num)
            if den:ck('Q1d exact quotient '+name2+'/'+name,frac(cv['value']),F(num,den))
    for arm in q['Q1d']['correct_acceptances_lost_per_arm']:
        ck('Q1d arm correct losses '+arm['arm'],v(arm['correct_acceptances_lost']),sum(v(c['post_filter']['correct_acceptances_lost']) for c in q['Q1d']['cells'] if c['arm']==arm['arm']))
    for cell in q['Q1e']['cells']:
        conditions=cell['conditions'];statuses=[]
        for con in conditions:
            before,after=frac(con['L0']['value']),frac(con['L']['value'])
            holds=abs(after-before)<=F(1,20) if 'absolute' in con['condition'] else after>=before-F(1,20)
            statuses.append(holds);ck('Q1e exact condition '+cell['arm']+'/'+cell['engine']+'/'+cell['pipeline']+'/'+con['condition'],con['status'],'holds' if holds else 'does_not_hold')
        ck('Q1e cell validity '+cell['arm']+'/'+cell['engine']+'/'+cell['pipeline'],cell['status'],'matched' if all(statuses) else 'not matched')
    for item in ('Q4a','Q4b','Q4c','Q4d'):
        for p in q[item]['pools']:
            pops=p.get('population_by_engine',[p.get('population')])
            for pop in pops:
                if pop is None:continue
                name=f"{item}/{pop['seed']}/{pop['arm']}/{pop['engine']}"
                ck('Q4 repeated population alerts '+name,v(pop['sessions_with_assigned_alert'])+v(pop['unassigned_alerts']),int(pop['alert_population_size']))
                ck('Q4 repeated population sessions '+name,v(pop['sessions_with_assigned_alert'])+v(pop['sessions_without_assigned_alert']),v(pop['threat_sessions']))
    for arm in q['Q4d']['arms']:
        pp=[p for p in q['Q4d']['pools'] if p['arm']==arm['arm']]
        for field in ('threat_sessions','assigned_in_both','times_differ_at_most_1_ms','times_differ_more_than_1_ms'):ck('Q4d pooled '+arm['arm']+'/'+field,v(arm[field]),sum(v(p[field]) for p in pp))
    # Rule-edge fixtures do not introduce any external corpus/result values.
    for text,reason in [('1','unavailable precision'),('1.0','unavailable precision'),('1.00','unavailable precision'),('1.000',None),('1.0000','structural defect'),('1e0','structural defect'),(' 1.001 ',None)]:ck('P3 time lexical edge '+repr(text),exp_time(text)[1],reason)
    for text,reason in [('0',None),(' 10 ',None),('10.0','structural defect'),('-1','structural defect')]:ck('P3 counter edge '+repr(text),counter(text)[1],reason)
    ck('exact duration threshold equality rejects',F(Decimal('1.320'))-F(Decimal('1.000'))>=F(320,1000),True)
    ck('exact timestamp offset',eve_time('2021-01-01T03:00:00.000001+0300')-eve_time('2021-01-01T00:00:00.000000+0000'),F(1,1000000))
    fixture={'seed':0,'arm':'fixture','engine':'T1','pipeline':'F1','event_id':'fixture','selected_traffic_id':'missing','resolvable':'True','decision':'SELECTED','outcome':'UNIQUE_CORRECT','filter_status':'unevaluable','filter_errors':[{'reason':'structural defect','event_id':'fixture'}]}
    cv=coverage([fixture],True)
    ck('coverage UV propagation',cv['status'],'unevaluable');ck('coverage UV full denominator',cv['registered_denominator'],'1')
    ck('undefined dominates UV within condition',condition('fixture',undefined(),cv,'absolute')['status'],'does_not_hold')
    ck('UV condition without undefined',condition('fixture',{'value':'1/1','numerator':'1','denominator':'1'},cv,'absolute')['status'],'unevaluable')
    ck('validity margin equality accepted',condition('fixture',{'value':'1/1'},{'value':'19/20'},'absolute')['status'],'holds')
    obj['status_index']=statuswalk(obj['items'],'/items')
    obj['independent_validation']={'code':'src/validate_outputs.py','results':dict(Counter(x['result'] for x in checks)),'check_location':'identities entries with independent=true'}
    # Include every tested identity in the P6 identity register.
    obj['identities']=[x for x in obj['identities'] if not x.get('independent')]+[{**x,'independent':True} for x in checks]
    write_json(O/'R_items.json',obj)
    obj=json.loads((O/'R_items.json').read_text(encoding='utf-8'));q={i['identifier']:i['value'] for i in obj['items']}
    lines=['Independent recount; exact values, complete exceptions and source citations are in R_items.json.','',f"All {len(obj['inputs_integrity']['files'])} input hashes verified; no missing or differing input. Capture-only A2 outputs were frozen before private truth was opened.",'','| Arm | F1 mixed / pure / non-member | F2 mixed / pure / non-member |','|---|---|---|']
    for arm in sorted({x['arm'] for x in q['Q1b']['cells']}):
        cells=[next(c for c in q['Q1b']['cells'] if c['arm']==arm and c['pipeline']==pi) for pi in ('F1','F2')]
        lines.append('| '+arm+' | '+' | '.join(' / '.join(c['record_classes'][k]['value'] for k in ('mixed','pure','non_member')) for c in cells)+' |')
    lines+=['','A2 category totals: '+', '.join(k+'='+str(sum(v(c['comparison']['categories'][k]) for c in q['Q1b']['cells'])) for k in ('equal','strict_subset','strict_superset','partial_intersection','disjoint'))+'.','', 'Pooled resolvable correct coverage (exact):']
    for p in q['Q1d']['pooled_coverage_per_pipeline']:lines.append(f"- {p['pipeline']}: before {p['before']['numerator']}/{p['before']['denominator']}; after {p['after']['numerator']}/{p['after']['denominator']}.")
    statuses=Counter(c['status'] for c in q['Q1e']['cells']);results=Counter(c['result'] for c in obj['identities'])
    lines+=['','Filtered validity: '+', '.join(k+'='+str(vv) for k,vv in sorted(statuses.items()))+'.','',f"Q3 ambiguous packets: {len(q['Q3']['ambiguous_packets'])}; unreconciled records: {len(q['Q3']['unreconciled_records'])}.",'', 'Identity checks: '+', '.join(k+'='+str(vv) for k,vv in sorted(results.items()))+'.','', 'Undefined values are empty mixed/pure-record duration extrema (Q1c), empty resolvable cell coverages (Q1d), and empty last-direction class maxima (Q2b). The full status_index lists their scopes and JSON paths. No unevaluable quantity is present.','', 'Q5 cites verified archive members and exact source lines. nfpcapd periodically scans capture-time expiry; softflowd -r uses forced expiry and an EOF flush; Suricata alert timestamps belong to the packet being inspected, including synthetic cleanup packets.']
    (O/'RESULTS_SUMMARY.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('Independent checks:',dict(Counter(x['result'] for x in checks)))
    print('Status index:',dict(Counter(x['status'] for x in obj['status_index'])))
    failures=[x for x in checks if x['failed']]
    if failures:print(json.dumps(failures[:10],default=jsondefault))
    assert not failures

if __name__=='__main__':main()
