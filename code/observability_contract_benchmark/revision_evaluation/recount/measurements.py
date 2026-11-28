"""Q1a–c, Q2a–c, Q3 and Z, using exact packet and exporter times."""
from common import *

SURF={'sessionization_udp_directionality_surface','sessionization_tcp_termination_surface'}

def extrema(rows,field,which):
    if not rows:return undefined()
    val=(min if which=='min' else max)(r[field] for r in rows)
    return {'value':exact(val),'population_size':str(len(rows)),'items':[r['id'] for r in rows if r[field]==val]}

def class_last(sessions):
    packets=[p for s in sessions for p in s['traffic']]
    if not packets:return 'tie'
    last=max(p['q2_time'] for p in packets)
    directions={p['direction'] for p in packets if p['q2_time']==last}
    return 'forward last' if directions=={'forward'} else 'reverse last' if directions=={'reverse'} else 'tie'

def diff_stats(rows,field,within=False):
    values=[(x['id'],abs(x[field])*1000) for x in rows]
    largest=max((x[1] for x in values),default=None)
    def selected(t):return [ident for ident,diff in values if (diff<=t if within else diff>t)]
    result={'population_size':str(len(rows)),('absolute_at_most_1_5_ms' if within else 'absolute_more_than_1_5_ms'):count(selected(F(3,2))),('absolute_at_most_1_ms' if within else 'absolute_more_than_1_ms'):count(selected(F(1))), 'maximum_absolute_difference_ms':undefined() if not rows else {'value':exact(largest),'population_size':str(len(rows)),'items':[x[0] for x in values if x[1]==largest]}}
    return result

def classify_stats(rows):
    return {cls:{'count':count(x['id'] for x in rows if x['class']==cls),**diff_stats([x for x in rows if x['class']==cls],'difference')} for cls in ('forward last','reverse last','tie')}

def run(ctx):
    pools=ctx['pools']; sessions=ctx['sessions']; records=ctx['records']; ident=ctx['identity']; results={}
    byarm=defaultdict(list); bycell=defaultdict(list)
    for s in sessions:byarm[s['arm']].append(s)
    for r in records:bycell[r['arm'],r['pipeline']].append(r)
    # The ordinary template excludes active-gap, sessionization and cropping variants.
    roles=[('syn','forward','0',40),('syn_ack','reverse','10000',40),('ack','forward','20000',40),('marker_data','forward','30000',109),('marker_ack','reverse','40000',40),('fin','forward','200000',40),('fin_ack','reverse','210000',40),('last_ack','forward','220000',40)]
    q1a={'ordinary_TCP_template':{'source':RUN+'in/r3pkg/src/generate_full_r3.py','function':'packet_template / frame','lines':'136–143, 205–243; 98–106','scope':'No active_gap_s, legacy termination, no cropping; offsets relative to surface base time. Marker payload 69 bytes; fixed IPv4/TCP headers total 40 bytes.','packets':[{'role':r,'direction':d,'offset_microseconds':t,'ip_length':str(n)} for r,d,t,n in roles]},'arms':[]}
    for arm,ss in sorted(byarm.items()):
        combos=defaultdict(list); absent=[]
        for s in ss:
            pp=s['traffic']
            if not pp:absent.append(s['uid']);continue
            combo=(len(pp),sum(p['direction']=='forward' for p in pp),sum(p['direction']=='reverse' for p in pp),(max(p['time'] for p in pp)-min(p['time'] for p in pp))*1000000)
            combos[combo].append(s['uid'])
        item={'arm':arm,'population_size':str(len(ss)),'no_traffic_packet':count(absent,True),'combinations':[{'total_packets':str(k[0]),'forward_packets':str(k[1]),'reverse_packets':str(k[2]),'duration_microseconds':exact(k[3]),'sessions':count(v)} for k,v in sorted(combos.items())]}
        q1a['arms'].append(item)
        ident('Q1a sessions partition '+arm,len(absent)+sum(len(v) for v in combos.values()),len(ss))
    results['Q1a']=q1a
    q1b=[];q1c=[]
    names=['equal','strict_subset','strict_superset','partial_intersection','disjoint']
    for (arm,pipe),rr in sorted(bycell.items()):
        cls={n:[r for r in rr if r['membership_status']==n] for n in ['mixed','pure','non_member']}
        bad=[e for r in rr if r['T'] is None for e in r['membership_errors']]
        categories={n:[] for n in names}; comparison_bad=[]; outside=[]; perrecord=[]
        for r in rr:
            errors=list(r['membership_errors'])
            if r['Tprime'] is None:errors.extend(e for e in r['errors'] if e['field'] in ('start','end'))
            else:
                for nonce in r['Tprime']:
                    mapped=r['pool']['nonce_map'].get(nonce,[])
                    if len(mapped)!=1:errors.append({'record':r['id'],'nonce':nonce,'reason':'structural defect','detail':'missing nonce mapping' if not mapped else 'non-unique nonce mapping'})
                    elif r['pool']['session_id_counts'][mapped[0]['session_id']]!=1:errors.append({'record':r['id'],'nonce':nonce,'reason':'structural defect','detail':'non-unique session identifier'})
            if errors:
                comparison_bad.append({'record':r['id'],'reasons':errors}); category='unevaluable'; translated=None
            else:
                translated={r['pool']['nonce_map'][n][0]['session_id'] for n in r['Tprime']}
                t=r['T']
                category='equal' if translated==t else 'strict_subset' if translated<t else 'strict_superset' if translated>t else 'partial_intersection' if translated&t else 'disjoint'
                categories[category].append(r['id'])
                if category!='equal':outside.append({'record':r['id'],'category':category,'T':sorted(t),'Tprime_translated':sorted(translated),'reason':{'strict_subset':'decoded markers omit ledger member sessions','strict_superset':'decoded markers include sessions absent from ledger membership','partial_intersection':'sets intersect but neither contains the other','disjoint':'nonempty sets have no common session'}[category]})
            perrecord.append({'record':r['id'],'T':r['T'],'Tprime_nonces':r['Tprime'],'Tprime_translated':translated,'comparison':category,'packet_counts':r['packet_counts'],'forward_capture_packet_count':r.get('capture_packet_count')})
            if r['Tprime'] is not None:ident('Q1b decoded/inferred/unresolved '+r['id'],sum(int(x) for x in r['packet_counts'].values()),len(r['forward_packet_indices']))
        item={'arm':arm,'pipeline':pipe,'population_size':str(len(rr)),'record_classes':{n:uv(bad,len(rr)) if bad else count(r['id'] for r in v) for n,v in cls.items()},'comparison':{'categories':{n:count(v) for n,v in categories.items()},'unevaluable_records':count(comparison_bad,True),'outside_equal':outside},'per_record':perrecord}
        if bad:ident('Q1b membership partition '+arm+'/'+pipe,None,len(rr),bad)
        else:ident('Q1b membership partition '+arm+'/'+pipe,sum(len(v) for v in cls.values()),len(rr))
        ident('Q1b A2 comparison partition '+arm+'/'+pipe,sum(len(v) for v in categories.values())+len(comparison_bad),len(rr))
        for cname in ('mixed','pure'):
            cr=cls[cname]; cbad=[e for r in cr for e in r['errors'] if e['field']=='input_packets']
            distributions=defaultdict(list)
            for r in cr:
                if r['ipkt'] is not None:distributions[r['ipkt']].append(r['id'])
            item[cname+'_input_packet_counter_distribution']=uv(cbad,len(cr)) if cbad else [{'input_packets':str(k),'records':count(v)} for k,v in sorted(distributions.items())]
            item[cname+'_input_packets_at_least_10']=uv(cbad,len(cr)) if cbad else count(r['id'] for r in cr if r['ipkt']>=10)
            ident(f'Q1b {cname} packet-counter distribution {arm}/{pipe}',None if cbad else sum(len(v) for v in distributions.values()),len(cr),cbad)
        for name,fn in [('mixed_membership_size',lambda r:len(r['T'])),('mixed_protocol',lambda r:r['key'][4])]:
            dd=defaultdict(list)
            for r in cls['mixed']:dd[fn(r)].append(r['id'])
            item[name+'_distribution']=[{'category':str(k),'records':count(v)} for k,v in sorted(dd.items())]
            ident(f'Q1b {name} distribution {arm}/{pipe}',sum(len(v) for v in dd.values()),len(cls['mixed']))
        q1b.append(item)
        durations={'arm':arm,'pipeline':pipe}
        for cname in ('mixed','pure'):
            cr=cls[cname]; errors=bad+[e for r in cr for e in r['errors'] if e['field'] in ('start','end')]
            durations[cname]={'population_size':str(len(cr)),'minimum_duration_ms':uv(errors,len(cr)) if errors else extrema(cr,'duration_ms','min'),'maximum_duration_ms':uv(errors,len(cr)) if errors else extrema(cr,'duration_ms','max'),'duration_at_least_320_ms':uv(errors,len(cr)) if errors else count(r['id'] for r in cr if r['duration_ms']>=320)}
        q1c.append(durations)
    results['Q1b']={'feasibility':ctx['derivation']['feasibility'],'cells':q1b}
    results['Q1c']={'cells':q1c}
    # Q2: packet endpoints use capture times only for the two sessionization arms.
    q2rows=[]; key_collisions=[]
    for pool in pools:
        if pool['arm'] in SURF:
            kk=defaultdict(list)
            for s in pool['sessions']:
                if any(p['direction']=='forward' for p in s['traffic']):kk[key(s['post'])].append(s['uid'])
            for k,v in kk.items():
                if len(v)>1:key_collisions.append({'seed':pool['seed'],'arm':pool['arm'],'key':k,'sessions':v})
    for r in records:
        if not r['T']:continue
        ss=[r['pool']['by_sid'][s] for s in r['T']]
        pp=[p for s in ss for p in s['traffic']]
        last_forward=max(p['q2_time'] for p in pp if p['direction']=='forward')
        last=max(p['q2_time'] for p in pp)
        q2rows.append({'id':r['id'],'arm':r['arm'],'pipeline':r['pipeline'],'forward_difference':r['b']-last_forward,'either_difference':r['b']-last,'last_forward_packet_time':last_forward,'last_packet_time':last})
    q2a=[]
    for arm in sorted(byarm)+['ALL_ARMS']:
        for pipe in ('F1','F2'):
            rr=[r for r in q2rows if r['pipeline']==pipe and (arm=='ALL_ARMS' or r['arm']==arm)]
            q2a.append({'arm':arm,'pipeline':pipe,'last_forward':diff_stats(rr,'forward_difference',True),'last_either_direction':diff_stats(rr,'either_difference',True)})
            if arm!='ALL_ARMS':ident(f'Q2a member population {arm}/{pipe}',len(rr),sum(bool(r['T']) for r in bycell[arm,pipe]))
    for pipe in ('F1','F2'):
        ident('Q2a all-arm population '+pipe,sum(int(x['last_forward']['population_size']) for x in q2a if x['pipeline']==pipe and x['arm']!='ALL_ARMS'),sum(x['pipeline']==pipe for x in q2rows))
    results['Q2a']={'cells':q2a,'sessionization_keys_with_multiple_sessions':count(key_collisions,True),'per_record_differences':q2rows,'time_unit':'seconds for per-record differences; milliseconds for aggregated maxima'}
    pairs=[];single=[];unpaired=[];nonsingle=[];pool_rows=[];z=defaultdict(list)
    for pool in pools:
        groups=defaultdict(lambda:{'F1':[],'F2':[]}); membership=defaultdict(lambda:{'F1':[],'F2':[]})
        for r in pool['records']:
            if not r['T']:continue
            groups[r['key'],tuple(sorted(r['T']))][r['pipeline']].append(r)
            for sid in r['T']:membership[sid][r['pipeline']].append(r)
        pp=[];uu=[];sslist=[];other=[]
        for (k,t),g in groups.items():
            if len(g['F1'])==len(g['F2'])==1:
                a,b=g['F1'][0],g['F2'][0]
                x={'id':a['id']+' <> '+b['id'],'seed':pool['seed'],'arm':pool['arm'],'key':k,'T':t,'F1_record':a['id'],'F2_record':b['id'],'difference':a['b']-b['b'],'class':class_last([pool['by_sid'][sid] for sid in t])}
                pairs.append(x);pp.append(x)
            else:
                for pipeline,rr in g.items():
                    for r in rr:
                        x={'id':r['id'],'seed':pool['seed'],'arm':pool['arm'],'pipeline':pipeline,'key':k,'T':t,'F1_records':str(len(g['F1'])),'F2_records':str(len(g['F2'])),'group_record_ids':{pi:[x['id'] for x in gr] for pi,gr in g.items()},'reason':'group does not have exactly one record in each pipeline'}
                        unpaired.append(x);uu.append(x)
        eligible=[s for s in pool['sessions'] if any(p['direction']=='forward' for p in s['traffic'])]
        for s in eligible:
            mm=membership[s['session_id']]
            for pipe,rr in mm.items():
                if len(rr)>=2:z[s['arm'],pipe].append({'session':s['uid'],'records':[r['id'] for r in rr]})
            if len(mm['F1'])==len(mm['F2'])==1:
                a,b=mm['F1'][0],mm['F2'][0]
                x={'id':s['uid'],'seed':pool['seed'],'arm':pool['arm'],'F1_record':a['id'],'F2_record':b['id'],'difference':a['b']-b['b'],'class':class_last([s])}
                single.append(x);sslist.append(x)
            else:
                x={'id':s['uid'],'seed':pool['seed'],'arm':pool['arm'],'F1_records':str(len(mm['F1'])),'F2_records':str(len(mm['F2'])),'record_ids':{pi:[x['id'] for x in gr] for pi,gr in mm.items()},'reason':'session does not belong to exactly one record in each pipeline'}
                nonsingle.append(x);other.append(x)
        noforward=[{'session':s['uid'],'reason':'no forward packet in traffic capture; outside Q2b session endpoint population'} for s in pool['sessions'] if not any(p['direction']=='forward' for p in s['traffic'])]
        pool_rows.append({'seed':pool['seed'],'arm':pool['arm'],'record_pairs':count(x['id'] for x in pp),'unpaired_records':{pi:count([x for x in uu if x['pipeline']==pi],True) for pi in ('F1','F2')},'record_endpoint_classes':classify_stats(pp),'single_record_sessions':count(x['id'] for x in sslist),'other_sessions':count(other,True),'sessions_without_forward_packet':count(noforward,True),'session_endpoint_classes':classify_stats(sslist)})
        for pi in ('F1','F2'):ident(f'Q2b record pairing partition {pool["seed"]}/{pool["arm"]}/{pi}',len(pp)+sum(x['pipeline']==pi for x in uu),sum(bool(r['T']) and r['pipeline']==pi for r in pool['records']))
        ident(f'Q2b session partition {pool["seed"]}/{pool["arm"]}',len(sslist)+len(other),len(eligible))
        ident(f'Q2b forward eligibility partition {pool["seed"]}/{pool["arm"]}',len(eligible)+len(noforward),len(pool['sessions']))
    q2b=[]
    for arm in sorted(byarm):
        pp=[x for x in pairs if x['arm']==arm];ss=[x for x in single if x['arm']==arm]
        uu=[x for x in unpaired if x['arm']==arm];nn=[x for x in nonsingle if x['arm']==arm]
        q2b.append({'arm':arm,'record_endpoint':{'pairs':count(x['id'] for x in pp),'unpaired':{pi:count([x for x in uu if x['pipeline']==pi],True) for pi in ('F1','F2')},'classes':classify_stats(pp)},'session_endpoint':{'single_record_sessions':count(x['id'] for x in ss),'other_sessions':count(nn,True),'classes':classify_stats(ss)}})
        for label,rr in [('records',pp),('sessions',ss)]:ident(f'Q2b {label} last-direction partition {arm}',sum(sum(x['class']==cl for x in rr) for cl in ('forward last','reverse last','tie')),len(rr))
    results['Q2b']={'arms':q2b,'pools':pool_rows,'record_pairs':pairs,'single_record_sessions':single,'difference_unit':'seconds'}
    results['Z']={'cells':[{'arm':arm,'pipeline':pi,'sessions_in_two_or_more_records':count(z[arm,pi],True),'session_population_size':str(len(byarm[arm]))} for arm in sorted(byarm) for pi in ('F1','F2')]}
    results['Q2c']={'cells':[{'arm':arm,'pipeline':pi,'maximum_duration_ms':extrema(bycell[arm,pi],'duration_ms','max')} for arm in sorted(SURF) for pi in ('F1','F2')]}
    # P4 Q3 boundary assignments. Count an overlap separately for each canonical record key.
    ambiguous=[];unreconciled=[];boundary_rows=[];excluded=[]
    for pool in pools:
        pk=defaultdict(list)
        for p in pool['packets']:pk[p['key']].append(p)
        assigned_to=defaultdict(list);covered=defaultdict(set)
        for r in pool['records']:
            if r['errors']:
                r['q3_errors']=r['errors'];continue
            candidates=pk[r['key']]+(pk[rev(r['key'])] if r['opkt']!=0 else [])
            pp=sorted([p for p in candidates if r['a']-F(1,500)<=p['time']<=r['b']+F(1,500)],key=lambda p:(p['time'],p['index']))
            r['boundary_packets']=pp
            r['idle_gap_ms']=max((b['time']-a['time'] for a,b in zip(pp,pp[1:])),default=F(0))*1000 if pp else None
            for p in pp:
                assigned_to[r['pipeline'],r['key'],p['index']].append(r['id']);covered[r['pipeline']].add(p['index'])
            if len(pp)!=r['ipkt']+r['opkt']:
                unreconciled.append({'record':r['id'],'arm':r['arm'],'pipeline':r['pipeline'],'assigned_packets':str(len(pp)),'input_packets':str(r['ipkt']),'output_packets':str(r['opkt']),'reason':'assigned packet count differs from input plus output counters'})
            boundary_rows.append({'record':r['id'],'duration_ms':r['duration_ms'],'idle_gap_ms':r['idle_gap_ms'],'assigned_packets':str(len(pp)),'input_packets':str(r['ipkt']),'output_packets':str(r['opkt']),'packet_indices':[p['index'] for p in pp]})
        for (pi,k,i),rr in assigned_to.items():
            if len(rr)>1:ambiguous.append({'seed':pool['seed'],'arm':pool['arm'],'pipeline':pi,'packet_index':i,'key':k,'records':rr,'reason':'packet assigned to two or more records of one key'})
        for pi in ('F1','F2'):
            unassigned=[p['index'] for p in pool['packets'] if p['index'] not in covered[pi]]
            excluded.append({'seed':pool['seed'],'arm':pool['arm'],'pipeline':pi,'unassigned_capture_packets':count(unassigned,True),'reason':'no record satisfies the Q3 tuple and inclusive interval boundary rule'})
            ident(f'Q3 capture assignment coverage {pool["seed"]}/{pool["arm"]}/{pi}',len(covered[pi])+len(unassigned),len(pool['packets']))
    q3=[]
    for (arm,pi),rr in sorted(bycell.items()):
        failures=[x for x in ambiguous+unreconciled if x['arm']==arm and x['pipeline']==pi]
        def winner(field):
            if any(r.get(field) is None for r in rr):
                return uv([{'record':r['id'],'reason':'structural defect','detail':'no assigned packet or invalid field'} for r in rr if r.get(field) is None],len(rr))
            v=max(r[field] for r in rr); tied=[r for r in rr if r[field]==v];r=min(tied,key=lambda r:r['id'])
            return {'record':r['id'],'tie_selection':'lexicographically smallest record identifier','tied_record_ids':[x['id'] for x in tied],'duration_ms':r['duration_ms'],'idle_gap_ms':r['idle_gap_ms'],'assigned_packets':str(len(r['boundary_packets'])),'population_size':str(len(rr)),'failed':bool(failures),'failure_reasons':failures}
        item={'arm':arm,'pipeline':pi,'population_size':str(len(rr)),'maximum_duration_record':winner('duration_ms'),'maximum_idle_gap_record':winner('idle_gap_ms'),'ambiguous_packets':count([x for x in ambiguous if x['arm']==arm and x['pipeline']==pi],True),'unreconciled_records':count([x for x in unreconciled if x['arm']==arm and x['pipeline']==pi],True)}
        if arm=='reuse_gap':item['maximum_idle_gap_ms']={'value':exact(max(r['idle_gap_ms'] for r in rr)),'failed':bool(failures),'failure_reasons':failures}
        q3.append(item)
        ident(f'Q3 record packet reconciliation {arm}/{pi}',sum(len(r['boundary_packets']) for r in rr),sum(r['ipkt']+r['opkt'] for r in rr),failure=failures)
    results['Q3']={'cells':q3,'per_record':boundary_rows,'unassigned_capture_packets':excluded,'ambiguous_packets':ambiguous,'unreconciled_records':unreconciled}
    return results
