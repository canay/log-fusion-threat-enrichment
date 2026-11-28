"""Q4: raw EVE alert assignment and exact timestamp comparisons."""
from common import *
from datetime import datetime
import calendar

TCPARM='sessionization_tcp_termination_surface'

def eve_time(text):
    m=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?([+-])(\d\d):?(\d\d)',text)
    if not m:raise ValueError(('EVE timestamp format',text))
    assert len(m[2] or '')>=3, ('unavailable precision',text)
    base=calendar.timegm(datetime.strptime(m[1],'%Y-%m-%dT%H:%M:%S').timetuple())
    fracpart=F(int(m[2]),10**len(m[2])) if m[2] else F(0)
    offset=(int(m[4])*60+int(m[5]))*60*(1 if m[3]=='+' else -1)
    return F(base-offset)+fracpart

def minmax(rows,field):
    if not rows:return {'minimum':undefined(),'maximum':undefined(),'population_size':'0'}
    return {**{label:{'value':exact(fn(r[field] for r in rows)),'population_size':str(len(rows)),'items':[r['id'] for r in rows if r[field]==fn(x[field] for x in rows)]} for label,fn in [('minimum',min),('maximum',max)]},'population_size':str(len(rows))}

def run(ctx):
    ident=ctx['identity'];populations=[];assignments=[];nonalerts=[]
    for pool in ctx['pools']:
        ss=[s for s in pool['sessions'] if s['threat'] is True];benign=[s for s in pool['sessions'] if s['threat'] is not True]
        for s in ss:
            markers=[p for p in s['threat_packets'] if p['nonce']==s['nonce']]
            assert len(markers)==1,(s['uid'],'marker',len(markers))
            s['marker_time']=markers[0]['time']
            fins=[p for p in s['threat_packets'] if p['key'][4]==6 and p['flags']&1]
            s['fin_time']=min(p['time'] for p in fins) if fins else None
            s['alerts']={}
        pool['q4_population']={}
        for engine,version in [('T1','7'),('T2','8')]:
            path=AUD+f"eve/{pool['seed']}/{pool['arm']}/suricata_{version}/eve.json"
            alerts=[];ignored=defaultdict(list)
            for line,text in enumerate(read(path).decode().splitlines(),1):
                x=json.loads(text,parse_float=Decimal)
                if x.get('event_type')!='alert':ignored[x.get('event_type','missing event_type')].append(str(line));continue
                alerts.append({'id':f"{pool['seed']}/{pool['arm']}/{engine}/eve:{line}",'line':line,'key':key(x),'time':eve_time(x['timestamp']),'timestamp_text':x['timestamp'],'pcap_cnt':x.get('pcap_cnt'),'pkt_src':x.get('pkt_src')})
            nonalerts.append({'seed':pool['seed'],'arm':pool['arm'],'engine':engine,'excluded_non_alert_events':[{'event_type':k,'lines':count(v),'reason':'event_type is not alert'} for k,v in sorted(ignored.items())]})
            smatches=defaultdict(list)
            for a in alerts:
                a['matches']=[s for s in ss if key(s['pre'])==a['key']]
                for s in a['matches']:smatches[s['session_id']].append(a)
            unassigned=[];assigned=[];diagnostic=[]
            for a in alerts:
                ms=a['matches'];reason=None
                if not ms:reason='no match'
                elif len(ms)>1:reason='alert matches several sessions'
                elif len(smatches[ms[0]['session_id']])!=1:reason='session matched by several alerts'
                if reason:
                    unassigned.append({'alert':a['id'],'reason':reason,'matching_sessions':[s['uid'] for s in ms],'timestamp':a['time'],'key':a['key']})
                else:
                    s=ms[0];s['alerts'][engine]=a;assigned.append(a['id'])
                    bb=[b['uid'] for b in benign if key(b['pre'])==a['key']]
                    if bb:diagnostic.append({'alert':a['id'],'threat_session':s['uid'],'benign_sessions':bb})
                    assignments.append({'alert':a['id'],'session':s['uid'],'seed':pool['seed'],'arm':pool['arm'],'engine':engine,'alert_time':a['time'],'marker_time':s['marker_time'],'fin_time':s['fin_time'],'pkt_src':a['pkt_src'],'pcap_cnt':a['pcap_cnt']})
            without=[]
            for s in ss:
                if engine in s['alerts']:continue
                mm=smatches[s['session_id']]
                reason='no alert' if not mm else 'session matched by several alerts' if len(mm)>1 else 'alert matches several sessions'
                without.append({'session':s['uid'],'reason':reason,'matching_alerts':[a['id'] for a in mm]})
            population={'seed':pool['seed'],'arm':pool['arm'],'engine':engine,'threat_sessions':count(s['uid'] for s in ss),'sessions_with_assigned_alert':count(s['uid'] for s in ss if engine in s['alerts']),'alert_population_size':str(len(alerts)),'unassigned_alerts':count(unassigned,True),'unassigned_alerts_by_reason':{r:count([a for a in unassigned if a['reason']==r],True) for r in ['no match','alert matches several sessions','session matched by several alerts']},'sessions_without_assigned_alert':count(without,True),'sessions_without_assigned_alert_by_reason':{r:count([s for s in without if s['reason']==r],True) for r in ['no alert','alert matches several sessions','session matched by several alerts']},'assigned_alerts_also_matching_benign_tuple':count(diagnostic,True)}
            populations.append(population);pool['q4_population'][engine]=population
            ident(f'Q4 alert assignment partition {pool["seed"]}/{pool["arm"]}/{engine}',len(assigned)+len(unassigned),len(alerts))
            ident(f'Q4 threat session assignment partition {pool["seed"]}/{pool["arm"]}/{engine}',len(assigned)+len(without),len(ss))
            ident(f'Q4 unassigned alert reasons {pool["seed"]}/{pool["arm"]}/{engine}',sum(sum(a['reason']==r for a in unassigned) for r in ['no match','alert matches several sessions','session matched by several alerts']),len(unassigned))
    q4a=[];q4b=[];q4c=[];q4d=[];nonfin=[]
    for pool in ctx['pools']:
        ss=[s for s in pool['sessions'] if s['threat'] is True]
        for engine in ('T1','T2'):
            assigned=[s for s in ss if engine in s['alerts']]
            if pool['arm']==TCPARM:
                levels=[]
                end=max(p['time'] for p in pool['threat_packets'])
                for level in sorted({s['surface_level'] for s in ss}):
                    selected=[s for s in assigned if s['surface_level']==level]
                    timestamps={s['alerts'][engine]['time'] for s in selected}
                    levels.append({'termination_level':level,'assigned_session_count':count(s['uid'] for s in selected),'alert_minus_marker_seconds':[{'session':s['uid'],'alert':s['alerts'][engine]['id'],'difference':s['alerts'][engine]['time']-s['marker_time']} for s in selected],'all_assigned_alerts_share_timestamp':bool(len(timestamps)==1) if selected else undefined(),'distinct_timestamps':sorted(timestamps),'alerts_within_2_ms_of_capture_last_packet':count(s['alerts'][engine]['id'] for s in selected if abs(s['alerts'][engine]['time']-end)<=F(1,500))})
                q4a.append({'seed':pool['seed'],'arm':pool['arm'],'engine':engine,'population':pool['q4_population'][engine],'last_threat_capture_packet_time':end,'levels':levels,'all_levels_alerts_within_2_ms_of_capture_last_packet':count(s['alerts'][engine]['id'] for s in assigned if abs(s['alerts'][engine]['time']-end)<=F(1,500))})
                for s in assigned:
                    if s['fin_time'] is None:nonfin.append({'id':s['uid']+'/'+engine,'seed':s['seed'],'arm':s['arm'],'engine':engine,'difference':s['alerts'][engine]['time']-s['marker_time']})
                ident(f'Q4a assigned levels partition {pool["seed"]}/{engine}',sum(int(x['assigned_session_count']['value']) for x in levels),len(assigned))
            fins=[s for s in assigned if s['fin_time'] is not None]
            excluded=[{'session':s['uid'],'reasons':(['no FIN packet'] if s['fin_time'] is None else [])+(['no assigned alert'] if engine not in s['alerts'] else [])} for s in ss if s not in fins]
            q4c.append({'seed':pool['seed'],'arm':pool['arm'],'engine':engine,'population':pool['q4_population'][engine],'eligible_sessions':count(s['uid'] for s in fins),'excluded_sessions':count(excluded,True),'alert_minus_marker_seconds':[{'session':s['uid'],'alert':s['alerts'][engine]['id'],'difference':s['alerts'][engine]['time']-s['marker_time'],'alert_minus_fin_seconds':s['alerts'][engine]['time']-s['fin_time']} for s in fins],'alerts_within_2_ms_of_FIN':count(s['alerts'][engine]['id'] for s in fins if abs(s['alerts'][engine]['time']-s['fin_time'])<=F(1,500))})
            ident(f'Q4c FIN/assigned eligibility {pool["seed"]}/{pool["arm"]}/{engine}',len(fins)+len(excluded),len(ss))
        both=[s for s in ss if len(s['alerts'])==2]
        differences=[{'id':s['uid'],'pool_id':pool['pool_id'],'seed':pool['seed'],'arm':pool['arm'],'session':s['session_id'],'difference':s['alerts']['T1']['time']-s['alerts']['T2']['time']} for s in both]
        absent=[{'session':s['uid'],'reason':'no assigned alert in both engines','missing_engines':[e for e in ('T1','T2') if e not in s['alerts']]} for s in ss if len(s['alerts'])!=2]
        base={'seed':pool['seed'],'arm':pool['arm'],'population_by_engine':list(pool['q4_population'].values())}
        if pool['arm']==TCPARM:q4b.append({**base,'assigned_in_both':count(s['uid'] for s in both),'excluded_sessions':count(absent,True),'T1_minus_T2_seconds':differences})
        q4d.append({**base,'threat_sessions':count(s['uid'] for s in ss),'assigned_in_both':count(s['uid'] for s in both),'not_assigned_in_both':count(absent,True),'times_differ_at_most_1_ms':count(x['id'] for x in differences if abs(x['difference'])<=F(1,1000)),'times_differ_more_than_1_ms':count([x for x in differences if abs(x['difference'])>F(1,1000)],True)})
        ident(f'Q4d both-engine partition {pool["seed"]}/{pool["arm"]}',len(both)+len(absent),len(ss))
        ident(f'Q4d timestamp comparison partition {pool["seed"]}/{pool["arm"]}',sum(abs(x['difference'])<=F(1,1000) for x in differences)+sum(abs(x['difference'])>F(1,1000) for x in differences),len(both))
    arm_totals=[]
    for arm in sorted({p['arm'] for p in ctx['pools']}):
        scope=[r for r in q4d if r['arm']==arm];ss=[s for s in ctx['sessions'] if s['arm']==arm and s['threat'] is True]
        both=[s for s in ss if len(s['alerts'])==2]
        arm_totals.append({'arm':arm,'threat_sessions':count(s['uid'] for s in ss),'assigned_in_both':count(s['uid'] for s in both),'times_differ_at_most_1_ms':count(s['uid'] for s in both if abs(s['alerts']['T1']['time']-s['alerts']['T2']['time'])<=F(1,1000)),'times_differ_more_than_1_ms':count([{'session':s['uid'],'pool_id':poolid(s['seed'],s['arm']),'difference':s['alerts']['T1']['time']-s['alerts']['T2']['time']} for s in both if abs(s['alerts']['T1']['time']-s['alerts']['T2']['time'])>F(1,1000)],True)})
        ident('Q4d pooled threats '+arm,sum(int(x['threat_sessions']['value']) for x in scope),len(ss))
        ident('Q4d pooled assigned both '+arm,sum(int(x['assigned_in_both']['value']) for x in scope),len(both))
    nonfin_by_engine=[{'engine':e,**minmax([r for r in nonfin if r['engine']==e],'difference')} for e in ('T1','T2')]
    q4c_arms=[]
    for arm in sorted({p['arm'] for p in ctx['pools']}):
        for engine in ('T1','T2'):
            cells=[r for r in q4c if r['arm']==arm and r['engine']==engine]
            details=[r for cell in cells for r in cell['alert_minus_marker_seconds']]
            q4c_arms.append({'arm':arm,'engine':engine,'eligible_sessions':count(r['session'] for r in details),'alerts_within_2_ms_of_FIN':count(r['alert'] for r in details if abs(r['alert_minus_fin_seconds'])<=F(1,500)),'alert_minus_marker_seconds':details})
            ident(f'Q4c arm eligible total {arm}/{engine}',len(details),sum(int(r['eligible_sessions']['value']) for r in cells))
    global_threats=[s for s in ctx['sessions'] if s['threat'] is True];global_both=[s for s in global_threats if len(s['alerts'])==2]
    overall={'threat_sessions':count(s['uid'] for s in global_threats),'assigned_in_both':count(s['uid'] for s in global_both),'times_differ_at_most_1_ms':count(s['uid'] for s in global_both if abs(s['alerts']['T1']['time']-s['alerts']['T2']['time'])<=F(1,1000))}
    for field in overall:ident('Q4d all-arm sum '+field,int(overall[field]['value']),sum(int(r[field]['value']) for r in arm_totals))
    return {'Q4a':{'pools':q4a},'Q4b':{'pools':q4b},'Q4c':{'pools':q4c,'arms':q4c_arms},'Q4d':{'pools':q4d,'arms':arm_totals,'all_arms':overall,'TCP_no_FIN_alert_minus_marker_seconds':{'over_both_engines':minmax(nonfin,'difference'),'per_engine':nonfin_by_engine,'items':nonfin},'raw_assignment_diagnostics':{'populations':populations,'assigned_alerts':assignments,'non_alert_events':nonalerts}}}
