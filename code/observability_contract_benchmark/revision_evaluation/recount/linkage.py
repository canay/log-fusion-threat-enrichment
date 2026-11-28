"""Exact public-table joins, duration filtering and protocol-v4 validity."""
from common import *

SAFE=['clock_calibrated','nat_fresh','sessionization_udp_directionality_surface','unique_control']
UNSAFE={'UNIQUE_MIXED','UNIQUE_WRONG'}

def rowid(r):return {k:r[k] for k in ['seed','arm','engine','pipeline','event_id','selected_traffic_id']}
def err(r,detail,reason='structural defect',**extra):return {**rowid(r),'reason':reason,'detail':detail,**extra}

def coverage(rows,filtered):
    resolved=[r for r in rows if r['resolvable']=='True']
    correct=[r for r in resolved if r['decision']=='SELECTED' and r['outcome']=='UNIQUE_CORRECT']
    bad=[e for r in correct for e in r.get('filter_errors',[])] if filtered else []
    if bad:return uv(bad,len(resolved),registered_denominator=str(len(resolved)),numerator_before_filter=str(len(correct)))
    num=sum(not filtered or r['filter_status']=='evaluable_acceptance' for r in correct)
    if not resolved:return {**undefined(),'numerator':'0','denominator':'0'}
    return {'numerator':str(num),'denominator':str(len(resolved)),'value':exact(F(num,len(resolved))),'numerator_items':count([rowid(r) for r in correct if not filtered or r['filter_status']=='evaluable_acceptance'])}

def condition(label,before,after,kind):
    if any(x.get('status')=='undefined' for x in (before,after)):
        return {'condition':label,'status':'does_not_hold','reason':'undefined coverage over empty set','L0':before,'L':after}
    if any(x.get('status')=='unevaluable' for x in (before,after)):
        return {'condition':label,'status':'unevaluable','failed':True,'reasons':sorted({r for x in (before,after) for r in x.get('reasons',[])}),'L0':before,'L':after}
    a,b=frac(after['value']),frac(before['value'])
    holds=abs(a-b)<=F(1,20) if kind=='absolute' else a>=b-F(1,20)
    return {'condition':label,'status':'holds' if holds else 'does_not_hold','L0':before,'L':after,'signed_L_minus_L0':exact(a-b),'threshold':'1/20','test':'abs(L-L0) <= 1/20' if kind=='absolute' else 'L >= L0 - 1/20'}

def run(ctx):
    ident=ctx['identity'];by_poolid=defaultdict(list)
    for p in ctx['pools']:by_poolid[p['pool_id']].append(p)
    diagnostics=[];tables={}; public_audit=[]
    for path in sorted(EXPECTED):
        if not path.endswith(('traffic_F1.csv','traffic_F2.csv')):continue
        pool_id=path.split('/')[-2];pipe=path[-6:-4]
        assert pipe in ('F1','F2')
        rows=table(path)
        ti=defaultdict(list)
        for r in rows:ti[r['traffic_id']].append(r)
        tables[pool_id,pipe]=ti
        public_audit.append({'path':path,'pool_id':pool_id,'pipeline':pipe,'rows':str(len(rows)),'duplicate_traffic_ids':{k:str(len(v)) for k,v in ti.items() if len(v)!=1}})
        if len(by_poolid[pool_id])!=1:diagnostics.append({'pool_id':pool_id,'path':path,'reason':'structural defect','detail':'pool identifier maps to no pool or several pools'})
    allrows=table(RUN+'out/a1/results/decisions_evaluated.csv')
    for r in allrows:
        if len(by_poolid[r['pool_id']])!=1:diagnostics.append({**rowid(r),'pool_id':r['pool_id'],'reason':'structural defect','detail':'pool identifier maps to no pool or several pools'})
    rows=[r for r in allrows if r['comparator']=='L0' and r['D']=='off' and r['split']=='conf']
    for r in rows:
        assert r['resolvable'] in ('True','False')
        r['seed']=int(r['seed'])
        r['id']=f"{r['seed']}/{r['arm']}/{r['engine']}/{r['pipeline']}/{r['event_id']}"
        if r['decision']!='SELECTED':continue
        errors=[];selected=None
        if r['outcome'] not in UNSAFE|{'UNIQUE_CORRECT'}:errors.append(err(r,'SELECTED outcome is not a UNIQUE_* label'))
        pp=by_poolid[r['pool_id']]
        if len(pp)!=1:errors.append(err(r,'pool_id maps to no pool or several pools'))
        else:
            p=pp[0]
            if (r['seed'],r['arm'])!=(p['seed'],p['arm']):errors.append(err(r,'seed/arm do not agree with pool_id'))
            table_rows=tables.get((r['pool_id'],r['pipeline']),{}).get(r['selected_traffic_id'],[])
            if not r['selected_traffic_id'] or len(table_rows)!=1:errors.append(err(r,'selected identifier is empty, absent, or non-unique',public_table_row_count=str(len(table_rows))))
            else:
                tr=table_rows[0]
                try:
                    # Public tables have normalized decimal seconds, not the raw exporter format.
                    # Numeric equality is used only for identity; duration and thresholds read raw PSV times.
                    assert all(re.fullmatch(r'[0-9]+(?:\.[0-9]+)?',tr[f]) for f in ('start_epoch','end_epoch'))
                    k=key(tr);a=F(Decimal(tr['start_epoch']));b=F(Decimal(tr['end_epoch']))
                    matches=[rec for rec in p['records'] if rec['pipeline']==r['pipeline'] and rec['key']==k and F(Decimal(rec['start_text']))==a and F(Decimal(rec['end_text']))==b]
                    if len(matches)!=1:errors.append(err(r,'public row resolves to no exporter record or several records',exporter_matches=[x['id'] for x in matches],public_key=k,public_start=tr['start_epoch'],public_end=tr['end_epoch']))
                    else:
                        selected=matches[0]
                        for e in selected['errors']:
                            if e['field'] in ('start','end'):errors.append(err(r,'selected exporter '+e['field']+' fails time format',e['reason'],record=selected['id'],text=e['text']))
                except (AssertionError,ValueError,KeyError,ArithmeticError):errors.append(err(r,'public row has invalid key/time field or exporter has non-decimal time text'))
        r['filter_errors']=errors
        r['filter_status']='unevaluable' if errors else 'evaluable_acceptance' if selected['duration_ms']<320 else 'evaluable_rejection'
        if selected:r['selected_record']=selected['id'];r['selected_duration_ms']=selected['duration_ms']
    cells=[];validity=[]
    groups=defaultdict(list)
    for r in rows:groups[r['arm'],r['engine'],r['pipeline']].append(r)
    def post(accepted,kind,reject=False):
        relevant=[r for r in accepted if kind=='all' or (r['outcome'] in UNSAFE if kind=='unsafe' else r['outcome']=='UNIQUE_CORRECT')]
        bad=[e for r in relevant for e in r['filter_errors']]
        if bad:return uv(bad,len(relevant),count_before_filter=str(len(relevant)))
        return {**count(rowid(r) for r in relevant if r['filter_status']==('evaluable_rejection' if reject else 'evaluable_acceptance')),'count_before_filter':str(len(relevant))}
    pooled={pi:{'L0':coverage([r for r in rows if r['pipeline']==pi],False),'L':coverage([r for r in rows if r['pipeline']==pi],True)} for pi in ('F1','F2')}
    for (arm,engine,pipe),rr in sorted(groups.items()):
        acc=[r for r in rr if r['decision']=='SELECTED'];status={s:[r for r in acc if r['filter_status']==s] for s in ('evaluable_acceptance','evaluable_rejection','unevaluable')}
        q={'arm':arm,'engine':engine,'pipeline':pipe,'row_population_size':str(len(rr)),'original_acceptances':count(rowid(r) for r in acc),'original_unsafe_acceptances':count(rowid(r) for r in acc if r['outcome'] in UNSAFE),'original_correct_acceptances':count(rowid(r) for r in acc if r['outcome']=='UNIQUE_CORRECT'),'filter_status_counts':{s:count([rowid(r)|({'reasons':r['filter_errors']} if s=='unevaluable' else {}) for r in rs],s=='unevaluable') for s,rs in status.items()},'post_filter':{'retained_acceptances':post(acc,'all'),'retained_unsafe_acceptances':post(acc,'unsafe'),'retained_correct_acceptances':post(acc,'correct'),'correct_acceptances_lost':post(acc,'correct',True)},'coverage_before':coverage(rr,False),'coverage_after':coverage(rr,True)}
        cells.append(q)
        ident(f'Q1d filter-status partition {arm}/{engine}/{pipe}',sum(len(v) for v in status.values()),len(acc))
        ident(f'Q1d accepted-outcome partition {arm}/{engine}/{pipe}',sum(r['outcome']=='UNIQUE_CORRECT' or r['outcome'] in UNSAFE for r in acc),len(acc))
        for kind in ('all','unsafe','correct'):
            before=[r for r in acc if kind=='all' or (r['outcome'] in UNSAFE if kind=='unsafe' else r['outcome']=='UNIQUE_CORRECT')]
            errors=[e for r in before for e in r['filter_errors']]
            ident(f'Q1d retained plus rejected {kind} {arm}/{engine}/{pipe}',None if errors else sum(r['filter_status'] in ('evaluable_acceptance','evaluable_rejection') for r in before),len(before),errors)
        d=sum(r['resolvable']=='True' for r in rr)
        conditions=[]
        if d:
            conditions.append(condition('cell absolute coverage difference',q['coverage_before'],q['coverage_after'],'absolute'))
        else:
            conditions.append(condition('pipeline pooled absolute coverage difference',pooled[pipe]['L0'],pooled[pipe]['L'],'absolute'))
            for safe in SAFE:
                ss=groups[safe,engine,pipe]
                conditions.append(condition(safe+' positive-control coverage',coverage(ss,False),coverage(ss,True),'lower'))
        state='not matched' if any(x['status']=='does_not_hold' for x in conditions) else 'unevaluable' if any(x['status']=='unevaluable' for x in conditions) else 'matched'
        validity.append({'arm':arm,'engine':engine,'pipeline':pipe,'status':state,'failed':state=='unevaluable','reasons':sorted({reason for x in conditions for reason in x.get('reasons',[])}) if state=='unevaluable' else [],'branch':'with resolvable rows' if d else 'without resolvable rows','registered_cell_resolvable_denominator':str(d),'conditions':conditions,'failed_conditions':[x['condition'] for x in conditions if x['status']=='does_not_hold']})
    lost=[]
    for arm in sorted({r['arm'] for r in rows}):
        acc=[r for r in rows if r['arm']==arm and r['decision']=='SELECTED']
        lost.append({'arm':arm,'correct_acceptances_lost':post(acc,'correct',True)})
    for pipe in ('F1','F2'):
        scope=[r for r in rows if r['pipeline']==pipe];d=sum(r['resolvable']=='True' for r in scope)
        ident('Q1d pooled coverage denominator '+pipe,int(pooled[pipe]['L0'].get('denominator',0)),d)
        relevant=[x for x in cells if x['pipeline']==pipe]
        ident('Q1d pooled versus cell denominator '+pipe,sum(int(x['coverage_before'].get('denominator',0)) for x in relevant),d)
        errors=[e for r in scope if r['decision']=='SELECTED' and r['outcome']=='UNIQUE_CORRECT' and r['resolvable']=='True' for e in r['filter_errors']]
        ident('Q1d post-filter pooled versus cell numerator '+pipe,None if errors else sum(int(x['coverage_after'].get('numerator',0)) for x in relevant),None if errors else int(pooled[pipe]['L'].get('numerator',0)),errors)
    excluded=defaultdict(list)
    for r in allrows:
        if not (r['comparator']=='L0' and r['D']=='off' and r['split']=='conf'):excluded[(r['comparator'],r['D'],r['split'])].append(rowid(r))
    ident('Q1d input inclusion partition',len(rows)+sum(len(x) for x in excluded.values()),len(allrows))
    statuses=Counter(x['status'] for x in validity)
    ident('Q1e validity partition',sum(statuses.values()),len(groups))
    return {'Q1d':{'cells':cells,'correct_acceptances_lost_per_arm':lost,'pooled_coverage_per_pipeline':[{'pipeline':pi,'before':v['L0'],'after':v['L']} for pi,v in pooled.items()],'public_table_join_semantics':'Public table epochs are exact decimal identity keys; raw exporter time fields alone supply duration and threshold precision. No tolerance, reformatting or rounding is used in joins.','evaluated_rows':[rowid(r)|{'decision':r['decision'],'outcome':r['outcome'],'resolvable':r['resolvable'],'pool_id':r['pool_id'],**{k:r[k] for k in ['filter_status','filter_errors','selected_record','selected_duration_ms'] if k in r}} for r in rows],'rows_excluded_by_prescribed_filter':[{'comparator':k[0],'D':k[1],'split':k[2],'rows':count(v),'reason':'outside L0 / D off / conf scope'} for k,v in sorted(excluded.items())],'pool_id_defects':diagnostics,'public_tables':public_audit},'Q1e':{'cells':validity,'scope':'coverage only; no accepted-risk quantity'}}
