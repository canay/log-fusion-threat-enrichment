"""Independent recount of candidate output; synthetic exact-boundary checks.

Reads only our own candidate output. Does not import or run any input code.
"""
from collections import Counter, defaultdict
from decimal import Decimal
from fractions import Fraction
import json

from inputs import OUTPUT, digest
from comparator import time_field, packets, duration

def selected_identity(decision):
    s = decision['selected_record']
    return (tuple(s['key']),s['start'],s['end'])

def validate(path):
    raw = path.read_bytes()
    data = json.loads(raw)
    checks = []
    def assertion(name, actual, expected=True, scope=None):
        checks.append({'identity':name,'scope':scope,'left':actual,'right':expected,
                       'passed':actual==expected,'failed':actual!=expected,
                       'reason':None if actual==expected else 'independent validation mismatch'})
    values = {q['identifier']:q['value'] for q in data['quantities']}
    for text in ('UNIQUE_CORRECT','UNIQUE_MIXED','UNIQUE_WRONG'):
        assertion('output contains no engine truth labels', text not in raw.decode('utf-8'))
    assertion('four required quantities exist',set(values)=={'F','E1-R','E1-D','E1-W'})
    assertion('all existing identity checks pass',all(x['passed'] for x in data['identity_checks']))
    # Test lexical precision independent of a value being an integer millisecond.
    time_cases = {'1.000':'available',' 1.001 ':'available','1':'unavailable precision',
                  '1.':'unavailable precision','1.0':'unavailable precision','1.00':'unavailable precision',
                  '1.0000':'unexpected format','1e0':'unexpected format','+1.000':'unexpected format',
                  '-1.000':'unexpected format','2026-11-19':'unexpected format','01:02:03':'unexpected format',
                  '1.00x':'unexpected format'}
    for text, expected in time_cases.items():
        assertion('P3 lexical time-format boundary',time_field(text)['kind'],expected,repr(text))
    base = ['1000000000.001','1000000000.321',' a',' b',' 1',' 2','6',' 10','0','0','0','0']
    for end, expected in [('1000000000.320',319),('1000000000.321',320),('1000000000.322',321)]:
        row = list(base); row[1]=end
        assertion('exact duration near 320 ms',duration(row)['milliseconds'],expected,end)
        assertion('duration threshold equality rejects',duration(row)['milliseconds']>=320,expected>=320,end)
    for text, expected in [('9',False),('10',True),('11',True),(' 0010 ',True)]:
        row=list(base);row[7]=text
        assertion('input-packet threshold equality rejects',packets(row)['count']>=10,expected,text)
    for text in ('10.0','+10','1e1','-1',''):
        row=list(base);row[7]=text
        assertion('input-packet invalid lexical format',packets(row)['kind'],'unexpected format',repr(text))
    for f in values['F']['results']:
        assertion('fixture expected signature equals actual',f['expected_signature'],f['actual_signature'],f['identifier'])
        assertion('fixture passed',f['passed'],True,f['identifier'])
    if isinstance(values['E1-R'],dict):
        r = values['E1-R']
        comparisons=r['comparisons']
        by_gap=defaultdict(list)
        for item in comparisons:
            rows={v:[tuple(x['fields']) for x in item['comparison_sets'][v]['rows']] for v in ('frozen','twin')}
            a,b=Counter(rows['frozen']),Counter(rows['twin'])
            expected='identical' if a==b else ('multiplicity-only' if set(a)==set(b) else 'field-value')
            uid=item['pair_id']+'/'+item['pipeline']
            assertion('independent multiset class',item['difference_class'],expected,uid)
            assertion('independent emitted-text identity',item['identical'],a==b,uid)
            match=item['row_matching']
            exact=a&b
            left,right=a-exact,b-exact
            ga,gb=defaultdict(list),defaultdict(list)
            for counts,group in ((left,ga),(right,gb)):
                for row,n in counts.items():
                    group[(row[2],row[4],row[3],row[5],row[6],row[0])].extend([row]*n)
            pairs=[];unmatched_a=[];unmatched_b=[]
            for group in sorted(ga.keys()|gb.keys()):
                aa=sorted(ga[group],key=lambda x:(x[1],)+tuple(x[i] for i in (7,8,9,10,11)))
                bb=sorted(gb[group],key=lambda x:(x[1],)+tuple(x[i] for i in (7,8,9,10,11)))
                n=min(len(aa),len(bb))
                pairs.extend(zip(aa[:n],bb[:n]));unmatched_a.extend(aa[n:]);unmatched_b.extend(bb[n:])
            assertion('independent differing-row matching',[(tuple(x['frozen']),tuple(x['twin'])) for x in match['differing_row_pairs']],pairs,uid)
            assertion('independent unmatched frozen rows',list(map(tuple,match['only_frozen'])),unmatched_a,uid)
            assertion('independent unmatched twin rows',list(map(tuple,match['only_twin'])),unmatched_b,uid)
            if expected=='multiplicity-only':
                assertion('multiplicity-only has no field-value parts',item['field_value_parts'] is None,True,uid)
            if expected=='field-value':
                assertion('unmatched field attribution',item['field_value_parts']['unmatched_field_attribution'],'undetermined',uid)
            by_gap[(item['pipeline'],item['gap_level_s'])].append(item)
        for group in r['by_pipeline_gap']:
            key=(group['pipeline'],group['gap_level_s']);rr=by_gap[key]
            assertion('record eligible denominator equals detailed population',int(group['eligible_pairs']['count']),len(rr),key)
            for cls,ct in group['classes'].items():
                assertion('record class recount',int(ct['count']),sum(x['difference_class']==cls for x in rr),(key,cls))
        for group in r['maximum_deviation_by_gap']:
            pp=[p for p in r['pairs'] if p['gap_level_s']==group['gap_level_s']]
            dd=[]
            for p in pp:
                delta=Fraction(p['benign_first_traffic_packet_s'])-Fraction(p['threat_first_traffic_packet_s'])
                assertion('exact pair start difference',Fraction(p['start_difference_s']),delta,p['pair_id'])
                dd.append(abs(delta-Fraction(group['gap_level_s'])))
            if dd:
                assertion('maximum exact deviation recount',Fraction(group['maximum_absolute_deviation_s']),max(dd),group['gap_level_s'])
        assertion('record formed partition',int(r['formed_pair_pipeline_count']),len(comparisons)+len(r['structural_defects']))
    for identifier in ('E1-D','E1-W'):
        if not isinstance(values[identifier],dict):
            continue
        q=values[identifier];eligible=[u for u in q['units'] if not u['failed']]
        assertion(identifier+' formed population',int(q['formed_unit_count']),len(q['units']))
        assertion(identifier+' eligible population',int(q['eligible_unit_count']),len(eligible))
        assertion(identifier+' defect population',int(q['structural_defect_count']),sum(u['failed'] for u in q['units']))
        assertion(identifier+' unit identifiers unique',len({u['unit_id'] for u in q['units']}),len(q['units']))
        for u in eligible:
            a,b=u['decisions']['frozen'],u['decisions']['twin']
            if identifier=='E1-D':
                expected=a['decision_class']==b['decision_class'] and (a['decision_class']!='accepted' or selected_identity(a)==selected_identity(b))
            else:
                expected=a['decision']==b['decision'] and (a['decision']=='rejected' or (a['decision']=='not_applicable' and a['carried_class']==b['carried_class']) or (a['decision']=='accepted' and selected_identity(a)==selected_identity(b)))
                for variant,d in (('frozen',a),('twin',b)):
                    if d['decision']=='not_applicable':
                        continue
                    s=d['selected_record']
                    ms=(Fraction(Decimal(s['end'].strip()))-Fraction(Decimal(s['start'].strip())))*1000
                    assertion('witness exact duration recount',Fraction(s['duration_milliseconds']),ms,(u['unit_id'],variant))
                    reject=ms>=320 if u['rule']=='duration_filter' else int(s['input_packets_field'].strip())>=10
                    assertion('witness threshold recount',d['decision'],'rejected' if reject else 'accepted',(u['unit_id'],variant))
            assertion(identifier+' decision equality recount',u['equal'],expected,u['unit_id'])
        for g in q['by_rule_engine_pipeline']:
            rr=[u for u in eligible if (u['rule'],u['engine'],u['pipeline'])==(g['rule'],g['engine'],g['pipeline'])]
            context=(identifier,g['rule'],g['engine'],g['pipeline'])
            assertion('group population recount',int(g['eligible_units']['count']),len(rr),context)
            assertion('equal-unit recount',int(g['equal_units']['count']),sum(u['equal'] for u in rr),context)
            assertion('unequal list exhaustiveness',set(u['unit_id'] for u in g['unequal_units']),set(u['unit_id'] for u in rr if not u['equal']),context)
            for variant in ('frozen','twin'):
                clskey='canonical_classes' if identifier=='E1-D' else 'decisions_by_variant'
                dkey='decision_class' if identifier=='E1-D' else 'decision'
                for cls,ct in g[clskey][variant].items():
                    assertion('decision-class independent recount',int(ct['count']),sum(u['decisions'][variant][dkey]==cls for u in rr),context+(variant,cls))
        for p in q['by_pool_rule_engine_pipeline']:
            rr=[u for u in q['units'] if (u['seed'],u['rule'],u['engine'],u['pipeline'])==(p['seed'],p['rule'],p['engine'],p['pipeline'])]
            for key,pred in [('formed',lambda u:True),('eligible',lambda u:not u['failed']),('defective',lambda u:u['failed'])]:
                assertion('pool population independent recount',int(p[key]['count']),sum(pred(u) for u in rr),(identifier,p['seed'],p['rule'],p['engine'],p['pipeline'],key))
    exceptions=[]
    def walk(obj,path=''):
        if isinstance(obj,dict):
            if obj.get('failed') is True:
                exceptions.append({'path':path,'kind':'failed','reason':obj.get('reason',obj.get('failure_reason',obj.get('reasons')))})
            if 'numerator' in obj and 'denominator' in obj:
                n,d=int(obj['numerator']),int(obj['denominator'])
                assertion('share denominator equals stated population',d,int(obj['population_size']),path)
                assertion('share exact value',obj['value'],f'{Fraction(n,d).numerator}/{Fraction(n,d).denominator}' if d else 'undefined',path)
            if 'count' in obj and 'items' in obj:
                assertion('count equals listed items',int(obj['count']),len(obj['items']),path)
            for k,v in obj.items():
                if isinstance(v,str) and v in ('unevaluable','undefined'):
                    exceptions.append({'path':path+'/'+k,'kind':v,'reason':obj.get('reason',obj.get('duration_status'))})
                walk(v,path+'/'+k)
        elif isinstance(obj,list):
            for i,v in enumerate(obj):
                walk(v,path+'/'+str(i))
    walk(data)
    return {'checked_candidate_sha256':digest(raw),'checks':checks,'exceptions':exceptions,
            'all_passed':all(c['passed'] for c in checks)}

def serializable(obj):
    if isinstance(obj,Fraction):return f'{obj.numerator}/{obj.denominator}'
    if isinstance(obj,set):return sorted(obj,key=str)
    if isinstance(obj,tuple):return [serializable(x) for x in obj]
    if isinstance(obj,list):return [serializable(x) for x in obj]
    if isinstance(obj,dict):return {k:serializable(v) for k,v in obj.items()}
    return obj

if __name__=='__main__':
    report=validate(OUTPUT/'tmp/E1_EVAL.candidate.json')
    (OUTPUT/'tmp/validation.json').write_text(json.dumps(serializable(report),ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'all_passed':report['all_passed'],'failed_checks':serializable([x for x in report['checks'] if x['failed']]),'exceptions':report['exceptions']}))
