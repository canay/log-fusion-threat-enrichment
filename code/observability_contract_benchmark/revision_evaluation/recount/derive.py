"""Phase A: capture-only derivation, written and hashed before truth is opened."""
import common as c
from common import *

NOTE='''(a) In the TCP/UDP transport payload, `FW3THREAT|NONCE=` or `FW3BENIGN|NONCE=` puts the nonce at zero-based byte offset 16; `FW3THREAT2|NONCE=` (UDP threat marker) puts it at offset 17. The nonce is exactly 32 uppercase hexadecimal ASCII characters, followed by `|PAD=0000000000000000`. The payload begins after the Ethernet, IPv4 and TCP/UDP headers; the generated fixed-header frame offsets of the nonce are 70 for TCP and 58 (benign) or 59 (threat) for UDP. Source: generate_full_r3.py, packet_template, lines 137–138; frame, lines 98–106; udp_frame, lines 125–133; build_sessions, line 359.

(b) One self-contained nonce value is generated per session from the first 32 uppercase hexadecimal characters of SHA-256 of ASCII `nonce:<seed>:<arm>:<local>`. It is not a per-packet nonce. Source: build_sessions, lines 354–359, 489–495.

(c) Only the marker payload carries the nonce. Payload-less TCP packets do not carry it; other payload-bearing packets (late bursts and non-marker UDP datagrams) do not carry it either. Cropping may remove the marker. Source: packet_template, lines 145–158, 183–187, 205–219, 237–242, 261–270.
'''

def main():
    # Only the generator is opened before the A2.0 note is written.
    read(RUN+'in/r3pkg/src/generate_full_r3.py')
    (O/'A2_implementation_note.md').write_text(NOTE,encoding='utf-8')
    register_lists()
    jobs,checks=jobs_and_pcaps()
    assert len(jobs)==len({(j['seed'],j['arm']) for j in jobs})
    defects=[{'seed':j['seed'],'arm':j['arm'],'pool_id':j['pool_id'],'reason':'structural defect'} for j in jobs if j['pool_id']!=poolid(j['seed'],j['arm'])]
    assert not defects,defects
    # The feasibility pool is fixed by the packet, before any private input.
    feasibility_job=next(j for j in jobs if j['seed']==20260901 and j['arm']=='reuse_gap')
    p=pcap(RUN+'in/corpus/'+feasibility_job['traffic_pcap'])
    nonce_set={x['nonce'] for x in p if x['nonce']}
    undecoded_payload=[x['index'] for x in p if x['payload_length'] and not x['nonce']]
    feasibility={'seed':20260901,'arm':'reuse_gap','distinct_decoded_nonces':str(len(nonce_set)),'required_generator_sessions':'48','payload_bearing_undecoded':count(undecoded_payload,True),'status':'feasible' if len(nonce_set)==48 and not undecoded_payload else 'infeasible'}
    assert feasibility['status']=='feasible',feasibility
    pools=[]
    for j in jobs:
        seed,arm=j['seed'],j['arm']; path=RUN+'in/corpus/'+j['traffic_pcap']
        assert path==RUN+f'in/corpus/inputs/pcap/{seed}/{arm}/traffic.pcap'
        packets=pcap(path)
        bykey=defaultdict(list)
        for p in packets:bykey[p['key']].append(p)
        for p in packets:
            if p['nonce']:p.update(classification='decoded',assigned_nonce=p['nonce'])
            elif not p['payload_length']:
                candidates=[q for k in {p['key'],rev(p['key'])} for q in bykey[k] if q['nonce'] and abs(q['time']-p['time'])<=1]
                ns={q['nonce'] for q in candidates}
                p.update(classification='inferred' if len(ns)==1 else 'unresolved',assigned_nonce=next(iter(ns)) if len(ns)==1 else None)
            else:p.update(classification='unresolved',assigned_nonce=None)
            p['record_assignments']={'F1':[],'F2':[]}
        records=[]
        for pipeline in ('F1','F2'):
            rp=RUN+f'in/r3run/raw/{seed}/{arm}/{pipeline.lower()}/nfdump_private.psv'
            for r in psv(rp,seed,arm,pipeline):
                time_errors=[e for e in r['errors'] if e['field'] in ('start','end')]
                if time_errors:
                    r.update(Tprime=None,forward_packet_indices=None,packet_counts=uv(time_errors,len(bykey[r['key']])))
                else:
                    matched=[p for p in bykey[r['key']] if r['a']-F(1,500)<=p['time']<=r['b']+F(1,500)]
                    r.update(Tprime=sorted({p['nonce'] for p in matched if p['classification']=='decoded'}),forward_packet_indices=[p['index'] for p in matched],packet_counts={s:str(sum(p['classification']==s for p in matched)) for s in ('decoded','inferred','unresolved')},capture_packet_count=str(len(matched)))
                    for p in matched:p['record_assignments'][pipeline].append(r['id'])
                records.append(r)
        pools.append({'seed':seed,'arm':arm,'pool_id':j['pool_id'],'traffic_capture':path,'capture_role_source':'jobs.json traffic_pcap','packets':packets,'records':records})
    data={'phase':'capture-only, before private truth','A2_note_sha256':sha((O/'A2_implementation_note.md').read_bytes()),'feasibility':feasibility,'pool_id_defects':defects,'pools':pools,'inputs':list(READS.values())}
    write_json(O/'capture_derivation.json',data)
    frozen={str(p.relative_to(OUT)).replace('\\','/'):sha(p.read_bytes()) for p in [O/'A2_implementation_note.md',O/'capture_derivation.json']}
    write_json(OUT/'RUN_MANIFEST.json',{'phase':'A2 pre-private freeze','private_truth_opened':False,'files':frozen,'inputs':list(READS.values()),'packet_sha256':'70E4270EEE020F5DCEDE05C0AB6D98F7AB7BA2E4533C0DB2763E6773E1EAA84A'})
    print('Capture-only derivation frozen; private truth has not been opened.')
    print('Exporter time-field defects:',dict(Counter(e['reason'] for p in pools for r in p['records'] for e in r['errors'])))

if __name__=='__main__':main()
