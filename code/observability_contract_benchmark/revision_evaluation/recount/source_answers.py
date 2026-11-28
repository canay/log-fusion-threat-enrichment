"""Q5 answers grounded in text members of the verified pinned archives."""
import tarfile
from common import *

def run():
    answers=[];cache={}
    def evidence(which,member,function,start,end,needle):
        path=next(p for p in EXPECTED if p.endswith('.tar.gz') and which in p)
        if path not in cache:cache[path]=tarfile.open(fileobj=io.BytesIO(read(path)),mode='r:gz')
        tf=cache[path];m=next(m for m in tf.getmembers() if m.isfile() and m.name.endswith('/'+member))
        raw=tf.extractfile(m).read();lines=raw.decode('utf-8').splitlines();snippet='\n'.join(lines[start-1:end])
        assert needle in snippet,(m.name,start,end,needle)
        return {'archive':path,'archive_sha256':EXPECTED[path],'member':m.name,'member_sha256':sha(raw),'function':function,'lines':f'{start}–{end}','evidence':snippet}
    n=lambda member,fun,a,b,needle:evidence('nfdump',member,fun,a,b,needle)
    answers.append({'question':'Q5(a)','version':'nfdump v1.7.3','answer':{
        'expiry_checks':'pcap_packet_thread uses each capture packet timestamp and calls ProcessPacket. At the end of ProcessPacket, CacheCheck is called only when the current integer packet seconds minus lastRun exceeds 1. CacheCheck initializes its lastExpire and subsequently scans only when when-lastExpire > 10 seconds. This is a periodic capture-time cache scan, not a test of the inter-packet gap immediately before every tuple lookup.',
        'record_end':'Expire_FlowTree removes a flow node and pushes it to the export queue when integer-second inactivity exceeds the configured inactive timeout, age exceeds the active timeout, or when is zero. On reader termination, main calls Flush_FlowTree, which drains remaining flow nodes. Exported end times remain the last packet timestamps stored in the node; a cache flush does not replace them with the flush time.',
        'FIN_or_SYN':'No TCP FIN- or SYN-triggered record end is wired into this capture parser. ProcessPacket copies th_flags to Node->flags and calls ProcessTCPFlow; that function accumulates flags, packet counts and t_last. It contains SIGNAL_FIN flush branches, but a mapping from a TCP FIN/RST flag to NewNode->signal is not found in this version’s nfpcapd capture path. SYN is only a flag here, not a new-session split condition.',
        'not_found':'An assignment translating TCP FIN or SYN into the SIGNAL_FIN termination signal in the capture processing path was not found.'},'evidence':[
        n('src/nfpcapd/packet_pcap.c','pcap_packet_thread',258,294,'ProcessPacket'),
        n('src/nfpcapd/pcaproc.c','ProcessPacket',1133,1136,'CacheCheck'),
        n('src/nfpcapd/flowtree.c','EXPIREINTERVALL definition',61,68,'EXPIREINTERVALL 10'),
        n('src/nfpcapd/flowtree.c','CacheCheck',246,259,'lastExpire'),
        n('src/nfpcapd/flowtree.c','Expire_FlowTree',367,388,'expireInactiveTimeout'),
        n('src/nfpcapd/pcaproc.c','ProcessPacket TCP branch',919,951,'Node->flags = tcp->th_flags'),
        n('src/nfpcapd/pcaproc.c','ProcessTCPFlow',356,416,'Node->t_last = NewNode->t_last'),
        n('src/nfpcapd/flowtree.c','New_Node / Free_Node',93,155,'memset'),
        n('src/nfpcapd/flowtree.c','Flush_FlowTree',342,365,'Push_Node'),
        n('src/nfpcapd/nfpcapd.c','main shutdown',740,758,'Flush_FlowTree')
    ]})
    s=lambda fun,a,b,needle:evidence('softflowd','softflowd.c',fun,a,b,needle)
    answers.append({'question':'Q5(b)','version':'softflowd commit 222999df35407b834c8549549e5878875d8ca8f4','answer':{
        'expiry_scheduling':'flow_update_expiry maintains an expiry tree. It can set expires_at=0 for more than 2 GiB in either direction or a flow_last.tv_sec-flow_start.tv_sec span strictly greater than maximum_lifetime. Otherwise it schedules expiry using RST, FIN in both directions, ordinary protocol idle timeouts and the maximum-lifetime cap.',
        'capture_file_branch':'In main, capture files are read with pcap_dispatch. After dispatch, expiry processing is entered if the flow table exceeds max_flows or next_expire returns zero. The capfile branch passes CE_EXPIRE_FORCED: check_expired removes entries already marked expires_at=0, and does not evict entries merely because their scheduled expiry time has elapsed. Overfull tables force_expire the oldest entries and immediately reprocess. Thus the source comment that offline expiry is forced must be read together with flow_update_expiry’s zero-expiry byte/span limits; offline operation is not a per-packet idle-gap sessionizer.',
        'EOF':'pcap_dispatch returning zero for a capture file sets graceful_shutdown_request and breaks. The shutdown block then calls check_expired(..., CE_EXPIRE_ALL), exporting and removing all remaining flows, regardless of whether their ordinary timeout is due.'},'evidence':[
        s('flow_update_expiry',575,658,'expires_at = 0'),
        s('process_packet',738,762,'flow_update_expiry'),
        s('next_expire',885,917,'expires_at'),
        s('check_expired',923,985,'ex != CE_EXPIRE_FORCED'),
        s('check_expired export and removal',993,1039,'expired_flows'),
        s('main capture dispatch and EOF',2591,2610,'graceful_shutdown_request = 1'),
        s('main expiry loop and shutdown',2638,2672,'CE_EXPIRE_FORCED')
    ]})
    for ver,header,alert,starttimeout,endtimeout,stamp,shutdown,pseudo,parent,minimal in [
        ('7.0.17',810,825,447,470,249,(2275,2296),'FlowForceReassemblyPseudoPacketSetup',7015,2301),
        ('8.0.6',832,745,436,459,245,(2347,2370),'FlowPseudoPacketSetup',7035,2369)]:
        which='suricata-'+ver
        def e(member,fun,a,b,needle):
            if fun=='StreamTcpPseudoPacketCreate':fun='StreamTcpPseudoPacketCreateDetectLogFlush'
            return evidence(which,'src/'+member,fun,a,b,needle)
        ev=[e('source-pcap-file-helper.c','PcapFileCallbackLoop',60,85,'p->ts ='),e('output-json-alert.c','AlertJson',alert-5,alert+5,'CreateEveHeader'),e('output-json.c','CreateEveHeader',header,header+20,'CreateIsoTimeString(p->ts'),e('flow-timeout.c',pseudo,stamp-3,stamp+4,'p->ts = TimeGet()'),e('flow-worker.c','FlowWorkerFlowTimeout',starttimeout,endtimeout,'Detect(tv, p,'),e('util-time.c','TimeSetByThread / TimeGet',116,175,'TmThreadsGetMinimalTimestamp'),e('tm-threads.c','TmThreadsGetMinimalTimestamp',minimal,minimal+37,'t->pktts'),e('stream-tcp.c','StreamTcpPseudoPacketCreate',parent-8,parent+6,'np->ts = parent->ts'),e('suricata.c','PostRunDeinit',shutdown[0],shutdown[1],'THV_REQ_FLOW_LOOP')]
        if ver=='7.0.17':ev.append(e('flow-timeout.c','FlowForceReassemblyForHash / FlowForceReassembly',375,429,'FlowForceReassemblyForFlow'))
        else:ev.append(e('flow-timeout.c','FlowRemoveHash / FlowWorkToDoCleanup',371,425,'FlowSendToLocalThread'))
        answers.append({'question':'Q5(c)','version':'Suricata '+ver,'answer':{
            'alert_timestamp':'AlertJson supplies the currently inspected/logged Packet p to CreateEveHeader, which serializes p->ts. A real captured packet gets the timestamp from its pcap header. An alert on reassembled content therefore need not carry the marker/data packet’s timestamp: it can carry the later packet that causes inspection. Stream-derived pseudo packets copy their parent packet’s timestamp.',
            'timeout_and_EOF':'Timeout processing can raise alerts: FlowWorkerFlowTimeout updates the stream, calls Detect, and logs outputs. Capture shutdown explicitly drains flows still requiring reassembly/detection, using '+('FlowForceReassembly' if ver=='7.0.17' else 'FlowWorkToDoCleanup')+'. This permits pending-content alerts during timeout or EOF cleanup; it does not create an alert unconditionally for every expired flow.',
            'synthetic_timestamp':'The forced-reassembly pseudo packet uses TimeGet(), not the marker timestamp or f->lastts. In offline mode TimeGet reads the minimum active packet-thread timestamp, skipping stale/sleeping threads. Hence its timestamp is the offline engine capture clock at cleanup; in a single active worker after the last capture packet this can be the last capture timestamp. No general source rule guarantees that every EOF alert equals the last packet of its own session.'},'evidence':ev})
    for tf in cache.values():tf.close()
    return {'answers':answers,'method':'Verified archives read as text in memory. No source member was built, run, imported, or extracted.'}
