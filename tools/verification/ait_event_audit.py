"""Bounded offline AIT packet/log correspondence QC. No ML rows or feature engine.
Only complete single-segment IPv4 HTTP request lines can become join witnesses.
Everything else remains unmatched,not implicitly benign. Run from repository root.
"""
import argparse
import csv
from decimal import Decimal
from collections import Counter,defaultdict
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import time
from tools.verification.kitsune_audit import parse_header

MAX_PACKETS=2000000
MAX_REQUESTS=100000
MAX_EVENTS=100000
ACCESS=re.compile(r'^(\S+) \S+ \S+ \[([^]]+)\] "([^"\n]*)" (\d{3}) (\S+)')
REQUEST=re.compile(rb'^(GET|POST|HEAD|OPTIONS|PUT|DELETE|TRACE|CONNECT|PROPFIND|PATCH) ([^\x00-\x20]+) HTTP/[0-9.]+\r\n')


def read_events(log,labels):
    rows=Path(log).read_text().splitlines()
    if len(rows)>MAX_EVENTS:raise ValueError('event bound')
    annotations={}
    for line in Path(labels).read_text().splitlines():
        obj=json.loads(line);n=obj['line']
        tags=obj.get('labels')
        if (type(n) is not int or not 1<=n<=len(rows) or n in annotations or
            not isinstance(tags,list) or not tags or any(not isinstance(t,str) or not t for t in tags) or
            len(set(tags))!=len(tags)):
            raise ValueError('invalid,duplicate or out-of-range annotation')
        annotations[n]=obj
    events=[];counts=Counter();families=Counter()
    for i,line in enumerate(rows,1):
        y=int(i in annotations);counts['label_'+str(y)]+=1
        if y:families.update(annotations[i]['labels'])
        m=ACCESS.match(line)
        if not m:counts['unparsed_access_lines']+=1;continue
        source,stamp,req,status,size=m.groups();parts=req.split(' ')
        if len(parts)!=3 or not parts[2].startswith('HTTP/'):
            counts['unparsed_request_lines']+=1;continue
        # Apache combined-log %t records request-start UTC seconds,not microseconds.
        sec=int(datetime.strptime(stamp,'%d/%b/%Y:%H:%M:%S %z').timestamp())
        method,target=parts[:2]
        events.append({'line':i,'source':source,'second':sec,'method':method,'target_hash':hashlib.sha256(target.encode()).hexdigest(),'label':y})
    return events,{'log_lines':len(rows),'annotation_records':len(annotations),'counters':dict(counts),'attack_labels':dict(families)}


def records(path):
    if Path(path).stat().st_size>384*1024**2:raise ValueError('PCAP byte bound')
    with Path(path).open('rb') as f:
        raw=f.read(24);kinds={b'\xd4\xc3\xb2\xa1':('<',1000),b'\xa1\xb2\xc3\xd4':('>',1000),b'\x4d\x3c\xb2\xa1':('<',1),b'\xa1\xb2\x3c\x4d':('>',1)}
        if len(raw)!=24 or raw[:4] not in kinds:raise ValueError('classic PCAP required')
        en,mult=kinds[raw[:4]];major,minor,zone,sig,snap,link=struct.unpack(en+'HHiIII',raw[4:])
        if (major,minor)!=(2,4) or snap>262144 or not snap:raise ValueError('invalid PCAP header')
        n=0
        while True:
            h=f.read(16)
            if not h:return
            if len(h)!=16:raise ValueError('short record')
            sec,frac,cap,wire=struct.unpack(en+'IIII',h)
            if n>=MAX_PACKETS or cap>snap or cap>wire or frac>=1000000000//mult:raise ValueError('packet bound/length/timestamp')
            b=f.read(cap)
            if len(b)!=cap:raise ValueError('short packet')
            yield n,sec*1000000000+frac*mult,cap,wire,b,link
            n+=1


def tcp_payload(data,r):
    if r.get('version')!=4 or r.get('transport_status')!='tcp_complete' or r.get('fragmented'):return b''
    start=14+4*r['vlans'];iplen=(data[start]&15)*4;at=start+iplen;th=(data[at+12]>>4)*4
    return data[at+th:min(len(data),start+r['ip_bytes'])]


def correspondence(events,requests,tainted=frozenset()):
    index=defaultdict(list)
    for i,e in enumerate(events):index[(e['source'],e['second'],e['method'],e['target_hash'])].append(i)
    links=defaultdict(list);reverse=defaultdict(list)
    for j,r in enumerate(requests):
        key=(r['source'],r['second'],r['method'],r['target_hash'])
        for i in index.get(key,[]):links[i].append(j);reverse[j].append(i)
    counts=Counter();witnesses=[];tuple_labels=defaultdict(set);request_ports=[Counter(),Counter()]
    for i,e in enumerate(events):
        matches=links.get(i,[]);prefix='label_'+str(e['label'])+'_'
        if len(matches)==1 and len(reverse[matches[0]])==1:
            counts[prefix+'unique_request_witness']+=1;r=requests[matches[0]]
            request_ports[e['label']][str(r.get('server_port','unknown'))]+=1
            counts[prefix+('observed_length_taint' if r['tuple_hash'] in tainted else 'no_observed_length_taint')]+=1
            tuple_labels[r['tuple_hash']].add(e['label'])
            if sum(w['published_binary_label']==e['label'] for w in witnesses)<6:witnesses.append({'original_log_line':e['line'],'published_binary_label':e['label'],'packet_ordinal':r['ordinal'],'timestamp_ns':r['timestamp_ns'],'tuple_hash':r['tuple_hash'],'method':e['method'],'target_sha256':e['target_hash']})
        elif matches:counts[prefix+'ambiguous']+=1
        else:counts[prefix+'unmatched']+=1
    return {'counts':dict(counts),'example_witnesses':witnesses,'mixed_label_tuple_keys':sum(len(s)>1 for s in tuple_labels.values()),'unique_witness_tuple_keys_by_label':{str(y):sum(y in labels for labels in tuple_labels.values()) for y in (0,1)},'unique_witness_server_ports_by_label':{str(y):dict(request_ports[y]) for y in (0,1)},'all_packet_labels_generated':False,'unmatched_packets_default_to_normal':False,'contract':'same source IP,method,exact retained request-target SHA256 and UTC request-start second;one-to-one across both sides;IPv4 TCP to declared server port80 only;request-line segment must be complete;SEQ+tuple+line retransmission dedup;no flow label propagation'}


def audit(pcap,log,labels,server):
    events,log_info=read_events(log,labels);counts=Counter();ports=Counter();requests=[];seen=set();first=None;last=None;high=None;previous=None;max_lag=0;max_reg=0;start=time.monotonic();digest=hashlib.sha256()
    sim_start=1642723200*1000000000;sim_end=1643068800*1000000000
    # Fixed publisher simulation interval2022-01-21 through2022-01-25 UTC.
    for ordinal,ts,cap,wire,data,link in records(pcap):
        if time.monotonic()-start>150:raise ValueError('audit wall budget')
        counts['packets']+=1;counts['capture_truncated']+=cap<wire
        digest.update(struct.pack('<qIII',ts,cap,wire,link));digest.update(data)
        first=ts if first is None else min(first,ts);last=ts if last is None else max(last,ts)
        if previous is not None:
            counts['timestamp_regressions']+=ts<previous;max_reg=max(max_reg,previous-ts)
        max_lag=max(max_lag,0 if high is None else high-ts);high=ts if high is None else max(high,ts);previous=ts
        inside=sim_start<=ts<sim_end;counts['inside_simulation']+=inside;counts['outside_simulation']+=not inside
        r=parse_header(data,wire,link);counts['kind_'+r['kind']]+=1
        if 'transport_status' in r:counts[r['transport_status']]+=1
        if r.get('version')==4:counts['invalid_ipv4_checksum']+=not r['ip_checksum_valid']
        if r.get('fragmented'):counts['fragmented']+=1
        if r.get('transport_status')=='tcp_complete':
            ports[str(r['dport'])]+=1
            payload=tcp_payload(data,r)
            if payload[:2] in (b'\x16\x03',b'\x17\x03'):counts['tls_like_record_start_segments']+=1
            if not inside or str(ipaddress.ip_address(r['dst']))!=server or r['dport']!=80:continue
            m=REQUEST.match(payload[:8192])
            if not m:continue
            counts['visible_http_request_line_observations']+=1
            tuple_key=(r['src'].hex(),r['sport'],r['dst'].hex(),r['dport'],6)
            th=hashlib.sha256(repr(tuple_key).encode()).hexdigest();key=(th,r['seq'],m[0])
            if key in seen:counts['request_line_retransmission_duplicates']+=1;continue
            if len(requests)>=MAX_REQUESTS:raise ValueError('request bound')
            seen.add(key);requests.append({'source':str(ipaddress.ip_address(r['src'])),'second':ts//1000000000,'method':m[1].decode(),'target_hash':hashlib.sha256(m[2]).hexdigest(),'ordinal':ordinal,'timestamp_ns':ts,'tuple_hash':th,'server_port':r['dport']})
    if not counts['packets']:raise ValueError('empty recording')
    return {'schema':'sentinel.ait-pilot-qc.v1','no_feature_engine_or_training':True,'packet_counts':dict(counts),'top_tcp_destination_ports':ports.most_common(12),'first_ns':first,'last_ns':last,'max_timestamp_regression_ns':max_reg,'max_highwater_lateness_ns':max_lag,'ordered_packet_stream_sha256':digest.hexdigest(),'digest_contract':'LE64 signed timestamp_ns;LE32 caplen,wirelen,linktype;retained bytes','access_log':log_info,'distinct_request_line_observations_after_dedup':len(requests),'correspondence':correspondence(events,requests),'upstream_packet_loss':'unknown','semantic_packet_action_labels_certified':False}


def read_tshark_fields(path,server='10.143.2.4'):
    """Audit third-party dissector output;TLS keys are ground truth only,never inputs."""
    if Path(path).stat().st_size>64*1024**2:raise ValueError('TShark output byte bound')
    requests=[];seen=set();tainted=set();counts=Counter()
    with Path(path).open(newline='') as f:
        reader=csv.DictReader(f,delimiter='\t')
        needed={'frame.number','frame.time_epoch','ip.src','ip.dst','tcp.srcport','tcp.dstport','tcp.stream','tcp.seq_raw','http.request.method','http.request.uri','ip.len','frame.len','frame.cap_len'}
        if reader.fieldnames is None or not needed.issubset(reader.fieldnames):raise ValueError('TShark schema mismatch')
        for idx,row in enumerate(reader):
            if idx>=MAX_PACKETS:raise ValueError('TShark row bound')
            if any(row[k] is None or '|' in row[k] for k in needed):counts['multivalued_or_invalid_rows']+=1;continue
            stream=row['tcp.stream'];tuple_hash=hashlib.sha256(('tcp.stream:'+stream).encode()).hexdigest()
            bad=int(row['ip.len'])+14>int(row['frame.len'])
            if bad:
                counts['inconsistent_ip_length_rows']+=1
                if stream:tainted.add(tuple_hash)
                else:counts['length_taint_unassignable']+=1
            if not row['http.request.method']:continue
            counts['dissected_http_request_rows']+=1
            ts=int(Decimal(row['frame.time_epoch'])*1000000000)
            if not 1642723200000000000<=ts<1643068800000000000:counts['requests_outside_simulation']+=1;continue
            if row['ip.dst']!=server or row['tcp.dstport'] not in ('80','443'):counts['other_target_requests']+=1;continue
            if bad or int(row['frame.cap_len'])<int(row['frame.len']) or not stream:counts['invalid_request_frame']+=1;continue
            sig=(stream,row['tcp.seq_raw'],row['http.request.method'],row['http.request.uri'])
            if sig in seen:counts['duplicate_request_rows']+=1;continue
            if len(requests)>=MAX_REQUESTS:raise ValueError('TShark request bound')
            seen.add(sig)
            requests.append({'source':row['ip.src'],'second':ts//1000000000,'method':row['http.request.method'],'target_hash':hashlib.sha256(row['http.request.uri'].encode()).hexdigest(),'ordinal':int(row['frame.number'])-1,'timestamp_ns':ts,'tuple_hash':tuple_hash,'server_port':int(row['tcp.dstport'])})
    return requests,tainted,dict(counts)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ['pcap','log','labels','output']:p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--server',default='10.143.2.4');p.add_argument('--tshark-http',type=Path);a=p.parse_args()
    if a.output.resolve() in {p.resolve() for p in (a.pcap,a.log,a.labels,a.tshark_http) if p}:raise ValueError('output aliases input')
    if a.log.stat().st_size>8*1024**2 or a.labels.stat().st_size>8*1024**2:raise ValueError('log byte bound')
    import resource
    resource.setrlimit(resource.RLIMIT_CPU,(160,165));resource.setrlimit(resource.RLIMIT_AS,(768*1024**2,768*1024**2))
    result=audit(a.pcap,a.log,a.labels,a.server)
    if a.tshark_http:
        req,tainted,counters=read_tshark_fields(a.tshark_http,a.server)
        result['tshark_tls_key_ground_truth_check']={'diagnostics':counters,'request_observations':len(req),'length_tainted_tcp_streams':len(tainted),'correspondence':correspondence(read_events(a.log,a.labels)[0],req,tainted),'TLS_keys_used_only_for_annotation':True,'all_stream_packets_labelled':False}
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,indent=2))

if __name__=='__main__':main()
