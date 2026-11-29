"""Bounded offline dataset QC only: no model,network capture or ML feature-vector export."""
import argparse
from collections import Counter
from datetime import datetime,timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import time

MAX_BLOCK=16*1024**2
MAX_PACKETS=1000000
MAX_IDENTITIES=65536


def options(raw,endian):
    result=[];p=0
    while p<len(raw):
        if len(raw)-p<4:raise ValueError('short option header')
        code,n=struct.unpack_from(endian+'HH',raw,p);p+=4
        if code==0:
            if n or any(raw[p:]):raise ValueError('invalid end option')
            break
        padded=(n+3)&~3
        if p+padded>len(raw):raise ValueError('short option data')
        result.append((code,raw[p:p+n]));p+=padded
    return result


class Pcapng:
    def __init__(self,path):
        self.path=Path(path);self.blocks=Counter();self.interfaces=[];self.section_count=0;self.stats=[];self.unsupported_blocks=Counter();self.comments=[]
    def __iter__(self):
        interfaces=[];endian=None
        with self.path.open('rb') as f:
            while True:
                start=f.tell();head=f.read(12)
                if not head:return
                if len(head)!=12:raise ValueError('short block header')
                if head[:4]==b'\x0a\x0d\x0d\x0a':
                    if head[8:12]==b'\x4d\x3c\x2b\x1a':endian='<'
                    elif head[8:12]==b'\x1a\x2b\x3c\x4d':endian='>'
                    else:raise ValueError('bad section byte order')
                if endian is None:raise ValueError('packet before section')
                block,n=struct.unpack_from(endian+'II',head)
                if n<12 or n%4 or n>MAX_BLOCK:raise ValueError('block size outside bound')
                rest=f.read(n-12)
                if len(rest)!=n-12:raise ValueError('short block body')
                # head includes first4 body bytes;last4 block bytes are trailing length.
                full=head+rest
                if struct.unpack_from(endian+'I',full,n-4)[0]!=n:raise ValueError('block length trailer mismatch')
                body=full[8:-4];self.blocks[str(block)]+=1
                if block==0x0a0d0d0a:
                    if len(body)<16:raise ValueError('short section')
                    major,minor=struct.unpack_from(endian+'HH',body,4)
                    if major!=1:raise ValueError('unsupported section version')
                    self.section_count+=1;interfaces=[]
                    for c,v in options(body[16:],endian):
                        if c==4:self.comments.append({'section_application':v.decode('utf8',errors='replace')})
                elif block==1:
                    if len(body)<8 or len(interfaces)>=64:raise ValueError('invalid/too many interfaces')
                    link,reserved,snap=struct.unpack_from(endian+'HHI',body)
                    if reserved or not snap or snap>262144:raise ValueError('invalid interface/snaplen')
                    rec={'link_type':link,'snaplen':snap,'timestamp_denominator':1000000,'timestamp_offset_s':0,'options':[]}
                    for c,v in options(body[8:],endian):
                        if c==9:
                            if len(v)!=1:raise ValueError('bad timestamp resolution')
                            value=v[0];power=value&127
                            if power>63:raise ValueError('timestamp exponent outside bound')
                            rec['timestamp_denominator']=(2 if value&128 else 10)**power
                        elif c==14:
                            if len(v)!=8:raise ValueError('bad timestamp offset')
                            rec['timestamp_offset_s']=struct.unpack(endian+'q',v)[0]
                        rec['options'].append({'code':c,'bytes':len(v)})
                    interfaces.append(rec);self.interfaces.append(rec)
                elif block in (6,2):
                    if len(body)<20:raise ValueError('short packet block')
                    if block==6:iface,hi,lo,cap,wire=struct.unpack_from(endian+'IIIII',body)
                    else:
                        iface,drops,hi,lo,cap,wire=struct.unpack_from(endian+'HHIIII',body)
                        if drops!=65535:self.stats.append({'packet_block_reported_drops':drops})
                    if iface>=len(interfaces):raise ValueError('unknown packet interface')
                    itf=interfaces[iface];padded=(cap+3)&~3
                    if cap>wire or cap>itf['snaplen'] or cap>262144 or 20+padded>len(body):raise ValueError('invalid packet lengths')
                    ts=((hi<<32)|lo)*1000000000//itf['timestamp_denominator']+itf['timestamp_offset_s']*1000000000
                    if ts<0 or ts>2**63-1:raise ValueError('timestamp outside int64 domain')
                    for c,v in options(body[20+padded:],endian):
                        if c==4 and len(v)==8:self.stats.append({'epb_reported_drops':struct.unpack(endian+'Q',v)[0]})
                    yield ts,cap,wire,body[20:20+cap],itf['link_type'],iface,start
                elif block==3:
                    raise ValueError('simple packet block has no timestamp:unsupported for this ordering audit')
                elif block==5:
                    if len(body)<12:raise ValueError('short interface statistics')
                    self.stats.append({'interface_statistics_options':[{'code':c,'value_hex':v.hex()} for c,v in options(body[12:],endian)]})
                else:self.unsupported_blocks[str(block)]+=1


def classic(path):
    with Path(path).open('rb') as f:
        h=f.read(24)
        variants={b'\x4d\x3c\xb2\xa1':('<',1),b'\xa1\xb2\x3c\x4d':('>',1),b'\xd4\xc3\xb2\xa1':('<',1000),b'\xa1\xb2\xc3\xd4':('>',1000)}
        if len(h)!=24 or h[:4] not in variants:raise ValueError('invalid independent PCAP')
        en,mult=variants[h[:4]];major,minor,_,_,snap,link=struct.unpack(en+'HHiIII',h[4:])
        if (major,minor)!=(2,4):raise ValueError('unsupported independent PCAP version')
        for n in range(MAX_PACKETS+1):
            at=f.tell();h=f.read(16)
            if not h:return
            if len(h)!=16:raise ValueError('short independent record')
            sec,frac,cap,wire=struct.unpack(en+'IIII',h)
            if frac>=1000000000//mult or cap>snap or cap>wire or cap>262144:raise ValueError('invalid independent record')
            data=f.read(cap)
            if len(data)!=cap:raise ValueError('short independent packet')
            yield sec*1000000000+frac*mult,cap,wire,data,link,0,at
        raise ValueError('independent packet bound exceeded')


def digest_stream(records):
    h=hashlib.sha256();n=0
    for ts,cap,wire,data,*_ in records:
        if n==MAX_PACKETS:raise ValueError('packet bound exceeded')
        h.update(struct.pack('<qIII',ts,cap,wire,_[0]));h.update(data);n+=1
    return n,h.hexdigest()


def parse_header(data,wire,link):
    """Report available headers,not a normalized runtime packet or feature row."""
    r={'kind':'unsupported_link'}
    if link!=1:return r
    if len(data)<14:return {'kind':'short_ethernet'}
    p=14;etype=struct.unpack_from('!H',data,12)[0];tags=0
    while etype in (0x8100,0x88a8):
        if tags==2:return {'kind':'vlan_depth_limit'}
        if len(data)<p+4:return {'kind':'short_vlan'}
        etype=struct.unpack_from('!H',data,p+2)[0];p+=4;tags+=1
    r={'kind':'other_ethertype','ether_type':str(etype),'vlans':tags}
    if etype==0x0806:
        return {**r,'kind':'arp','arp_complete':len(data)>=p+8 and len(data)>=p+8+2*data[p+4]+2*data[p+5],
                'arp_opcode':struct.unpack_from('!H',data,p+6)[0] if len(data)>=p+8 else None}
    if etype==0x0800:
        if len(data)<p+20:return {**r,'kind':'short_ipv4'}
        ihl=(data[p]&15)*4;total=struct.unpack_from('!H',data,p+2)[0]
        if data[p]>>4!=4 or ihl<20 or total<ihl or p+total>wire:return {**r,'kind':'bad_ipv4_length'}
        if len(data)<p+ihl:return {**r,'kind':'short_ipv4_options'}
        frag=struct.unpack_from('!H',data,p+6)[0]
        values=struct.unpack('!'+str(ihl//2)+'H',data[p:p+ihl]);summed=sum(values);summed=(summed&65535)+(summed>>16);summed=(summed&65535)+(summed>>16)
        r.update(kind='ipv4',version=4,src=data[p+12:p+16],dst=data[p+16:p+20],ttl=data[p+8],ip_bytes=total,ip_checksum_valid=(summed==65535),ip_options=(ihl>20),fragmented=bool(frag&0x3fff),noninitial_fragment=bool(frag&0x1fff),protocol=data[p+9])
        proto=data[p+9];at=p+ihl;end=p+total
        if frag&0x1fff:return r
    elif etype==0x86dd:
        if len(data)<p+40:return {**r,'kind':'short_ipv6'}
        total=40+struct.unpack_from('!H',data,p+4)[0]
        if data[p]>>4!=6 or p+total>wire:return {**r,'kind':'bad_ipv6_length'}
        r.update(kind='ipv6',version=6,src=data[p+8:p+24],dst=data[p+24:p+40],ttl=data[p+7],ip_bytes=total,fragmented=False,noninitial_fragment=False,protocol=data[p+6])
        proto=data[p+6];at=p+40;end=p+total;extensions=0
        while proto in (0,43,60,51,44):
            extensions+=1
            if extensions>8:return {**r,'transport_status':'extension_depth_limit'}
            if at+2>len(data) or at+2>end:return {**r,'transport_status':'short_ipv6_extension'}
            if proto==44:
                if at+8>len(data) or at+8>end:return {**r,'transport_status':'short_ipv6_fragment'}
                frag=struct.unpack_from('!H',data,at+2)[0];r['fragmented']=True;r['noninitial_fragment']=bool(frag&0xfff8);size=8
            else:size=(data[at+1]+(2 if proto==51 else 1))*(4 if proto==51 else 8)
            if at+size>len(data) or at+size>end:return {**r,'transport_status':'short_ipv6_extension'}
            proto=data[at];at+=size
            if r['noninitial_fragment']:return r
        r['terminal_protocol']=proto
    else:return r
    if proto==6:
        if at+20>len(data) or at+20>end:return {**r,'transport_status':'short_tcp'}
        length=(data[at+12]>>4)*4
        if length<20 or at+length>end:return {**r,'transport_status':'bad_tcp_length'}
        if at+length>len(data):return {**r,'transport_status':'short_tcp_options'}
        sport,dport,seq,ack=struct.unpack_from('!HHII',data,at)
        r.update(transport_status='tcp_complete',sport=sport,dport=dport,seq=seq,ack=ack,flags=data[at+13],tcp_options=length>20,transport_payload_bytes=end-at-length,payload_fully_captured=len(data)>=end)
    elif proto==17:
        if at+8>len(data) or at+8>end:return {**r,'transport_status':'short_udp'}
        sport,dport,length=struct.unpack_from('!HHH',data,at)
        if length<8 or (not r['fragmented'] and length!=end-at):return {**r,'transport_status':'bad_udp_length'}
        r.update(transport_status='udp_complete',sport=sport,dport=dport,transport_payload_bytes=length-8,payload_fully_captured=len(data)>=end)
    elif proto in (1,58):r.update(transport_status='icmp_header' if at+4<=len(data) and at+4<=end else 'short_icmp')
    else:r['transport_status']='other_protocol'
    return r


def pseudonym(value):return hashlib.sha256(b'sentinel-kitsune-qc:'+value).hexdigest()[:16]


def audit(path,labels,independent=None):
    begin=time.monotonic();reader=Pcapng(path);digest=hashlib.sha256();counts=[Counter(),Counter()];sources=[Counter(),Counter()];destinations=[set(),set()];identities_overflow=[Counter(),Counter()]
    ttl=[Counter(),Counter()];ports=[Counter(),Counter()];seconds={};frame_labels={};dups=Counter();label_counts=Counter();min_t=None;max_t=None;prev=None;regress=0;equal=0;max_regress=0;max_lag=0;max_gap=0;lag_bins=Counter();transitions=[];previous_label=None;anchors=[];packet_count=0;first_ts=None;last_ts=None
    with Path(labels).open(encoding='utf-8-sig',newline='') as lab:
        for idx,(ts,cap,wire,data,link,iface,offset) in enumerate(reader):
            if idx==MAX_PACKETS or time.monotonic()-begin>120:raise ValueError('QC packet/time budget exceeded')
            line=lab.readline()
            if not line:raise ValueError('fewer labels than packets')
            text=line.strip()
            if text not in ('0','1'):raise ValueError('nonbinary/header label at packet '+str(idx))
            y=int(text);c=counts[y];label_counts[text]+=1;packet_count+=1
            if previous_label!=y:
                transitions.append({'zero_based_packet_index':idx,'label':y,'timestamp_ns':ts,'utc':datetime.fromtimestamp(ts/1e9,timezone.utc).isoformat()});previous_label=y
            if idx in (0,121619,121620,121621,121622):anchors.append({'zero_based_packet_index':idx,'label':y,'timestamp_ns':ts,'caplen':cap,'wirelen':wire})
            digest.update(struct.pack('<qIII',ts,cap,wire,link));digest.update(data)
            c['packets']+=1;c['capture_truncated']+=cap<wire;c['captured_bytes']+=cap;c['original_frame_bytes']+=wire;c['caplen_gt_200']+=cap>200;c['caplen_eq_200']+=cap==200
            c['truncated_not_at_200']+=(cap<wire and cap!=200)
            c['timestamp_submicrosecond_nonzero']+=ts%1000!=0
            if first_ts is None:first_ts=ts
            last_ts=ts
            if prev is not None:
                if ts<prev:regress+=1;c['timestamp_regressions']+=1;max_regress=max(max_regress,prev-ts)
                equal+=ts==prev;max_gap=max(max_gap,ts-prev)
            prev=ts
            lag=max(0,(max_t or ts)-ts);max_lag=max(max_lag,lag)
            for threshold in (1000000,10000000,100000000,1000000000):lag_bins[str(threshold)]+=lag>threshold
            min_t=ts if min_t is None else min(min_t,ts);max_t=ts if max_t is None else max(max_t,ts)
            s=seconds.setdefault(ts//1000000000,[0,0]);s[y]+=1
            r=parse_header(data,wire,link);c['kind_'+r['kind']]+=1
            if r['kind']=='arp':
                c['arp_complete']+=r['arp_complete']
                c['arp_opcode_'+str(r['arp_opcode'])]+=1
            if 'protocol' in r:c['ip_protocol_'+str(r.get('terminal_protocol',r['protocol']))]+=1
            if 'version' in r:c['ipv'+str(r['version'])+'_terminal_'+str(r.get('terminal_protocol',r['protocol']))]+=1
            if 'transport_status' in r:c[r['transport_status']]+=1
            if 'src' in r:
                src=pseudonym(r['src']);dst=pseudonym(r['dst'])
                if src in sources[y] or len(sources[y])<MAX_IDENTITIES:sources[y][src]+=1
                else:identities_overflow[y]['source_counter_new_key_rejections']+=1
                if dst in destinations[y] or len(destinations[y])<MAX_IDENTITIES:destinations[y].add(dst)
                else:identities_overflow[y]['destination_new_key_rejections']+=1
                ttl[y][str(r['ttl'])]+=1
                c['fragmented']+=r['fragmented'];c['noninitial_fragment']+=r['noninitial_fragment'];c['ipv4_options']+=r.get('ip_options',False)
                if r.get('version')==4:c['invalid_ipv4_header_checksum']+=not r['ip_checksum_valid']
            if r.get('transport_status') in ('tcp_complete','udp_complete'):
                ports[y]['dport_'+str(r['dport'])]+=1;c['payload_fully_captured']+=r['payload_fully_captured'];c['payload_truncated']+=not r['payload_fully_captured']
            if 'flags' in r:
                fl=r['flags'];c['tcp_syn_no_ack']+=(fl&0x12)==2;c['tcp_synack']+=(fl&0x12)==0x12;c['tcp_rst']+=bool(fl&4);c['tcp_ack']+=bool(fl&16);c['tcp_fin']+=bool(fl&1);c['tcp_options']+=r['tcp_options']
            # Exact retained-frame equality != duplicated packets. Hash excludes timestamp.
            h=hashlib.sha256(struct.pack('<I',wire)+data).digest()
            if h not in frame_labels:
                if len(frame_labels)<MAX_PACKETS:frame_labels[h]=y
                else:raise ValueError('frame hash bound exceeded')
            else:
                dups['repeated_retained_frames']+=1
                if frame_labels[h]!=y:dups['cross_label_repeated_frame_observations']+=1
        if lab.read(1):raise ValueError('more labels than packets')
    n=packet_count;class_records=[]
    for y in (0,1):
        class_records.append({'label':y,'counters':dict(sorted(counts[y].items())),'top_source_pseudonyms':sources[y].most_common(8),'source_keys_recorded':len(sources[y]),'destination_keys_recorded':len(destinations[y]),'identity_bound':MAX_IDENTITIES,'identity_overflow':dict(identities_overflow[y]),'ttl_counts':dict(ttl[y]),'top_destination_ports':ports[y].most_common(12)})
    if not n:raise ValueError('empty packet recording')
    result={'schema':'sentinel.kitsune-packet-qc.v1','packets':n,'label_counts':dict(label_counts),'labels_exactly_one_per_original_packet':True,'structural_order_sha256':digest.hexdigest(),'canonical_order_digest_format':'per packet signed LE64 timestamp_ns +LE32 caplen +LE32 original frame len +LE32 linktype +retained bytes,without section/interface blocks','sections':reader.section_count,'blocks':dict(reader.blocks),'interfaces':reader.interfaces,'capture_statistics':reader.stats,'unrecognized_blocks':dict(reader.unsupported_blocks),'writer_metadata':reader.comments,'first_timestamp_ns':first_ts,'last_timestamp_ns':last_ts,'minimum_timestamp_ns':min_t,'maximum_timestamp_ns':max_t,'span_seconds':(max_t-min_t)/1e9,'timestamp_regressions':regress,'equal_adjacent_timestamps':equal,'maximum_adjacent_regression_ns':max_regress,'maximum_running_highwater_lateness_ns':max_lag,'highwater_lateness_exceedance_counts':dict(lag_bins),'maximum_adjacent_forward_gap_ns':max_gap,'label_transitions':transitions,'boundary_packet_anchors':anchors,'one_second_bins':{'observed':len(seconds),'normal_only':sum(a>0 and b==0 for a,b in seconds.values()),'malicious_only':sum(b>0 and a==0 for a,b in seconds.values()),'mixed':sum(a>0 and b>0 for a,b in seconds.values())},'class_diagnostics':class_records,'retained_frame_equality_diagnostics':dict(dups),'source_identity_overlap_recorded':len(set(sources[0])&set(sources[1])),'not_a_feature_engine':True,'no_model_or_feature_vector_export':True,'semantic_packet_ground_truth_independently_verified':False}
    if independent:
        other_n,other_digest=digest_stream(classic(independent));result['independent_libpcap_export']={'packets':other_n,'structural_order_sha256':other_digest,'exact_normalized_packet_stream_match':other_n==n and other_digest==digest.hexdigest()}
        if not result['independent_libpcap_export']['exact_normalized_packet_stream_match']:raise ValueError('independent stream mismatch')
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pcap',type=Path,required=True);p.add_argument('--labels',type=Path,required=True);p.add_argument('--independent-pcap',type=Path);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.resolve() in {x.resolve() for x in (a.pcap,a.labels,a.independent_pcap) if x is not None}:
        raise ValueError('output must not overwrite an input')
    import resource
    resource.setrlimit(resource.RLIMIT_CPU,(150,155));resource.setrlimit(resource.RLIMIT_AS,(768*1024**2,768*1024**2))
    if a.pcap.stat().st_size>128*1024**2 or a.labels.stat().st_size>3*1024**2:raise ValueError('input byte budget exceeded')
    if a.independent_pcap and a.independent_pcap.stat().st_size>128*1024**2:raise ValueError('independent input byte budget exceeded')
    r=audit(a.pcap,a.labels,a.independent_pcap);a.output.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n');print(json.dumps({'packets':r['packets'],'label_counts':r['label_counts'],'order_match':r.get('independent_libpcap_export'),'timestamp_regressions':r['timestamp_regressions'],'max_lateness_ms':r['maximum_running_highwater_lateness_ns']/1e6,'class_diagnostics':r['class_diagnostics']}))


if __name__=='__main__':main()
