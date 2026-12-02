import json,hashlib,struct,collections,statistics,tarfile,csv,io
from pathlib import Path
from pcapng import records,decode,key
ROOT=Path('/workspace/work/hf-cic-parity')
specs=[('benign-oriented','tuesday-first-4m.bin',0),('ftp-labelled','tuesday-labelled-ftp-8m.bin',json.loads((ROOT/'ftp-target-location.json').read_text())['sample_start']),('ftp-midpoint','tuesday-ftp-midpoint-16m.bin',json.loads((ROOT/'ftp-midpoint-location.json').read_text())['sample_start'])]
allw=[];aggregate={};checks=collections.Counter();diagnostics=[];artifacts=[];packet_meta=[]
headers=(ROOT/'tuesday-first-4m.bin').read_bytes()[:92]
for tag,filename,base in specs:
 b=(ROOT/filename).read_bytes();j=json.loads((ROOT/(tag+'-comparison.json')).read_text());rr={x['offset']:x for x in records(b,base)};diag=j['diagnostics'];diagnostics.append({'tag':tag,**diag,'first_fin_flows':j['first_fin_flows'],'eligible':j['eligible_syn_started_interior'],'unique_joined':j['unique_tuple_time_joined'],'join_rejections':j['join_rejections']})
 decoded={o:decode(r) for o,r in rr.items() if any(o in f['packet_offsets'] for f in j['flows'])}
 for flow in j['flows']:
  offsets=flow['packet_offsets'];ps=[decoded[o] for o in offsets];src=ps[0]['source'];dst=ps[0]['dest']
  def tcpseq(o):
   frame=rr[o]['frame'];at=14
   while int.from_bytes(frame[at-2:at],'big') in (0x8100,0x88a8):at+=4
   at+=(frame[at]&15)*4
   return struct.unpack_from('!II',frame,at+4)
  seq=tcpseq(offsets[0])[0];synacks=[p for p in ps if p['source']==dst and p['flags']&0x12==0x12 and tcpseq(p['offset'])[1]==(seq+1)&0xffffffff]
  handshake=any(any(p['source']==src and p['flags']&0x10 and not p['flags']&2 and tcpseq(p['offset'])[1]==(tcpseq(s['offset'])[0]+1)&0xffffffff for p in ps) for s in synacks)
  assert handshake and ps[-1]['flags']&1 and not any(p['flags']&1 for p in ps[:-1]);assert all(ps[i]['time']>=ps[i-1]['time'] for i in range(1,len(ps)));assert all(not p['truncated'] for p in ps)
  counts_ok=all(flow['comparisons'][name]['matches'] for name in ['Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets','Min Packet Length','Max Packet Length']);assert counts_ok
  checks['verified_three_way_handshake']+=1;checks['legacy_first_fin_complete']+=1;checks['nondecreasing_times']+=1;checks['full_captured_records']+=len(ps)
  # Exact repeated source frame bytes at very short intervals are recorded,notremoved.
  repeats=0;prev={}
  for p in ps:
   h=hashlib.sha256(rr[p['offset']]['frame']).hexdigest()
   if h in prev and 0<=p['time']-prev[h]<=100:repeats+=1
   prev[h]=p['time']
  checks['identical_frame_recurrences_within_100us']+=repeats
  for name,value in flow['comparisons'].items():
   a=aggregate.setdefault(name,{'compared':0,'strict_matches':0,'serialization_compatible':0});a['compared']+=1;a['strict_matches']+=value['matches'];a['serialization_compatible']+=value['printed_precision_compatible']
  nf,nb=flow['summary']['direction_counts'];N=flow['summary']['N'];D=flow['comparisons']['Flow Duration']['calculated']/1e6;S=flow['summary']['payload_total']
  candidate={'duration_s':D,'packets':N,'payload_bytes':S,'payload_min':flow['summary']['payload_min'],'payload_max':flow['summary']['payload_max'],'payload_mean':S/N,'mean_gap_s':D/(N-1),'minority_packet_fraction':min(nf,nb)/N,'payload_bytes_per_s':S/D,'packets_per_s':N/D}
  witness={'tag':tag,'label':flow['label'],'csv_ordinal':flow['csv_ordinal'],'csv_row_sha256':flow['csv_row_sha256'],'tuple':flow['tuple'],'timestamp_text':flow['csv_timestamp'],'original_packet_offsets':offsets,'summary':flow['summary'],'candidate_features_from_packets':candidate,'all_first_syn_flags':flow['flags'],'near_identical_recurrences':repeats};allw.append(witness)
  packet_meta.append({'csv_ordinal':flow['csv_ordinal'],'tag':tag,'packets':[{**p,'source':list(p['source']),'dest':list(p['dest'])} for p in ps]})
  if flow['label'] not in [x['label'] for x in artifacts]:
   name='verified-'+('ftp' if flow['label']!='BENIGN' else 'benign')+'.pcapng';data=headers
   spans=[]
   for o in offsets:
    rel=o-base;n=struct.unpack_from('<I',b,rel+4)[0];raw=b[rel:rel+n];data+=raw;spans.append({'absolute_offset':o,'block_bytes':n,'sha256':hashlib.sha256(raw).hexdigest()})
   (ROOT/name).write_bytes(data);artifacts.append({'label':flow['label'],'file':name,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data),'csv_ordinal':flow['csv_ordinal'],'source_epbs':spans})
result={'schema':'sentinel.hf-cicids-pilot.v1','matched_segments':len(allw),'label_counts':dict(collections.Counter(x['label'] for x in allw)),'timestamp_offset_seconds':10800,'timestamp_precision_seconds':60,'join_uses_no_candidate_feature_values':True,'source_diagnostics':diagnostics,'structural_completeness_checks':dict(checks),'feature_comparisons':aggregate,'witnesses':allw,'extracted_sample_artifacts':artifacts,'scope':'IPv4 TCP initial-SYN through first-FIN legacy segments only;not fullTCPsessions or alltraffic'}
(ROOT/'pilot-results.json').write_text(json.dumps(result,indent=2)+'\n');(ROOT/'packet-projections.json').write_text(json.dumps(packet_meta,indent=2)+'\n')
# Save just the two paired raw labelled source rows for the downloadable sample,not thefulltable.
ordinals={x['csv_ordinal'] for x in artifacts};selected=[]
with (ROOT/'Tuesday-labels.csv').open('rb') as f:
 header=f.readline()
 for i,line in enumerate(f,1):
  if i in ordinals:selected.append((i,line))
(ROOT/'sample-labelled-rows.csv').write_bytes(header+b''.join(x[1] for x in selected));(ROOT/'sample-manifest.json').write_text(json.dumps({'source_repo':'bencorn/CICIDS2017','source_revision':'811c007f08d693a8a8b4226c197c138391806ce6','parent_pcap_lfs_sha256':'080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57','label_member_sha256':'ae9c88e10c41a8eb1ff454ae98bc513454925097d0b0b57180f94e79de445815','csv_row_order':[x[0] for x in selected],'artifacts':artifacts,'note':'Filtered complete CIC legacyfirstFINsegments;EPBs byte-identical and original timestamps retained. Doesnotinclude remainder ofTCPsession.'},indent=2)+'\n')
print('Matched',len(allw),result['label_counts'],'packet_records',checks['full_captured_records'],'shortidenticalrecurrences',checks['identical_frame_recurrences_within_100us']);print('Artifacts',[(x['file'],x['bytes']) for x in artifacts])
