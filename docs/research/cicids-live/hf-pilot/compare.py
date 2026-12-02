import csv,json,datetime,statistics,collections,hashlib,math,decimal
from pathlib import Path
from pcapng import build,key
from ranges import ROOT
def lookup(flows,tag):
 keys={key(f[0]) for f in flows};found=collections.defaultdict(list);counts=collections.Counter();widthbad=0
 with (ROOT/'Tuesday-labels.csv').open(encoding='utf-8',newline='') as stream:
  head=[x.strip() for x in next(csv.reader([stream.readline()]))]
  for ordinal,line in enumerate(stream,1):
   vals=next(csv.reader([line]))
   if len(vals)!=len(head):widthbad+=1;continue
   row=dict(zip(head,vals));counts[row['Label']]+=1
   k=(int(row['Protocol']),tuple(sorted(((row['Source IP'],int(row['Source Port'])),(row['Destination IP'],int(row['Destination Port']))))))
   if k in keys:found[k].append({'ordinal':ordinal,'sha256':hashlib.sha256(line.encode()).hexdigest(),'row':row})
 print(tag,'CSV rows',sum(counts.values()),'labels',dict(counts),'widthbad',widthbad,flush=True)
 return found,{'rows':sum(counts.values()),'labels':dict(counts),'widthbad':widthbad,'header':head}
def numbers(f,row):
 src=(row['Source IP'],int(row['Source Port']));forward=[p for p in f if p['source']==src];back=[p for p in f if p['source']!=src];lens=[p['payload'] for p in f];gaps=[f[i]['time']-f[i-1]['time'] for i in range(1,len(f))];N=len(f);S=sum(lens);D=f[-1]['time']-f[0]['time'];sd=lambda a:statistics.stdev(a) if len(a)>1 else 0
 v={'Flow Duration':D,'Total Fwd Packets':len(forward),'Total Backward Packets':len(back),'Total Length of Fwd Packets':sum(p['payload'] for p in forward),'Total Length of Bwd Packets':sum(p['payload'] for p in back),'Min Packet Length':min(lens),'Max Packet Length':max(lens),'Flow IAT Mean':statistics.mean(gaps),'Flow IAT Min':min(gaps),'Flow IAT Max':max(gaps),'Flow IAT Std':sd(gaps),'Flow Bytes/s':S*1e6/D if D else None,'Flow Packets/s':N*1e6/D if D else None}
 for name,packets in [('Fwd',forward),('Bwd',back)]:
  sizes=[p['payload'] for p in packets];gs=[packets[i]['time']-packets[i-1]['time'] for i in range(1,len(packets))]
  v.update({name+' Packet Length Min':min(sizes) if sizes else 0,name+' Packet Length Max':max(sizes) if sizes else 0,name+' Packet Length Mean':statistics.mean(sizes) if sizes else 0,name+' Packet Length Std':sd(sizes),name+' Header Length':sum(p['header_bytes'] for p in packets)})
 extra=lens+[lens[0]]
 v.update({'Packet Length Mean':statistics.mean(extra),'Average Packet Size':sum(extra)/N,'Packet Length Std':sd(extra),'Packet Length Variance':statistics.variance(extra)})
 # Compare published legacycolumns against both mathematicallydifferentflag interpretations.
 flags={name:{'all_packets':sum(bool(p['flags']&bit) for p in f),'first_packet':int(bool(f[0]['flags']&bit)),'published':float(row[name+' Flag Count'])} for name,bit in [('FIN',1),('SYN',2),('RST',4),('PSH',8),('ACK',16),('URG',32)]}
 return v,flags,{'N':N,'payload_total':S,'payload_mean':S/N,'payload_min':min(lens),'payload_max':max(lens),'IP_total':sum(p['ip_bytes'] for p in f),'frame_total':sum(p['frame_bytes'] for p in f),'first_us':f[0]['time'],'last_us':f[-1]['time'],'direction_counts':[len(forward),len(back)]}
def compare(b,base,tag):
 allflows,diag=build(b,base);eligible=[f for f in allflows if f[0]['flags']&2 and not f[0]['flags']&16 and f[0]['time']>=diag['first_us']+1000000 and f[-1]['time']<=diag['last_us']-1000000];found,table=lookup(eligible,tag);out=[];rejected=[]
 for f in eligible:
  candidates=[]
  for witness in found[key(f[0])]:
   row=witness['row']
   if (row['Source IP'],int(row['Source Port']))!=f[0]['source']:continue
   dt=datetime.datetime.strptime(row['Timestamp'],'%d/%m/%Y %H:%M').replace(tzinfo=datetime.timezone.utc)
   # Original localtime minute precision:3h offset tested below,not packetcounter matching.
   sec=int(dt.timestamp())+10800
   if sec*1000000<=f[0]['time']<(sec+60)*1000000:candidates.append(witness)
  if len(candidates)!=1:rejected.append({'source_offset':f[0]['offset'],'reason':'no_or_ambiguous_tuple_minute_match','candidates':len(candidates)});continue
  w=candidates[0];v,flags,summary=numbers(f,w['row']);comparisons={}
  for name,calc in v.items():
   token=w['row'][name];pub=float(token);ok=calc is not None and math.isfinite(pub) and math.isclose(calc,pub,rel_tol=1e-6,abs_tol=1e-7);quantum=float(decimal.Decimal(token).as_tuple().exponent);unit=10.0**quantum
   allowance=max(unit/2,abs(calc or 0)*1e-12,1e-7)
   printed_compatible=calc is not None and math.isfinite(pub) and abs(calc-pub)<=allowance
   comparisons[name]={'calculated':calc,'published':pub if math.isfinite(pub) else str(pub),'published_token':token,'matches':ok,'printed_precision_allowance':allowance,'printed_precision_compatible':printed_compatible}
  out.append({'label':w['row']['Label'],'csv_ordinal':w['ordinal'],'csv_row_sha256':w['sha256'],'tuple':{'source':w['row']['Source IP'],'sport':w['row']['Source Port'],'destination':w['row']['Destination IP'],'dport':w['row']['Destination Port'],'protocol':w['row']['Protocol']},'csv_timestamp':w['row']['Timestamp'],'packet_offsets':[p['offset'] for p in f],'summary':summary,'comparisons':comparisons,'flags':flags})
 aggregates={name:{'compared':len(out),'matches':sum(x['comparisons'][name]['matches'] for x in out),'printed_precision_compatible':sum(x['comparisons'][name]['printed_precision_compatible'] for x in out)} for name in out[0]['comparisons']} if out else {}
 result={'tag':tag,'source_range_start':base,'source_range_bytes':len(b),'diagnostics':diag,'first_fin_flows':len(allflows),'eligible_syn_started_interior':len(eligible),'unique_tuple_time_joined':len(out),'join_rejections':rejected,'label_counts':dict(collections.Counter(x['label'] for x in out)),'aggregate_features':aggregates,'flows':out,'table':table,'timestamp_offset_seconds':10800,'timestamp_precision':'one minute','float_tolerance':{'relative':1e-6,'absolute':1e-7}}
 (ROOT/(tag+'-comparison.json')).write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ['flows','table','join_rejections']},indent=2));return result
if __name__=='__main__':compare((ROOT/'tuesday-first-4m.bin').read_bytes(),0,'benign-prefix')
