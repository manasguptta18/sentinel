import csv,gzip,json,sys,hashlib,struct,datetime,argparse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'hf-pilot'))
from pcapng import records,decode,key,build
parser=argparse.ArgumentParser();parser.add_argument('--cache',type=Path,required=True);parser.add_argument('--table-cache',type=Path,required=True);args=parser.parse_args()
from context import load_context
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'cohort'))
from admission import legacy_segments
root=args.cache;data,meta=load_context(root)
wanted=(6,(('172.16.0.1',59892),('192.168.10.50',80)))
packets=[];count=0;first=None;last=None;bad=0
for r in records(data,meta['start']):
 count+=1;t=r['timestamp_us'];first=t if first is None else first;last=t
 try:p=decode(r)
 except ValueError:bad+=1;continue
 if key(p)!=wanted:continue
 b=r['frame'];th=14+(b[14]&15)*4
 p['seq'],p['ack']=struct.unpack_from('!II',b,th+4);p['window']=int.from_bytes(b[th+14:th+16],'big')
 p['frame_sha256']=hashlib.sha256(b).hexdigest()
 p['utc']=datetime.datetime.fromtimestamp(t/1e6,datetime.timezone.utc).isoformat()
 packets.append(p)
print('context',count,first,last,'target',len(packets),flush=True)
segments=[dict(reason=reason,packets=flow) for reason,flow in legacy_segments(packets)]
for s in segments:
 f=s['packets'];origin=f[0]['source'];nf=sum(p['source']==origin for p in f);nb=len(f)-nf
 s['summary']=dict(start_us=f[0]['time'],end_us=f[-1]['time'],utc=f[0]['utc'],duration_us=f[-1]['time']-f[0]['time'],fwd=nf,bwd=nb,fwd_bytes=sum(p['payload'] for p in f if p['source']==origin),bwd_bytes=sum(p['payload'] for p in f if p['source']!=origin),max_payload=max(p['payload'] for p in f),first_flags=f[0]['flags'],first_window=f[0]['window'],initial_syn_packets=sum(p['flags']&0x12==2 for p in f))
 print(s['reason'],s['summary'],flush=True)
rows=[]
with (args.table_cache/'Wednesday.csv').open(encoding='cp1252') as fp:
 r=csv.DictReader(fp);r.fieldnames=[x.strip() for x in r.fieldnames]
 for i,x in enumerate(r,1):
  if (x['Source IP'],x['Source Port'],x['Destination IP'],x['Destination Port'])==('172.16.0.1','59892','192.168.10.50','80'):
   rows.append(dict(ordinal=i,values={k:x[k] for k in ('Timestamp','Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets','Max Packet Length','Init_Win_bytes_forward','Label')}))
result=dict(records=count,first_us=first,last_us=last,nondecoded=bad,tuple=wanted,segments=segments,annotations=rows)
(root/'investigation.json').write_text(json.dumps(result,indent=2)+'\n')
