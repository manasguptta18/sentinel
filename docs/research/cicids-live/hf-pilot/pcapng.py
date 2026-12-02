"""Independent bounded research decoder,not the production SENTINEL engine."""
import struct,collections,ipaddress,datetime

def valid_block(b,p):
 if p+32>len(b):return False
 typ,n=struct.unpack_from('<II',b,p)
 if typ!=6 or n<32 or n%4 or n>300000 or p+n>len(b):return False
 interface,hi,lo,cap,wire=struct.unpack_from('<5I',b,p+8)
 return interface==0 and 1499000000<((hi<<32)+lo)/1e6<1500000000 and 14<=cap<=wire<=262144 and 28+((cap+3)//4)*4+4<=n and struct.unpack_from('<I',b,p+n-4)[0]==n

def records(b,base=0):
 p=0
 if base:
  # Resume only after three structurally valid chained EPBs,not a lone signature.
  for candidate in range((-base)%4,len(b)-100,4):
   q=candidate
   for _ in range(3):
    if not valid_block(b,q):break
    q+=struct.unpack_from('<I',b,q+4)[0]
   else:p=candidate;break
  else:raise ValueError('No validated block boundary')
 else:assert b[:12]==b'\x0a\x0d\x0d\x0aH\x00\x00\x00M<+\x1a'
 while p+12<=len(b):
  typ,n=struct.unpack_from('<II',b,p)
  if n<12 or n%4:raise ValueError('Bad block length')
  if p+n>len(b):return
  if struct.unpack_from('<I',b,p+n-4)[0]!=n:raise ValueError('Trailer mismatch')
  if typ==6:
   if not valid_block(b,p):raise ValueError('Invalid EPB')
   interface,hi,lo,cap,wire=struct.unpack_from('<5I',b,p+8)
   yield {'offset':base+p,'timestamp_us':(hi<<32)+lo,'caplen':cap,'wirelen':wire,'frame':b[p+28:p+28+cap]}
  elif typ not in [1,0x0a0d0d0a]:raise ValueError('Uninspected block type')
  p+=n

def decode(r):
 b=r['frame'];etype=int.from_bytes(b[12:14],'big');ip=14
 for _ in range(2):
  if etype not in (0x8100,0x88a8):break
  if len(b)<ip+4:raise ValueError('truncated_vlan')
  etype=int.from_bytes(b[ip+2:ip+4],'big');ip+=4
 if etype!=0x800:raise ValueError('excluded_ether_'+hex(etype))
 if len(b)<ip+20:raise ValueError('truncated_ip')
 h=(b[ip]&15)*4;total=int.from_bytes(b[ip+2:ip+4],'big');proto=b[ip+9]
 if b[ip]>>4!=4 or h<20 or total<h or ip+total>r['wirelen'] or ip+h>len(b):raise ValueError('bad_ip_length')
 if int.from_bytes(b[ip+6:ip+8],'big')&0x3fff:raise ValueError('fragment')
 tr=ip+h;src=b[ip+12:ip+16];dst=b[ip+16:ip+20];flags=0
 if proto==6:
  if tr+20>len(b):raise ValueError('truncated_tcp')
  th=(b[tr+12]>>4)*4
  if th<20 or tr+th>ip+total or tr+th>len(b):raise ValueError('bad_tcp_length')
  flags=b[tr+13]
 elif proto==17:
  th=8
  if tr+th>len(b) or int.from_bytes(b[tr+4:tr+6],'big')!=total-h:raise ValueError('bad_udp_length')
 else:raise ValueError('excluded_transport_'+str(proto))
 sport,dport=struct.unpack_from('!HH',b,tr);payload=total-h-th
 return {'time':r['timestamp_us'],'offset':r['offset'],'source':(str(ipaddress.IPv4Address(src)),sport),'dest':(str(ipaddress.IPv4Address(dst)),dport),'proto':proto,'payload':payload,'ip_bytes':total,'frame_bytes':r['wirelen'],'flags':flags,'truncated':r['caplen']<r['wirelen'],'header_bytes':th}

def key(p):return (p['proto'],tuple(sorted((p['source'],p['dest']))))
def build(b,base=0):
 flowmap={};closed=[];diag=collections.Counter();first=None;last=None
 for r in records(b,base):
  diag['records']+=1;diag['capture_truncated']+=r['caplen']<r['wirelen'];last=r['timestamp_us'];first=last if first is None else first
  try:p=decode(r)
  except ValueError as e:diag[str(e)]+=1;continue
  diag['decoded']+=1;k=key(p);flow=flowmap.get(k)
  if flow and p['time']-flow[0]['time']>120000000:diag['active_timeout']+=1;diag['active_timeout_packets']+=len(flow);flowmap.pop(k);flow=None
  if flow is None:flowmap[k]=[p]
  else:
   flow.append(p)
   if p['flags']&1:closed.append(flow);flowmap.pop(k);diag['first_fin_closed']+=1;diag['closed_packets']+=len(flow)
 return closed,{'counters':dict(diag),'first_us':first,'last_us':last,'open_flows_excluded':len(flowmap),'open_packets_excluded':sum(map(len,flowmap.values()))}
if __name__=='__main__':
 from pathlib import Path
 import json
 from ranges import ROOT
 b=(ROOT/'tuesday-first-4m.bin').read_bytes();flows,diag=build(b);print(json.dumps(diag));print('SYNstartedclosed',sum(bool(f[0]['flags']&2 and not f[0]['flags']&16) for f in flows));print(flows[0][:2])
