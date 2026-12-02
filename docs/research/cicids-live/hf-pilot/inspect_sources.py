from pathlib import Path
import struct,json,datetime
from ranges import ROOT,fetch
b=(ROOT/'labels-zip-tail.bin').read_bytes();e=b.rfind(b'PK\x05\x06');fields=struct.unpack_from('<4s4H2LH',b,e);off=fields[6];size=fields[5];base=283876488-len(b);data=b[off-base:off-base+size];p=0;members=[]
while p<len(data):
 assert data[p:p+4]==b'PK\x01\x02';f=struct.unpack_from('<4s6H3L5H2L',data,p);n,x,c=f[10:13];name=data[p+46:p+46+n].decode();members.append({'name':name,'method':f[4],'crc32':f[7],'compressed_size':f[8],'uncompressed_size':f[9],'offset':f[-1]});p+=46+n+x+c
(ROOT/'zip-members.json').write_text(json.dumps(members,indent=2)+'\n');print(json.dumps(members,indent=2))
b=(ROOT/'tuesday-first-4m.bin').read_bytes();p=0;types={};interfaces=[];first=[];last=None
while p+12<=len(b):
 typ,length=struct.unpack_from('<II',b,p)
 if length<12 or length%4 or p+length>len(b):break
 assert struct.unpack_from('<I',b,p+length-4)[0]==length
 types[typ]=types.get(typ,0)+1
 if typ==1:
  link,res,snap=struct.unpack_from('<HHI',b,p+8);options=b[p+16:p+length-4];interfaces.append({'link':link,'snaplen':snap,'options_hex':options.hex()})
 if typ==6:
  interface,hi,lo,cap,wire=struct.unpack_from('<5I',b,p+8);ts=((hi<<32)+lo)/1e6;last={'offset':p,'timestamp':ts,'utc':datetime.datetime.fromtimestamp(ts,datetime.timezone.utc).isoformat(),'caplen':cap,'wirelen':wire}
  if len(first)<2:first.append(last)
 p+=length
info={'types':types,'interfaces':interfaces,'first':first,'last':last,'complete_bytes':p,'partial_bytes':len(b)-p};(ROOT/'first-prefix-info.json').write_text(json.dumps(info,indent=2)+'\n');print(json.dumps(info,indent=2))
