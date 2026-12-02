"""Pinned bounded source ranges;no full-dataset fallback."""
import urllib.request,hashlib,json,time,os
from pathlib import Path
ROOT=Path(os.environ.get('SENTINEL_CIC_PILOT_DIR','/workspace/work/hf-cic-parity'));ROOT.mkdir(parents=True,exist_ok=True);LIMIT=128*1024*1024
REPOS={'bencorn':('bencorn/CICIDS2017','811c007f08d693a8a8b4226c197c138391806ce6'),'bvsam':('bvsam/cic-ids-2017','70bac6246d99cf046186a02e1cce6883e2ffe7ea')}
def fetch(repo,path,start,size,name):
 target=ROOT/name
 ledger=json.loads((ROOT/'ranges.json').read_text()) if (ROOT/'ranges.json').exists() else []
 if target.exists():
  expected=next((x for x in ledger if x['cache_file']==name and x['range_start']==start and x['bytes_read']==size and x['repo']==REPOS[repo][0] and x['path']==path),None)
  data=target.read_bytes()
  if not expected or len(data)!=size or hashlib.sha256(data).hexdigest()!=expected['sha256']:raise RuntimeError('Cached range identity/hash mismatch')
  return data
 if sum(x['bytes_read'] for x in ledger)+size>LIMIT:raise RuntimeError('128MiB pilot transfer budget reached')
 rid,rev=REPOS[repo];url=f'https://huggingface.co/datasets/{rid}/resolve/{rev}/{path}';last=start+size-1
 req=urllib.request.Request(url,headers={'Range':f'bytes={start}-{last}','User-Agent':'SENTINEL bounded packet CSV verification'})
 begun=time.monotonic()
 with urllib.request.urlopen(req,timeout=20) as response:
  cr=response.headers.get('Content-Range','')
  if response.status!=206 or not cr.startswith(f'bytes {start}-{last}/'):raise RuntimeError(f'Range not honored:{response.status} {cr}')
  data=response.read(size)
  if len(data)!=size:raise RuntimeError('Short range')
 receipt={'repo':rid,'revision':rev,'path':path,'range_start':start,'range_end':last,'status':206,'content_range':cr,'bytes_read':len(data),'sha256':hashlib.sha256(data).hexdigest(),'cache_file':name,'seconds':time.monotonic()-begun}
 target.write_bytes(data);ledger.append(receipt);(ROOT/'ranges.json').write_text(json.dumps(ledger,indent=2)+'\n');return data
if __name__=='__main__':
 import struct
 tail=fetch('bencorn','csvs/GeneratedLabelledFlows.zip',283876488-65557,65557,'labels-zip-tail.bin');i=tail.rfind(b'PK\x05\x06');print('EOCD',struct.unpack_from('<4s4H2LH',tail,i))
 p=fetch('bencorn','pcaps/Tuesday-WorkingHours.pcap',0,4*1024*1024,'tuesday-first-4m.bin');print('PCAPglobal',struct.unpack_from('<IHHIIII',p));print('firstpacket',struct.unpack_from('<IIII',p,24))
 q=fetch('bvsam','pcap/Tuesday-WorkingHours.pcap',0,24,'bvsam-tuesday-global.bin');print('mirror_global_equal',p[:24]==q)
