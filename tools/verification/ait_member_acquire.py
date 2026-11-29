"""Bounded exact-range single-member acquisition;not a feature engine."""
from pathlib import Path
import urllib.request,struct,json,zlib,hashlib,time
W=None;INDEX=Path(__file__).resolve().parents[2]/'docs/experimental/live-ids/ait-pilot/member-index.json';URL='https://zenodo.org/api/records/5789064/files/russellmitchell.zip/content';TOTAL=7132670599
MEMBERS={x['name']:x for x in json.loads(INDEX.read_text())};START=time.monotonic();BUDGET=310*1024**2;sent=0
receipts=[]
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024**2),b''):h.update(b)
 return h.hexdigest()
def get(a,n):
 global sent
 if n>16*1024**2 or sent+n>BUDGET or time.monotonic()-START>480:raise ValueError('acquisition budget')
 req=urllib.request.Request(URL,headers={'Range':f'bytes={a}-{a+n-1}','Accept-Encoding':'identity'})
 with urllib.request.urlopen(req,timeout=20) as r:
  if r.status!=206 or r.headers.get('Content-Range')!=f'bytes {a}-{a+n-1}/{TOTAL}':raise ValueError('exact range not honored')
  b=r.read(n+1)
 if len(b)!=n:raise ValueError('range size mismatch')
 sent+=n;return b
def member(name,packet=False):
 m=MEMBERS[name];dst=W/(name.replace('/','__'));limit=384*1024**2 if packet else 8*1024**2
 if m['bytes']>limit or m['packed']>(300*1024**2 if packet else 2*1024**2):raise ValueError('member byte bound')
 if dst.exists():
  if dst.stat().st_size!=m['bytes']:raise ValueError('existing file size differs')
  c=0
  with dst.open('rb') as f:
   for b in iter(lambda:f.read(1024**2),b''):c=zlib.crc32(b,c)
  if c!=m['crc32'] or sha(dst)!=m['sha256']:raise ValueError('existing CRC/hash differs;preserved')
  print('cached '+name,flush=True);return dst
 h=get(m['offset'],30);sig,version,flags,method,mt,md,crc,packed,size,nl,xl=struct.unpack('<IHHHHHIIIHH',h)
 if sig!=0x04034b50 or method!=m['method'] or flags&1 or nl+xl>8192:raise ValueError('local ZIP header mismatch')
 extra=get(m['offset']+30,nl+xl)
 if extra[:nl].decode()!=name:raise ValueError('ZIP name mismatch')
 offset=m['offset']+30+nl+xl;part=dst.with_suffix(dst.suffix+'.deflate.part')
 have=part.stat().st_size if part.exists() else 0
 if have>m['packed']:raise ValueError('partial too large')
 with part.open('ab') as f:
  while have<m['packed']:
   b=get(offset+have,min(16*1024**2,m['packed']-have));f.write(b);f.flush();have+=len(b)
   print(json.dumps({'member':name,'compressed_bytes':have,'total':m['packed']}),flush=True)
 temp=dst.with_suffix(dst.suffix+'.decoded.part')
 if temp.exists():raise ValueError('decoded partial exists;preserved')
 dec=zlib.decompressobj(-15);c=0;n=0
 try:
  with part.open('rb') as src,temp.open('xb') as out:
   while b:=src.read(65536):
    data=dec.decompress(b,min(limit,m['bytes'])-n+1)
    if dec.unconsumed_tail or n+len(data)>m['bytes']:raise ValueError('decompressed byte bound')
    out.write(data);c=zlib.crc32(data,c);n+=len(data)
   if not dec.eof or dec.unused_data or n!=m['bytes'] or c!=m['crc32']:raise ValueError('member length/deflate/CRC mismatch')
  if sha(temp)!=m['sha256']:raise ValueError('observed source SHA pin mismatch')
  if dst.exists():raise ValueError('destination appeared;preserved')
  temp.rename(dst)
 finally:
  if temp.exists():temp.unlink()
 record={**m,'url':URL,'archive_bytes':TOTAL,'local_data_offset':offset,'sha256':sha(dst),'crc32_verified':True,'complete_member':True,'full_archive_checksum_verified':False}
 receipts.append(record);(W/'acquisition.json').write_text(json.dumps(receipts,indent=2)+'\n');return dst
if __name__=='__main__':
 import argparse
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--directory',type=Path,required=True)
 parser.add_argument('--mode',choices=['logs','pcap','all'],default='all')
 args=parser.parse_args();W=args.directory;W.mkdir(parents=True,exist_ok=True)
 receipts=json.loads((W/'acquisition.json').read_text()) if (W/'acquisition.json').exists() else []
 for name in MEMBERS:
  packet='/suricata/log.pcap.' in name
  if args.mode=='all' or (args.mode=='pcap')==packet:member(name,packet)
