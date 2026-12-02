import struct,json,zlib,binascii,hashlib
from ranges import ROOT,fetch
m=next(x for x in json.loads((ROOT/'zip-members.json').read_text()) if '/Tuesday-' in x['name']);path=ROOT/'Tuesday-labels.csv'
if path.exists():
 receipt=json.loads((ROOT/'tuesday-label-receipt.json').read_text())
 assert path.stat().st_size==receipt['inflated_bytes'] and hashlib.sha256(path.read_bytes()).hexdigest()==receipt['sha256']
 print('Reusing verified completed Tuesday-labels.csv');raise SystemExit
head=fetch('bencorn','csvs/GeneratedLabelledFlows.zip',m['offset'],200,'tuesday-member-header.bin');assert head[:4]==b'PK\x03\x04';f=struct.unpack_from('<4s5H3L2H',head);off=m['offset']+30+f[-2]+f[-1];dec=zlib.decompressobj(-15);crc=0;written=0;digest=hashlib.sha256()
with (ROOT/'Tuesday-labels.tmp').open('wb') as out:
 for pos in range(0,m['compressed_size'],4*1024*1024):
  count=min(4*1024*1024,m['compressed_size']-pos);b=fetch('bencorn','csvs/GeneratedLabelledFlows.zip',off+pos,count,f'tuesday-csv-deflate-{pos}.bin');x=dec.decompress(b);written+=len(x)
  assert written<=m['uncompressed_size'];out.write(x);crc=binascii.crc32(x,crc);digest.update(x);print(f'compressed {pos+count}/{m["compressed_size"]}; inflated {written}',flush=True)
 assert dec.eof and not dec.unused_data and not dec.unconsumed_tail;assert written==m['uncompressed_size'] and crc==m['crc32']
(ROOT/'Tuesday-labels.tmp').rename(path);receipt={'archive_member':m,'data_offset':off,'inflated_bytes':written,'crc32_verified':True,'sha256':digest.hexdigest()};(ROOT/'tuesday-label-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print(receipt)
