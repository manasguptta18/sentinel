import json,struct,hashlib
from ranges import ROOT
from pcapng import records
j=json.loads((ROOT/'pilot-results.json').read_text());needed=set(o for f in j['witnesses'] for o in f['original_packet_offsets']);meta={p['offset']:p for f in json.loads((ROOT/'packet-projections.json').read_text()) for p in f['packets']};rr={}
for name,base in [('tuesday-first-4m.bin',0),('tuesday-labelled-ftp-8m.bin',json.loads((ROOT/'ftp-target-location.json').read_text())['sample_start']),('tuesday-ftp-midpoint-16m.bin',json.loads((ROOT/'ftp-midpoint-location.json').read_text())['sample_start'])]:
 for p in records((ROOT/name).read_bytes(),base):
  if p['offset'] in needed:rr[p['offset']]=p
assert set(rr)==needed
with (ROOT/'verified-125-segments.pcap').open('wb') as out:
 out.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,262144,1))
 for offset,p in sorted(rr.items()):out.write(struct.pack('<IIII',p['timestamp_us']//1000000,p['timestamp_us']%1000000,p['caplen'],p['wirelen'])+p['frame'])
(ROOT/'probe-expected.json').write_text(json.dumps([meta[o] for o in sorted(rr)],indent=2)+'\n');print('Lossless research container records',len(rr),'bytes',(ROOT/'verified-125-segments.pcap').stat().st_size)
