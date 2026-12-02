"""Compare the preserved C++ decoder to independently checked source packet fields."""
import argparse,csv,io,ipaddress,json,subprocess
from pathlib import Path
from ranges import ROOT
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--binary',type=Path,required=True);a=p.parse_args()
expected=json.loads((ROOT/'probe-expected.json').read_text())
r=subprocess.run([str(a.binary.resolve()),str(ROOT/'verified-125-segments.pcap')],check=True,capture_output=True,text=True,timeout=30);actual=list(csv.reader(io.StringIO(r.stdout)))
if len(actual)!=len(expected):raise RuntimeError('Packet count mismatch')
for i,(packet,row) in enumerate(zip(expected,actual)):
 def iphex(x):return (ipaddress.IPv4Address(x).packed+b'\0'*12).hex()
 want=list(map(str,[packet['time']*1000,iphex(packet['source'][0]),packet['source'][1],iphex(packet['dest'][0]),packet['dest'][1],packet['proto'],packet['ip_bytes'],packet['flags']]))
 if row!=want:raise RuntimeError('Decoder mismatch atsource record '+str(i))
print('Original C++ decoder parity:',len(actual),'records;0 mismatches')
