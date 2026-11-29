"""Standalone independent offline libpcap QC;no production feature extraction."""
import ctypes as c,ctypes.util,hashlib,struct,json,time,argparse
from pathlib import Path
parser=argparse.ArgumentParser(description='Independent bounded libpcap QC digest;no interface capture')
parser.add_argument('--pcap',type=Path,required=True);parser.add_argument('--library');parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
if c.sizeof(c.c_long)!=8:raise ValueError('this verifier requires the 64-bit Linux timeval ABI')
if args.pcap.stat().st_size>384*1024**2 or args.pcap.resolve()==args.output.resolve():raise ValueError('input/output bounds')
lib=c.CDLL(args.library or ctypes.util.find_library('pcap') or 'libpcap.so')
class TV(c.Structure):_fields_=[('sec',c.c_long),('frac',c.c_long)]
class Header(c.Structure):_fields_=[('ts',TV),('cap',c.c_uint32),('wire',c.c_uint32)]
lib.pcap_open_offline_with_tstamp_precision.argtypes=[c.c_char_p,c.c_uint,c.c_char_p];lib.pcap_open_offline_with_tstamp_precision.restype=c.c_void_p
lib.pcap_next_ex.argtypes=[c.c_void_p,c.POINTER(c.POINTER(Header)),c.POINTER(c.POINTER(c.c_ubyte))];lib.pcap_next_ex.restype=c.c_int
lib.pcap_close.argtypes=[c.c_void_p];lib.pcap_datalink.argtypes=[c.c_void_p];lib.pcap_datalink.restype=c.c_int
path=args.pcap;error=c.create_string_buffer(256);p=lib.pcap_open_offline_with_tstamp_precision(str(path).encode(),1,error)
if not p:raise ValueError(error.value)
h=hashlib.sha256();n=0;truncated=0;regress=0;previous=None;start=time.monotonic();link=lib.pcap_datalink(p)
try:
 while True:
  hp=c.POINTER(Header)();data=c.POINTER(c.c_ubyte)();r=lib.pcap_next_ex(p,c.byref(hp),c.byref(data))
  if r==-2:break
  if r!=1:raise ValueError('independent read failure')
  ph=hp.contents
  if n>=2000000 or ph.cap>262144 or ph.cap>ph.wire or not 0<=ph.ts.frac<1000000000 or time.monotonic()-start>120:raise ValueError('independent bounds')
  ts=ph.ts.sec*1000000000+ph.ts.frac
  h.update(struct.pack('<qIII',ts,ph.cap,ph.wire,link));h.update(c.string_at(data,ph.cap));n+=1;truncated+=ph.cap<ph.wire
  if previous is not None:regress+=ts<previous
  previous=ts
finally:lib.pcap_close(p)
out={'reader':'libpcap1.10.5 via ctypes,64-bit Linux timeval ABI','packets':n,'capture_truncated':truncated,'timestamp_regressions':regress,'linktype':link,'ordered_packet_stream_sha256':h.hexdigest()};args.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
