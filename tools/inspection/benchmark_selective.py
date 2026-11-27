"""Benchmark legacy10, full28 and selected subsets on identical generated mixed-IP PCAP bytes.

No packet is transmitted. This is extraction/export software throughput, not detection quality.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import os
from datetime import datetime, timezone
import statistics
import struct
import subprocess
import tempfile


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def generate(path,count):
    """Bounded streaming fixture:64 flows, both IP versions/transports, varied lengths and flags."""
    with path.open('xb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(count):
            flow=i%64;cycle=i//64;ipv6=bool(flow%2);tcp=bool(flow%4>=2)
            options=tcp and flow%8 in (6,7);extension=ipv6 and flow%8==3
            reverse=bool(cycle%2);length=cycle%65
            transport=bytearray((24 if options else 20) if tcp else 8)
            ports=(10000+flow,2000)
            struct.pack_into('!HH',transport,0,*(ports[::-1] if reverse else ports))
            if tcp: transport[12]=len(transport)//4<<4;transport[13]=cycle%256
            else: struct.pack_into('!H',transport,4,len(transport)+length)
            transport+=bytes(length)
            if ipv6:
                ip=bytearray(40);ip[0]=0x60;ip[6]=60 if extension else 6 if tcp else 17;ip[7]=64
                extra=bytes((6 if tcp else 17,0))+bytes(6) if extension else b''
                struct.pack_into('!H',ip,4,len(extra)+len(transport))
                ip[8:24],ip[24:40]=(bytes(15)+bytes((n,)) for n in ((2,1) if reverse else (1,2)))
            else:
                ip=bytearray(24 if options else 20);ip[0]=0x40+len(ip)//4;ip[8]=64;ip[9]=6 if tcp else 17
                struct.pack_into('!H',ip,2,len(ip)+len(transport));extra=b''
                ip[12:16],ip[16:20]=(bytes((10,0,0,n)) for n in ((2,1) if reverse else (1,2)))
            frame=bytes(12)+struct.pack('!H',0x86dd if ipv6 else 0x800)+ip+extra+transport
            ts=i*1000
            f.write(struct.pack('<IIII',ts//1_000_000,ts%1_000_000,len(frame),len(frame)))
            f.write(frame)


def measure(binary,path,selection,count):
    command=[str(binary),'--offline',str(path),'--quiet']
    if selection: command+=['--features',selection]
    completed=subprocess.run(command,capture_output=True,text=True,timeout=60,check=True)
    records=[json.loads(x) for x in completed.stderr.splitlines() if x.startswith('{')]
    summary=next(x for x in records if x['type']=='summary')
    if summary['records']!=count or summary['decoded']!=count or summary['aggregated']!=count:
        raise ValueError('incomplete or rejected benchmark traffic')
    if any(summary[x] for x in ('late','reorder_dropped','flow_dropped','overflow','corrections')):
        raise ValueError('loss invalidates benchmark')
    if not summary['read_complete'] or not summary['output_complete']:raise ValueError('incomplete processing')
    metrics=next(x for x in records if x['type']=='inspection_metrics')
    config=next(x for x in records if x['type']=='config')
    return {'metrics':metrics,'summary':summary,'work':next((x for x in records if x['type']=='feature_work'),None),
            'feature_state_bytes':config.get('feature_state_bytes',0),'command':command,
            'wall_packets_per_second':count/metrics['wall_seconds'],
            'cpu_ns_per_packet':metrics['cpu_seconds']*1e9/count}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,required=True)
    p.add_argument('--baseline',type=Path,help='optional preserved prior sentinel-inspect executable')
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--packets',type=int,default=250000)
    p.add_argument('--repetitions',type=int,default=5)
    a=p.parse_args()
    if not 10000<=a.packets<=250000 or not 3<=a.repetitions<=9:p.error('packets10000..250000; repetitions3..9')
    if a.output.exists():p.error('output must be new; preserve prior measurements')
    binary=a.binary.resolve()
    profiles=[('legacy10',binary,None),('full28',binary,'all'),
              ('subset4',binary,'protocol,packets,mean_ip_bytes,syn_count'),
              ('subset8',binary,'protocol,packets,mean_ip_bytes,ip_bytes_stddev,mean_gap_ms,gap_stddev_ms,syn_count,rst_count')]
    if a.baseline:profiles.insert(0,('historical10',a.baseline.resolve(),None))
    with tempfile.TemporaryDirectory(prefix='sentinel-benchmark-') as folder:
        path=Path(folder)/'mixed.pcap';generate(path,a.packets)
        source={'sha256':digest(path),'bytes':path.stat().st_size,'packets':a.packets,
                'recipe':'mixed-ip.v1:64 bidirectional flows, equal IPv4/IPv6 and TCP/UDP, TCP flags0..255, payload0..64, options/extensions,1ms spacing'}
        warmup=[{'profile':name,**measure(b,path,s,a.packets)} for name,b,s in profiles]
        runs=[]
        for rep in range(a.repetitions):
            for name,b,s in profiles[rep%len(profiles):]+profiles[:rep%len(profiles)]:
                runs.append({'repetition':rep,'profile':name,**measure(b,path,s,a.packets)})
    summary={}
    for name,_,_ in profiles:
        samples=[r for r in runs if r['profile']==name]
        summary[name]={}
        for key in ('cpu_seconds','wall_seconds','cpu_percent_one_core','peak_rss_kib'):
            values=[r['metrics'][key] for r in samples]
            summary[name][key]={'median':statistics.median(values),'min':min(values),'max':max(values)}
        for key in ('wall_packets_per_second','cpu_ns_per_packet','feature_state_bytes'):
            values=[r[key] for r in samples];summary[name][key]={'median':statistics.median(values),'min':min(values),'max':max(values)}
    cache=binary.parent/'CMakeCache.txt'
    build={}
    if cache.exists():
        for line in cache.read_text().splitlines():
            key=line.split(':',1)[0]
            if key in ('CMAKE_BUILD_TYPE','CMAKE_CXX_COMPILER','CMAKE_CXX_FLAGS','CMAKE_CXX_FLAGS_RELEASE',
                       'SENTINEL_ENABLE_PCAP','SENTINEL_ENABLE_SANITIZERS','SENTINEL_ENABLE_LEGACY_DATASET_TESTS'):
                build[key]=line.split('=',1)[1]
    report={'schema':'sentinel.selective-benchmark.v1','measured_at_utc':datetime.now(timezone.utc).isoformat(),
            'build':build,'environment':{'platform':platform.platform(),'machine':platform.machine(),
            'python':platform.python_version(),'logical_cpus':os.cpu_count(),
            'affinity_cpu_count':len(os.sched_getaffinity(0)),
            'memory_total_kib':int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemTotal:'))),
            'cpu_quota':Path('/sys/fs/cgroup/cpu.max').read_text().strip() if Path('/sys/fs/cgroup/cpu.max').exists() else None,
            'memory_limit':Path('/sys/fs/cgroup/memory.max').read_text().strip() if Path('/sys/fs/cgroup/memory.max').exists() else None,
            'cpu_model':next((x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),'unknown'),
            'compiler':subprocess.check_output(['c++','--version'],text=True).splitlines()[0]},
            'binary_sha256':digest(binary),'baseline_sha256':digest(a.baseline.resolve()) if a.baseline else None,
            'source':source,'repetitions':a.repetitions,'warmup':warmup,'runs':runs,'summary':summary,
            'scope':'Whole-process offline PCAP read/decode/reorder/aggregation/finalization/CSV formatting to discard; no network collection or ML',
            'memory_method':'Linux VmHWM KiB for entire process; feature_state_bytes is optional-vector capacity payload, excludes aggregate/map/reorder/allocator/libpcap/kernel buffers',
            'cpu_method':'std::clock process CPU; steady-clock wall time; percentage of one logical core',
            'limitations':['Synthetic workload only; no laptop/live/accuracy evidence','Warm page cache; cloud scheduling and RSS noise','Common legacy aggregate has fixed size even for subsets; optional blocks shrink','Historical comparison is valid only when supplied binary provenance is independently known']}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(report,f,indent=2,allow_nan=False);f.write('\n')
    print(json.dumps(summary,indent=2))


if __name__=='__main__':main()
