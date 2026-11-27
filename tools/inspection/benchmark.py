"""Measure synthetic parser vs shared feature engine, without capturing traffic."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import statistics
import subprocess


def measure(binary,packets,flows,mode):
    result=subprocess.run([str(binary),'--benchmark','--packets',str(packets),'--flows',str(flows),
                           '--quiet','--mode',mode],capture_output=True,text=True,timeout=60,check=True)
    records=[json.loads(line) for line in result.stderr.splitlines() if line.startswith('{')]
    summary=next((x for x in records if x['type']=='summary'),None)
    metric=next(x for x in records if x['type']=='inspection_metrics')
    if metric['decoded']!=packets or metric['records']!=packets:raise ValueError('incomplete benchmark')
    if summary and any(summary[x] for x in ('late','reorder_dropped','flow_dropped','overflow')):raise ValueError('loss invalidates benchmark')
    return metric


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--binary',required=True);p.add_argument('--output',required=True)
    p.add_argument('--packets',type=int,default=1000000);p.add_argument('--flows',type=int,default=64)
    p.add_argument('--repetitions',type=int,default=5)
    a=p.parse_args();binary=Path(a.binary).resolve();output=Path(a.output)
    if not 1000<=a.packets<=10000000 or not 1<=a.flows<=1024 or not 3<=a.repetitions<=10:p.error('bounded workload/repetition limits exceeded')
    if output.exists():p.error('output must be new; keep previous measurements')
    warmup=[measure(binary,a.packets,a.flows,m) for m in ('decode','features')]
    runs=[]
    for repetition in range(a.repetitions):
        for mode in (('decode','features') if repetition%2==0 else ('features','decode')):
            runs.append({'repetition':repetition,**measure(binary,a.packets,a.flows,mode)})
    summaries={}
    for mode in ('decode','features'):
        selected=[r for r in runs if r['mode']==mode]
        summaries[mode]={key:{'median':statistics.median(r[key] for r in selected),
                             'min':min(r[key] for r in selected),'max':max(r[key] for r in selected)}
                         for key in ('wall_seconds','cpu_seconds','cpu_percent_one_core','peak_rss_kib')}
        summaries[mode]['median_cpu_ns_per_packet']=summaries[mode]['cpu_seconds']['median']*1e9/a.packets
    overhead=summaries['features']['cpu_seconds']['median']-summaries['decode']['cpu_seconds']['median']
    report={'schema':'sentinel.inspection-benchmark.v1','environment':{'platform':platform.platform(),
            'machine':platform.machine(),'processor':platform.processor(),'python':platform.python_version()},
            'binary_sha256':hashlib.file_digest(binary.open('rb'),'sha256').hexdigest(),
            'packets':a.packets,'flows':a.flows,'repetitions':a.repetitions,'warmup':warmup,'runs':runs,'summary':summaries,
            'incremental_median_cpu_ns_per_packet':overhead*1e9/a.packets,
            'scope':'synthetic header generation + decoder; features also includes bounded aggregation, finalization and CSV formatting to a discard stream; excludes live capture and payload inspection',
            'memory_method':'Linux /proc/self/status VmHWM, KiB, whole process including libraries; not heap-only or kernel capture-buffer memory',
            'cpu_method':'std::clock process CPU / steady-clock elapsed, percentage of one logical core',
            'limitations':['Synthetic UDP workload is not a traffic distribution or IDS accuracy test','Wall time varies with cloud scheduling','Memory high-water difference is not an isolated allocation measurement','No live capture or laptop measurements were performed']}
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x') as target:json.dump(report,target,indent=2,sort_keys=True,allow_nan=False);target.write('\n')
    print(json.dumps({'summary':summaries,'incremental_median_cpu_ns_per_packet':report['incremental_median_cpu_ns_per_packet']}))


if __name__=='__main__':main()
