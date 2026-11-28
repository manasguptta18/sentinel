"""Reproduce native/Python resource comparison on the SAME frozen validation workload. No fitting/test use."""
from ml import baselines as b
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

import joblib
from threadpoolctl import threadpool_limits
from ml.cpp_export import ROOT, load_frozen, plan
from ml.cpp_parity import csv
from ml.unsw import digest, write_json


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kit',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--python-worker',action='store_true')
    args=p.parse_args();args.kit=args.kit.resolve();args.build=args.build.resolve();args.output=args.output.resolve()
    if not args.python_worker and args.output.exists():raise ValueError('benchmark output must be new; preserve previous results')
    args.output.mkdir(parents=True,exist_ok=True)
    manifest=json.loads((ROOT/'docs/ml-research/final/artifact-manifest.json').read_text())
    if digest(args.kit/'benchmark-raw.joblib')!=manifest['files']['benchmark-raw.joblib']['sha256']:raise ValueError('workload mismatch before deserialization')
    if args.python_worker:
        b.setup_worker()
        model,prep=load_frozen(args.kit)
        with tempfile.TemporaryDirectory(prefix='sentinel-python-bench-') as tmp:
            temp=Path(tmp)
            for name in ('selected_tree.joblib','preprocessor.joblib','benchmark-raw.joblib'):shutil.copyfile(args.kit/name,temp/name)
            protocol=json.loads((ROOT/'docs/ml-research/final/artifact-manifest.json').read_text())
            with threadpool_limits(limits=1):b.benchmark('selected_tree',temp,temp,protocol,.6)
            shutil.copyfile(temp/'selected_tree-benchmark.json',args.output/'python.json')
        return
    load_frozen(args.kit)
    manifest=json.loads((ROOT/'docs/ml-research/final/artifact-manifest.json').read_text())
    if digest(args.kit/'benchmark-raw.joblib')!=manifest['files']['benchmark-raw.joblib']['sha256']:raise ValueError('workload mismatch')
    model,prep=load_frozen(args.kit);description=plan(model,prep)
    raw=joblib.load(args.kit/'benchmark-raw.joblib');workload=args.output/'validation.csv'
    workload.write_text(csv(raw,description['required_raw']))
    # Separate clean processes. Do not mix Python high-water RSS with native RSS.
    command=[sys.executable,'-m','ml.cpp_benchmark','--kit',str(args.kit),'--build',str(args.build),'--output',str(args.output),'--python-worker']
    start=time.monotonic();subprocess.run(command,check=True,timeout=120)
    python_wall=time.monotonic()-start
    start=time.monotonic();result=subprocess.run([str(args.build/'sentinel-native-benchmark'),str(workload)],text=True,capture_output=True,check=True,timeout=60)
    native_wall=time.monotonic()-start
    native=json.loads(result.stdout);write_json(args.output/'native.json',native)
    stripped=args.output/'sentinel-tree.stripped';shutil.copy2(args.build/'sentinel-tree',stripped)
    subprocess.run(['strip',str(stripped)],check=True,timeout=10)
    dependencies=subprocess.run(['ldd',str(stripped)],check=True,capture_output=True,text=True,timeout=10).stdout
    # Actual standalone CSV process (includes loader/startup, CSV, inference and output to /dev/null).
    times=[];peak=[]
    for _ in range(5):
        start=time.perf_counter()
        def pin():os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        run=subprocess.run([str(stripped),str(workload)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,check=True,timeout=30,preexec_fn=pin)
        wall=time.perf_counter()-start
        fields=dict(item.split('=') for item in run.stderr.splitlines()[0].split())
        times.append([float(fields['cpu_seconds']),wall]);peak.append(float(fields['peak_RSS_MiB']))
    report={'schema':'sentinel.native-resource-comparison.v1','python':json.loads((args.output/'python.json').read_text()),'native':native,
            'platform':platform.platform(),'python_version':platform.python_version(),
            'native_executable_bytes':(args.build/'sentinel-tree').stat().st_size,'native_stripped_bytes':stripped.stat().st_size,
            'native_stripped_sha256':digest(stripped),'parameter_array_bytes':native['parameter_bytes'],
            'model_joblib_bytes':(args.kit/'selected_tree.joblib').stat().st_size,'preprocessor_joblib_bytes':(args.kit/'preprocessor.joblib').stat().st_size,
            'model_sha256':digest(args.kit/'selected_tree.joblib'),'workload_joblib_sha256':digest(args.kit/'benchmark-raw.joblib'),
            'workload_csv_sha256':digest(workload),'native_dependencies':dependencies,
            'standalone_streaming_csv_runs':{'columns':['process_cpu_s','parent_observed_wall_s'],'times':times,'peak_RSS_MiB':peak,'rows_each':len(raw),'includes_startup_parse_and_output':True,'wall_scope':'parent launch+wait overhead included; CPU measured inside child; peak via child /proc VmHWM'},
            'python_worker_wall_s':python_wall,'native_worker_wall_s':native_wall,
            'notes':['Same 2048 validation rows. batch1 uses 256 evenly spread rows; batch256 uses all2048; 2warmup batches;5repetitions.',
                     'Native CPU/throughput use1024 whole-sequence repeats per repetition to amortize clock overhead; individual latency includes clock/call overhead.',
                     'Kernel latency excludes CSV/data loading and outputs, both include preprocessing+classification. Native fixed arrays vs Python raw42 DataFrame/CSR.',
                     'Native benchmark RSS includes bounded preload of2048 inputs+encoded arrays. Streaming executable RSS separately measured.',
                     'RSS includes shared runtime pages; executable size is not installed runtime size. Build is dynamically linked.',
                     'Python model-only batch256 CPU median below virtual process-clock resolution (reported0); do not interpret as zero CPU. Pipeline CPU measurements have positive repetitions.',
                     'No statistical confidence interval or laptop measurement; no new detection-quality claim.'],
            'test_arrays_opened':False}
    write_json(args.output/'comparison.json',report)
    print(json.dumps({'python_pipeline_batch1':report['python']['scopes']['pipeline_batch_1'],'native_pipeline_batch1':native['scopes']['pipeline_batch_1'],'native_peak_MiB':native['process_peak_RSS_MiB'],'executable_bytes':report['native_stripped_bytes']}))


if __name__=='__main__':main()
