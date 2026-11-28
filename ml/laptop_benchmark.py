"""Portable benchmark-only driver for the frozen kit; no dataset/test access."""
from ml import final_eval as f
import argparse
import importlib.metadata
import json
from pathlib import Path
import platform
import os
import shutil


def optional_text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def machine_receipt():
    cpuinfo = optional_text('/proc/cpuinfo') or ''
    return {'utc':f.now(),'python':platform.python_version(),'platform':platform.platform(),
            'architecture':platform.machine(),
            'cpu_model':next((line.split(':',1)[1].strip() for line in cpuinfo.splitlines() if line.startswith('model name')),'not exposed'),
            'cpu_quota_at_cgroup_root':optional_text('/sys/fs/cgroup/cpu.max'),
            'memory_limit_at_cgroup_root':optional_text('/sys/fs/cgroup/memory.max'),
            'quota_note':'null means not visible at cgroup root, not proof of no limits',
            'available_affinity':sorted(os.sched_getaffinity(0)),
            'packages':{p:importlib.metadata.version(p) for p in f.manifest()['versions'] if p!='python'}}


def run(archive,output,all_points):
    if output.exists():
        raise ValueError('benchmark output must be new')
    f.verify_versions();output.mkdir(parents=True)
    f.unpack(archive,output/'kit')
    expected=f.manifest()
    points=expected['points'] if all_points else [p for p in expected['points'] if p['id']=='selected_tree@0.6']
    shutil.copy2(output/'kit/benchmark-raw.joblib',output/'benchmark-raw.joblib')
    plan=[]
    for index,point in enumerate(points):
        alias='point'+str(index)
        shutil.copy2(output/'kit'/expected['models'][point['model']]['file'],output/(alias+'.joblib'))
        plan.append({**point,'alias':alias})
    f.write_json(output/'benchmark-plan.json',plan)
    f.write_json(output/'machine.json',machine_receipt())
    records={}
    for point in plan:
        print('Benchmark',point['id'],flush=True)
        f.b.run_worker('benchmark-worker',point['alias'],output/'kit',output,
                       module='ml.final_eval',extra_args=('--point',point['id']))
        records[point['id']]=json.loads((output/(point['alias']+'-benchmark.json')).read_text())
    f.write_json(output/'benchmark-results.json',{'schema':'sentinel.frozen-benchmark-results.v1',
        'artifact_manifest_sha256':f.digest(f.DOCS/'artifact-manifest.json'),
        'workload_partition':'validation only','test_access':False,'records':records})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,default=f.ROOT/'repro/sentinel-final-benchmark-kit.tar.xz')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--all',action='store_true')
    args=parser.parse_args()
    run(args.archive,args.output,args.all)


if __name__=='__main__':main()
