"""Fresh-process resource comparisons on the fixed validation-only workload."""
import argparse,json,resource,time,subprocess,sys,hashlib
from pathlib import Path

def child(root,name):
    import joblib,numpy as np
    def probabilities(pack,x):return pack["model"].predict_proba(x[:,pack["features"]])[:,1]
    frozen=json.loads((root/'FROZEN.json').read_text())
    if name not in frozen['artifacts'] or hashlib.sha256((root/(name+'.joblib')).read_bytes()).hexdigest()!=frozen['artifacts'][name]:raise ValueError('untrusted/changed benchmark artifact')
    pack=joblib.load(root/(name+'.joblib'));x=np.loadtxt(root/'benchmark.csv',delimiter=',',skiprows=1)
    start=time.perf_counter();cpu=time.process_time();checksum=0.
    for _ in range(512):checksum+=float(probabilities(pack,x).sum())
    cpu=time.process_time()-cpu;seconds=time.perf_counter()-start
    begin=time.perf_counter()
    for _ in range(5000):checksum+=float(probabilities(pack,x[:1])[0])
    single=(time.perf_counter()-begin)*1e9/5000
    print(json.dumps(dict(rows=1048576,seconds=seconds,cpu_seconds=cpu,cpu_one_core_percent=100*cpu/seconds,peak_rss_kib=int(next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('VmHWM:'))),ns_per_row=seconds*1e9/1048576,rows_per_s=1048576/seconds,single_row_ns=single,checksum=checksum)))

def parent(root,build):
    import numpy as np
    f=json.loads((root/'FROZEN.json').read_text());result=dict(workload='same2048 validation rows;512 batch repetitions;5000 single-row calls;one thread',python={},native={})
    for name in f['validation_results']:
        runs=[]
        for _ in range(3):
            r=subprocess.run([sys.executable,'-m','csv_first.benchmark','--cache',str(root),'--child',name],capture_output=True,text=True,check=True,timeout=120)
            runs.append(json.loads(r.stdout))
        result['python'][name]=dict(runs=runs,median={k:float(np.median([r[k] for r in runs])) for k in runs[0]})
    for role,binary in [('baseline','sentinel-csv-baseline'),('selected','sentinel-csv-predict')]:
        runs=[]
        for _ in range(3):
            r=subprocess.run([str((build/binary).resolve()),'--benchmark',str(root/'benchmark.csv')],capture_output=True,text=True,check=True,timeout=120);runs.append(json.loads(r.stdout))
        result['native'][role]=dict(executable_bytes=(build/binary).stat().st_size,runs=runs,median={k:float(np.median([r[k] for r in runs])) for k in runs[0]})
    result['rss_method']='Linux /proc/self/status VmHWM, avoiding inherited rusage high-water floors across exec'
    (root/'BENCHMARKS.json').write_text(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);p.add_argument('--build',type=Path);p.add_argument('--child');a=p.parse_args()
    if a.child:child(a.cache,a.child)
    else:parent(a.cache,a.build)
