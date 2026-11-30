"""Build only a thin adapter against the preserved C++ inference headers."""
import hashlib,json,os,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'build-dashboard'
BINARY=BUILD/'sentinel-dashboard-native'

def build(sanitizers=False):
    compiler=shutil.which(os.environ.get('CXX','c++'))
    if not compiler:raise RuntimeError('Install a C++20 compiler (base-devel on Arch/Omarchy).')
    BUILD.mkdir(exist_ok=True)
    binary=BINARY.with_name(BINARY.name+('-sanitized' if sanitizers else ''))
    args=[compiler,'-std=c++20','-O2','-Wall','-Wextra','-Wpedantic','-Wconversion','-Werror','-fno-fast-math','-ffp-contract=off']
    if sanitizers:args+=['-fsanitize=address,undefined','-fno-omit-frame-pointer','-fno-pie','-no-pie']
    args +=[str(ROOT/'dashboard/native.cpp'),'-o',str(binary)]
    subprocess.run(args,check=True,timeout=60)
    receipt={'compiler':subprocess.check_output([compiler,'--version'],text=True).splitlines()[0],'argv':args,'binary_bytes':binary.stat().st_size,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
    binary.with_suffix('.build.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return binary
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--sanitizers',action='store_true');a=p.parse_args();print(build(a.sanitizers))
