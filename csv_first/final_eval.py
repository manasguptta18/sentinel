"""One-time frozen comparison. Refuses to reopen an already consumed test."""
import argparse,hashlib,json,os
from pathlib import Path
import joblib,numpy as np
from .train import metrics,probabilities

def evaluate(root,commit):
    frozen=json.loads((root/'FROZEN.json').read_text());audit=json.loads((root/'DATA_AUDIT.json').read_text())
    if hashlib.sha256(Path('docs/research/cicids-csv-first/PROTOCOL.md').read_bytes()).hexdigest()!=frozen['protocol_sha256']:raise ValueError('protocol changed')
    for n,h in frozen['artifacts'].items():
        if hashlib.sha256((root/(n+'.joblib')).read_bytes()).hexdigest()!=h:raise ValueError('model changed')
    if hashlib.sha256((root/'test.npz').read_bytes()).hexdigest()!=audit['partitions']['test']['sha256']:raise ValueError('test bytes changed')
    release=json.loads((root/'RELEASE_FREEZE.json').read_text())
    for path,digest in release['files'].items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:raise ValueError('native freeze changed')
    ledger=root/'TEST_LEDGER.json'
    with ledger.open('x') as out:json.dump(dict(status='evaluation_started',freeze_commit=commit,frozen_sha256=hashlib.sha256((root/'FROZEN.json').read_bytes()).hexdigest(),test_sha256=audit['partitions']['test']['sha256']),out,indent=2)
    data=np.load(root/'test.npz');x=data['X'];y=data['y'];family=data['family'];development=np.concatenate([np.load(root/'train.npz')['X'],np.load(root/'validation.npz')['X']])
    void=np.dtype((np.void,9*8));known=np.unique(development.copy().view(void).ravel());unseen=~np.isin(x.copy().view(void).ravel(),known)
    result=dict(freeze_commit=commit,test_rows=len(y),unseen_pattern_rows=int(sum(unseen)),models={},baseline=frozen['baseline'],selected=frozen['selected'])
    for name in frozen['artifacts']:
        pack=joblib.load(root/(name+'.joblib'));p=probabilities(pack,x)
        result['models'][name]=dict(threshold=pack['threshold'],all_rows=metrics(y,p,pack['threshold'],family),unseen_patterns=metrics(y[unseen],p[unseen],pack['threshold'],family[unseen]),numeric_boundary_unknown=int(sum(abs(p-pack['threshold'])<=1e-12)))
    (root/'FINAL_RESULTS.json').write_text(json.dumps(result,indent=2)+'\n')
    ledger.write_text(json.dumps(dict(status='consumed',freeze_commit=commit,final_results_sha256=hashlib.sha256((root/'FINAL_RESULTS.json').read_bytes()).hexdigest(),no_test_driven_tuning=True),indent=2)+'\n')
    print(json.dumps({n:r['all_rows'] for n,r in result['models'].items()},indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);p.add_argument('--freeze-commit',required=True);a=p.parse_args();evaluate(a.cache,a.freeze_commit)
