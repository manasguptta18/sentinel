"""Training/validation and arithmetic probes only; no reserved-test access."""
import argparse,io,json,subprocess,tempfile
from pathlib import Path
import joblib,numpy as np
from .data import NAMES
from .train import probabilities

def run(root,binary):
    f=json.loads((root/'FROZEN.json').read_text());pack=joblib.load(root/(f['selected']+'.joblib'))
    train=np.load(root/'train.npz');val=np.load(root/'validation.npz');x=np.concatenate([train['X'][:4096],val['X']]);probes=[]
    if hasattr(pack['model'],'steps'):
        model=pack['model'];p=probabilities(pack,val['X']);row=val['X'][np.argmin(abs(p-pack['threshold']))].copy();sc=model.steps[1][1];lr=model.steps[2][1];z=np.log(pack['threshold']/(1-pack['threshold']));encoded=sc.transform(np.log1p(row.reshape(1,-1)))[0]
        for j,w in enumerate(lr.coef_[0]):
            if not w:continue
            other=lr.intercept_[0]+np.dot(lr.coef_[0],encoded)-w*encoded[j]
            value=np.expm1(sc.mean_[j]+sc.scale_[j]*(z-other)/w)
            if not np.isfinite(value) or value<0:continue
            for v in (np.nextafter(value,0),value,np.nextafter(value,np.inf)):
                r=row.copy();r[j]=v;probes.append(r)
    else:
        model=pack['model'];trees=model.estimators_ if hasattr(model,'estimators_') else [model]
        row=val['X'][0].copy()
        for tree in trees:
            for idx,t in zip(tree.tree_.feature,tree.tree_.threshold):
                if idx<0:continue
                original=pack['features'][idx];v=np.float32(t)
                for value in (np.nextafter(v,np.float32(-np.inf)),v,np.nextafter(v,np.float32(np.inf))):
                    if value>=0:r=row.copy();r[original]=value;probes.append(r)
                if len(probes)>=300:break
            if len(probes)>=300:break
    if probes:x=np.concatenate([x,np.asarray(probes)])
    expected=probabilities(pack,x)
    with tempfile.TemporaryDirectory(dir=root) as d:
        path=Path(d)/'validation.csv';np.savetxt(path,x,delimiter=',',header=','.join(NAMES),comments='',fmt='%.17g')
        r=subprocess.run([str(binary.resolve()),str(path)],capture_output=True,text=True,timeout=120,check=True)
        actual=np.loadtxt(io.StringIO(r.stdout),delimiter=',',skiprows=1)
    real=len(x)-len(probes)
    guarded=np.where(abs(expected-pack['threshold'])<=1e-12,-1,expected>=pack['threshold'])
    result=dict(rows=len(x), real_training_validation_rows=real,
                synthetic_numeric_boundary_rows=len(probes),
                max_probability_error=float(np.max(abs(actual[:,0]-expected))),
                probabilities_within_1e_minus_12=bool(np.allclose(actual[:,0],expected,atol=1e-12,rtol=0)),
                raw_probability_threshold_mismatches=int(sum((actual[:,0]>=pack['threshold'])!=(expected>=pack['threshold']))),
                boundary_unknown=int(sum(actual[:,1]==-1)),
                prediction_mismatches=int(sum(actual[:,1]!=guarded)),
                real_prediction_mismatches=int(sum(actual[:real,1]!=guarded[:real])))
    (root/'PARITY.json').write_text(json.dumps(result,indent=2)+'\n');print(result)
    if not result['probabilities_within_1e_minus_12'] or result['prediction_mismatches']:
        raise RuntimeError('native parity failed')
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);p.add_argument('--binary',type=Path,required=True);a=p.parse_args();run(a.cache,a.binary)
