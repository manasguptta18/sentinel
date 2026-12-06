"""Predeclared CSV-first fitting and validation only. Never opens test.npz."""
import argparse,collections,copy,hashlib,json,os,pickle,time
from pathlib import Path
import joblib,numpy as np,sklearn
from sklearn.dummy import DummyClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer,StandardScaler
from sklearn.metrics import accuracy_score,precision_score,recall_score,f1_score,average_precision_score,confusion_matrix
from .data import NAMES,FAMILIES
SEED=1729
THRESHOLDS=[.05,.1,.2,.3,.5,.7,.9]

def metrics(y,p,t,family=None):
    z=p>=t;tn,fp,fn,tp=confusion_matrix(y,z,labels=[0,1]).ravel()
    out=dict(accuracy=float(accuracy_score(y,z)),precision=float(precision_score(y,z,zero_division=0)),recall=float(recall_score(y,z,zero_division=0)),f1=float(f1_score(y,z,zero_division=0)),macro_f1=float(f1_score(y,z,average='macro',zero_division=0)),fpr=float(fp/(fp+tn)) if fp+tn else None,pr_auc=float(average_precision_score(y,p)),confusion_matrix=[[int(tn),int(fp)],[int(fn),int(tp)]],normal_support=int(tn+fp),malicious_support=int(tp+fn))
    if family is not None:
        out['families']={FAMILIES[i]:dict(support=int(sum(family==i)),predicted_malicious_rate=float(np.mean(z[family==i]))) for i in np.unique(family)}
    out['targets_met']=out['recall']>=.9 and out['fpr']<=.05
    return out

def choose(entries):
    feasible=[e for e in entries if e['metrics']['targets_met']]
    if feasible:return max(feasible,key=lambda e:e['metrics']['f1'])
    lowfp=[e for e in entries if e['metrics']['fpr']<=.05]
    return max(lowfp,key=lambda e:(e['metrics']['recall'],e['metrics']['f1'])) if lowfp else max(entries,key=lambda e:e['metrics']['f1'])

def sample(y,f,d,cap=200000):
    rng=np.random.default_rng(SEED);out=[]
    for label in (0,1):
        groups=[np.flatnonzero((y==label)&(f==family)&(d==day)) for day,family in sorted(set(zip(d[y==label],f[y==label])))]
        budget=min(cap//2,sum(map(len,groups)));active=list(range(len(groups)));quotas=[0]*len(groups)
        while budget and active:
            share=max(1,budget//len(active))
            for g in list(active):
                take=min(share,len(groups[g])-quotas[g],budget);quotas[g]+=take;budget-=take
                if quotas[g]==len(groups[g]):active.remove(g)
                if not budget:break
        for g,n in zip(groups,quotas):out.extend(rng.choice(g,n,replace=False))
    # Reallocate unused class quota without changing partitions.
    if len(out)<min(cap,len(y)):
        remaining=np.setdiff1d(np.arange(len(y)),out);out.extend(rng.choice(remaining,min(cap-len(out),len(remaining)),replace=False))
    return np.sort(np.asarray(out,dtype=np.int64))

def probabilities(pack,x):return pack['model'].predict_proba(x[:,pack['features']])[:,1]

def fit(root):
    if (root/'FROZEN.json').exists() or (root/'TEST_LEDGER.json').exists():raise RuntimeError('frozen experiment exists; preserve it, do not refit')
    train=np.load(root/'train.npz');val=np.load(root/'validation.npz');indices=sample(train['y'],train['family'],train['day']);np.save(root/'sample_indices.npy',indices)
    x=train['X'][indices];y=train['y'][indices];vx=val['X'];vy=val['y'];packs={};results={}
    configs={'dummy':DummyClassifier(strategy='prior'),**{f'tree_d{d}':DecisionTreeClassifier(max_depth=d,min_samples_leaf=20,class_weight='balanced',random_state=SEED) for d in (6,10,14)},'forest32':RandomForestClassifier(n_estimators=32,max_depth=12,min_samples_leaf=10,max_features='sqrt',class_weight='balanced_subsample',random_state=SEED,n_jobs=1),'logistic':make_pipeline(FunctionTransformer(np.log1p),StandardScaler(),LogisticRegression(C=1,class_weight='balanced',max_iter=500,random_state=SEED))}
    def run(name,model,features=None,fitted=False):
        fs=list(range(9)) if features is None else list(features);begin=time.process_time()
        if not fitted:model.fit(x[:,fs],y)
        pack=dict(model=model,features=fs);p=probabilities(pack,vx);threshold=choose([dict(threshold=t,metrics=metrics(vy,p,t)) for t in THRESHOLDS]);pack['threshold']=threshold['threshold'];packs[name]=pack
        path=root/(name+'.joblib');joblib.dump(pack,path,compress=0)
        results[name]=dict(**threshold,fit_and_validation_cpu_s=time.process_time()-begin,model_bytes=path.stat().st_size,features=fs)
        results[name]['metrics']=metrics(vy,p,pack['threshold'],val['family'])
        print(name,results[name],flush=True)
    for name,model in configs.items():run(name,model)
    for alpha in (.0001,.0003):run(f'tree_prune_{alpha}',DecisionTreeClassifier(max_depth=14,min_samples_leaf=20,class_weight='balanced',ccp_alpha=alpha,random_state=SEED))
    for n in (8,16):
        model=copy.deepcopy(packs['forest32']['model']);model.estimators_=model.estimators_[:n];model.n_estimators=n;run(f'forest_prefix{n}',model,fitted=True)
    importance=packs['tree_d14']['model'].feature_importances_;top=sorted(np.argsort(-importance,kind='stable')[:4].tolist());run('tree_top4',DecisionTreeClassifier(max_depth=14,min_samples_leaf=20,class_weight='balanced',random_state=SEED),features=top)
    baseline_names=[n for n in configs if n!='dummy'];baseline=choose([dict(name=n,**results[n]) for n in baseline_names])['name'];b=results[baseline]['metrics']
    eligible=[]
    for n,r in results.items():
        if n=='dummy':continue
        m=r['metrics'];quality=m['targets_met'] if b['targets_met'] else m['recall']>=b['recall']-.02 and m['fpr']<=b['fpr']+.01
        if quality and m['f1']>=b['f1']-.02:eligible.append(n)
    selected=min(eligible,key=lambda n:results[n]['model_bytes']) if eligible else baseline
    # Validation-only fixed-size importance/perturbation workload.
    rng=np.random.default_rng(SEED);vi=np.sort(rng.choice(len(vy),min(10000,len(vy)),replace=False));sub=vx[vi];base=metrics(vy[vi],probabilities(packs[selected],sub),packs[selected]['threshold'])['f1'];ablations={}
    medians=np.median(x,axis=0)
    for i,name in enumerate(NAMES):
        p=sub.copy();p[:,i]=rng.permutation(p[:,i]);perm=metrics(vy[vi],probabilities(packs[selected],p),packs[selected]['threshold'])['f1']
        p=sub.copy();p[:,i]=medians[i];abl=metrics(vy[vi],probabilities(packs[selected],p),packs[selected]['threshold'])['f1'];ablations[name]=dict(permuted_f1=perm,permutation_f1_drop=base-perm,median_replacement_f1=abl)
    benchmark=vx[np.sort(np.random.default_rng(SEED).choice(len(vx),2048,replace=False))];np.savetxt(root/'benchmark.csv',benchmark,delimiter=',',header=','.join(NAMES),comments='',fmt='%.17g')
    frozen=dict(protocol_sha256=hashlib.sha256(Path('docs/research/cicids-csv-first/PROTOCOL.md').read_bytes()).hexdigest(),baseline=baseline,selected=selected,validation_results=results,training_sample_rows=len(y),sample_classes=dict(collections.Counter(map(str,y))),sample_families=dict(collections.Counter(FAMILIES[f] for f in train['family'][indices])),sample_sha256=hashlib.sha256(indices.tobytes()).hexdigest(),sklearn=sklearn.__version__,numpy=np.__version__,importance=dict(zip(NAMES,map(float,importance))),validation_perturbations=ablations,perturbation_rows=len(vi),artifacts={n:hashlib.sha256((root/(n+'.joblib')).read_bytes()).hexdigest() for n in packs},test_performance_accessed=False)
    (root/'FROZEN.json').write_text(json.dumps(frozen,indent=2)+'\n')
    print('FROZEN',baseline,selected,flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);a=p.parse_args();fit(a.cache)
