"""Verify the fixed native tree against frozen Python on train/validation only. No fitting."""
from ml import baselines as b
import argparse
import io
import json
from pathlib import Path
import subprocess

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from threadpoolctl import threadpool_limits
from ml.cpp_export import load_frozen, plan, header, ROOT
from ml.unsw import FEATURES, FILES, digest, write_json


def native(binary, text, encoded=False):
    command=[str(binary)] if encoded else [str(binary),'-']
    result=subprocess.run(command,input=text,text=True,capture_output=True,timeout=60)
    if result.returncode:raise ValueError(result.stderr)
    return np.loadtxt(io.StringIO(result.stdout),delimiter=',',skiprows=0 if encoded else 1,ndmin=2)


def compare(actual, expected, model):
    scores=model.predict_proba(expected)
    leaf=model.apply(expected)
    target=np.column_stack((scores,(scores[:,1]>=.6).astype(int),leaf))
    if not np.array_equal(actual,target):
        mismatch=np.flatnonzero(np.any(actual!=target,axis=1))
        raise ValueError(f'parity mismatch {len(mismatch)} rows; first {mismatch[:5].tolist()}; native {actual[mismatch[0]]}; Python {target[mismatch[0]]}')
    return len(actual)


def csv(frame, columns):
    return frame.loc[:,columns].to_csv(index=False,float_format='%.17g',lineterminator='\n')


def allowed_rows(data, prepared):
    # Inspect split metadata only. Exclude final-test rows BEFORE constructing any feature frame.
    metadata=pd.read_csv(prepared/'assignments.csv')
    protocol=json.loads((ROOT/'docs/ml-research/unsw-audit/protocol.json').read_text())
    if digest(prepared/'assignments.csv')!=protocol['assignments_sha256']:raise ValueError('split assignment drift')
    pins=json.loads((ROOT/'ml/unsw_sources.json').read_text())
    frames=[];partitions=[]
    for filename in FILES:
        pin=next(p for p in pins if p['file']==filename)
        if digest(data/filename)!=pin['sha256']:raise ValueError('source pin mismatch')
        selected=metadata.loc[metadata.source_file.eq(filename)&metadata.partition.isin(('train','validation'))]
        wanted=set(selected.source_row.astype(int))
        frame=pd.read_csv(data/filename,encoding='utf-8-sig',keep_default_na=False,
                          skiprows=lambda i:i!=0 and i not in wanted,usecols=['id',*FEATURES])
        if frame.id.tolist()!=selected.id.tolist():raise ValueError('assignment/source order mismatch')
        frames.append(frame.loc[:,FEATURES]);partitions.extend(selected.partition)
    return pd.concat(frames,ignore_index=True),np.array(partitions)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kit',type=Path,required=True);p.add_argument('--binary',type=Path,required=True)
    p.add_argument('--driver',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--data',type=Path);p.add_argument('--prepared',type=Path)
    args=p.parse_args();b.setup_worker()
    model,prep=load_frozen(args.kit);description=plan(model,prep);cols=description['required_raw'];used=description['required_encoded']
    if header(model,prep,description)!=(ROOT/'inference/generated_tree.hpp').read_text():raise ValueError('export drift')
    if description!=json.loads((ROOT/'docs/ml-research/native/FEATURE_PLAN.json').read_text()):raise ValueError('feature-plan drift')
    counts={};boundary=[]
    with threadpool_limits(limits=1):
        if args.data:
            if not args.prepared:p.error('--data requires --prepared')
            frame,partitions=allowed_rows(args.data,args.prepared)
        else:
            manifest=json.loads((ROOT/'docs/ml-research/final/artifact-manifest.json').read_text())
            if digest(args.kit/'benchmark-raw.joblib')!=manifest['files']['benchmark-raw.joblib']['sha256']:raise ValueError('workload pin mismatch')
            frame=joblib.load(args.kit/'benchmark-raw.joblib');partitions=np.array(['validation']*len(frame))
        if args.prepared:
            for partition in ('train','validation'):
                expected=sparse.load_npz(args.prepared/(partition+'.npz'))
                actual=prep.transform(frame.loc[partitions==partition]).tocsr()
                if actual.shape!=expected.shape or (actual!=expected).nnz:raise ValueError('frozen encoded matrix mismatch: '+partition)
        # Small bounded batches, no final-test arrays opened. Numeric CSV round-trips binary64.
        leaves=set();witness={};encoded_samples=[]
        for start in range(0,len(frame),4096):
            batch=frame.iloc[start:start+4096];encoded=prep.transform(batch).astype(np.float32).tocsr()
            actual=native(args.binary,csv(batch,cols))
            compare(actual,encoded,model)
            for group in ('train','validation'):counts[group]=counts.get(group,0)+int(np.sum(partitions[start:start+len(batch)]==group))
            dense=encoded.toarray();path=model.decision_path(encoded).tocsc()
            for node in range(model.tree_.node_count):
                if node not in witness:
                    indices=path.indices[path.indptr[node]:path.indptr[node+1]]
                    if len(indices):witness[node]=dense[indices[0]].copy()
            leaves.update(actual[:,3].astype(int))
        # Three float32 neighbours around every original double split using real path witnesses.
        reached=0
        for node in np.flatnonzero(model.tree_.feature>=0):
            if int(node) not in witness:continue
            threshold=model.tree_.threshold[node];center=np.float32(threshold)
            for value in (np.nextafter(center,np.float32(-np.inf)),center,np.nextafter(center,np.float32(np.inf))):
                row=witness[int(node)].copy();row[model.tree_.feature[node]]=value;boundary.append(row)
                reached+=int(model.decision_path(sparse.csr_matrix(row.reshape(1,-1))).toarray()[0,node]!=0)
        boundary=np.array(boundary,dtype=np.float32)
        actual=native(args.driver,'\n'.join(' '.join(format(float(v),'.9g') for v in row[used]) for row in boundary)+'\n',True)
        compare(actual,sparse.csr_matrix(boundary),model)
        # Required-raw preprocessing cases, independent missing fields, unknown/exact-case categories,
        # quoted commas/quotes, numeric raw values near transformed thresholds.
        cases=[frame.iloc[0].copy()]
        for spec in description['specs']:
            if spec['kind']=='numeric':
                r=frame.iloc[0].copy();r[spec['raw']]=np.nan;cases.append(r)
                for node in np.flatnonzero(model.tree_.feature==spec['encoded_index']):
                    v=np.float32(model.tree_.threshold[node])
                    for f in (np.nextafter(v,np.float32(-np.inf)),v,np.nextafter(v,np.float32(np.inf))):
                        r=frame.iloc[0].copy();r[spec['raw']]=float(f)*spec['scale']+spec['mean'];cases.append(r)
            else:
                for value in (spec['category'],spec['category'].upper(),'unknown','x,y','x"y',''):
                    r=frame.iloc[0].copy();r[spec['raw']]=value;cases.append(r)
        special=pd.DataFrame(cases).reset_index(drop=True)
        compare(native(args.binary,csv(special,cols)),prep.transform(special),model)
    report={'schema':'sentinel.native-parity.v1','model_sha256':description['model_sha256'],'counts':counts,
            'probability_comparison':'exact binary64 equality of both classes after decimal roundtrip',
            'label_threshold':.6,'leaf_id_comparison':'exact','mismatches':0,'observed_leaves':len(leaves),
            'node_witnesses':len(witness),'encoded_boundary_cases':len(boundary),'boundary_cases_reaching_target_node':reached,
            'raw_preprocessing_cases':len(special),'test_rows_accessed':0,'test_arrays_opened':False,
            'header_matches_frozen_export':True,'full_train_validation_run':bool(args.data),
            'assignment_sha256':digest(args.prepared/'assignments.csv') if args.prepared else None}
    write_json(args.output,report);print(json.dumps(report))


if __name__=='__main__':main()
