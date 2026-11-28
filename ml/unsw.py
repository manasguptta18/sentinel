"""Acquire, audit and preprocess prepared UNSW tables. No classifier training."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import time
import urllib.request

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

CATEGORICAL = ('proto','service','state')
FEATURES = tuple(('dur proto service state spkts dpkts sbytes dbytes rate sttl dttl sload dload sloss dloss '
 'sinpkt dinpkt sjit djit swin stcpb dtcpb dwin tcprtt synack ackdat smean dmean trans_depth response_body_len '
 'ct_srv_src ct_state_ttl ct_dst_ltm ct_src_dport_ltm ct_dst_sport_ltm ct_dst_src_ltm is_ftp_login ct_ftp_cmd '
 'ct_flw_http_mthd ct_src_ltm ct_srv_dst is_sm_ips_ports').split())
NUMERIC = tuple(c for c in FEATURES if c not in CATEGORICAL)
COLUMNS = ('id',*FEATURES,'attack_cat','label')
CATEGORIES = ('Normal','Fuzzers','Analysis','Backdoor','DoS','Exploits','Generic','Reconnaissance','Shellcode','Worms')
FILES = ('UNSW_NB15_training-set.csv','UNSW_NB15_testing-set.csv')


def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(1024**2),b''):h.update(block)
    return h.hexdigest()


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n')


def acquire(output):
    """Pinned redistributions; cached files checked, no credentials or models used."""
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    sources=json.loads(Path(__file__).with_name('unsw_sources.json').read_text())
    for record in sources:
        target=output/record['file']
        if not target.exists():
            partial=target.with_suffix('.part')
            deadline=time.monotonic()+120
            try:
                with urllib.request.urlopen(record['url'],timeout=30) as response,partial.open('wb') as f:
                    for block in iter(lambda:response.read(1024**2),b''):
                        f.write(block)
                        if f.tell()>record['bytes'] or time.monotonic()>deadline:raise ValueError('pinned byte/time budget exceeded')
                if partial.stat().st_size!=record['bytes'] or digest(partial)!=record['sha256']:
                    raise ValueError('download digest/size mismatch')
                partial.rename(target)
            finally:
                if partial.exists():partial.unlink()
        if target.stat().st_size!=record['bytes'] or digest(target)!=record['sha256']:
            raise ValueError('cached source differs from pin')
    return sources


def normalized_digest(path):
    h=hashlib.sha256()
    with Path(path).open(encoding='utf-8-sig',newline=None) as stream:
        for line in stream:h.update(line.encode('utf-8'))
    return h.hexdigest()


def read_table(path):
    frame=pd.read_csv(path,encoding='utf-8-sig',keep_default_na=False)
    if tuple(frame.columns)!=COLUMNS:raise ValueError('unexpected45-column schema/order')
    if frame.isna().any().any() or frame.eq('').any().any():raise ValueError('missing/blank source value')
    for c in ('id','label',*NUMERIC):
        frame[c]=pd.to_numeric(frame[c],errors='raise')
        if not np.isfinite(frame[c].to_numpy(dtype=np.float64)).all():raise ValueError('nonfinite number')
    if frame.id.duplicated().any() or not frame.id.ge(1).all():raise ValueError('invalid/repeated source ID')
    if not frame.label.isin((0,1)).all():raise ValueError('invalid binary label')
    if not frame.attack_cat.isin(CATEGORIES).all():raise ValueError('unknown attack category')
    if not frame.label.eq(frame.attack_cat.ne('Normal').astype(int)).all():raise ValueError('label/category conflict')
    return frame


def patterns(frame):
    """SHA256 of canonical ordered raw inputs, never ID/label/family/source."""
    columns=[]
    for c in FEATURES:
        if c in CATEGORICAL:columns.append(frame[c].astype(str).to_numpy())
        else:columns.append(np.array([float(v).hex() if float(v)!=0 else '0x0.0p+0' for v in frame[c]],dtype=object))
    return np.array([hashlib.sha256(json.dumps(row,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()
                     for row in zip(*columns)])


def split_groups(frame,groups):
    """New prepared-benchmark split, not an inferred chronological/source split."""
    folds=np.array([int(hashlib.sha256(('20261128:'+g).encode()).hexdigest()[:8],16)%5
                    for g in groups],dtype=np.int8)
    parts=np.where(folds==0,'test',np.where(folds==1,'validation','train'))
    ownership=pd.DataFrame({'group':groups,'partition':parts}).groupby('group').partition.nunique()
    if folds.min()<0 or ownership.max()!=1:raise ValueError('group isolation failed')
    for part in ('train','validation','test'):
        if set(frame.loc[parts==part,'label'])!={0,1}:raise ValueError('missing class support')
    return parts


def make_preprocessor():
    # Float64 sparse baseline is explicit. Float32/quantized inputs are later comparisons.
    numeric=Pipeline([('impute',SimpleImputer(strategy='median')),('scale',StandardScaler())])
    return ColumnTransformer([('numeric',numeric,list(NUMERIC)),
        ('categorical',OneHotEncoder(handle_unknown='ignore',sparse_output=True,dtype=np.float64),list(CATEGORICAL))],
        remainder='drop',sparse_threshold=1.0,verbose_feature_names_out=True)


def prepare(data,output):
    data=Path(data).resolve();output=Path(output).resolve()
    if output.exists():raise ValueError('output must be new')
    pins=json.loads(Path(__file__).with_name('unsw_sources.json').read_text())
    for pin in pins:
        if digest(data/pin['file'])!=pin['sha256']:raise ValueError('source digest mismatch')
    frames=[read_table(data/name) for name in FILES]
    witnesses=[read_table(data/'figshare-training.csv'),read_table(data/'witness-UNSW_NB15.csv')]
    normalized_hashes=[]
    for original,witness,a,b in zip(FILES,('figshare-training.csv','witness-UNSW_NB15.csv'),frames,witnesses):
        pd.testing.assert_frame_equal(a,b,check_exact=True)
        value=normalized_digest(data/original)
        if value!=normalized_digest(data/witness):raise ValueError('normalized text differs across sources')
        normalized_hashes.append(value)
    source_stats={}
    for name,f in zip(FILES,frames):
        source_stats[name]={'rows':len(f),'class_counts':f.label.value_counts().sort_index().to_dict(),
            'family_counts':f.attack_cat.value_counts().to_dict(),'missing_cells':int(f.isna().sum().sum()),
            'full_row_duplicates':int(f.duplicated().sum()),'duplicates_without_id':int(f.drop(columns='id').duplicated().sum()),
            'service_dash_count':int(f.service.eq('-').sum())}
    frame=pd.concat(frames,ignore_index=True)
    frame['source_file']=np.repeat(FILES,[len(f) for f in frames])
    frame['source_row']=np.concatenate([np.arange(1,len(f)+1) for f in frames])
    groups=patterns(frame)
    stats=pd.DataFrame({'group':groups,'label':frame.label}).groupby('group').label.agg(['size','nunique'])
    common=set(groups[:len(frames[0])])&set(groups[len(frames[0]):])
    parts=split_groups(frame,groups)
    output.parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix='.unsw-',dir=output.parent))
    try:
        assignments=pd.DataFrame({'source_file':frame.source_file,'source_row':frame.source_row,'id':frame.id,
            'feature_group':groups,'partition':parts})
        assignments.to_csv(stage/'assignments.csv',index=False,lineterminator='\n')
        preprocessing=make_preprocessor()
        preprocessing.fit(frame.loc[parts=='train',list(FEATURES)])
        names=preprocessing.get_feature_names_out().tolist()
        split_stats={}
        for part in ('train','validation','test'):
            selected=frame.loc[parts==part]
            matrix=preprocessing.transform(selected[list(FEATURES)])
            if not sparse.issparse(matrix) or not np.isfinite(matrix.data).all():raise ValueError('invalid transformed matrix')
            matrix=matrix.tocsr();matrix.eliminate_zeros();matrix.sort_indices()
            sparse.save_npz(stage/(part+'.npz'),matrix)
            np.save(stage/(part+'-labels.npy'),selected.label.to_numpy(dtype=np.int8))
            split_stats[part]={'rows':len(selected),'class_counts':selected.label.value_counts().sort_index().to_dict(),
                'family_counts':selected.attack_cat.value_counts().to_dict(),'groups':int(len(set(groups[parts==part]))),
                'shape':list(matrix.shape),'dtype':str(matrix.dtype),'nnz':int(matrix.nnz),
                'unknown_categories':{c:int((~selected[c].isin(frame.loc[parts=='train',c])).sum()) for c in CATEGORICAL},
                'matrix_sha256':digest(stage/(part+'.npz'))}
        joblib.dump(preprocessing,stage/'preprocessor.joblib')
        examples=pd.concat([frame.loc[(parts=='train')&frame.label.eq(label)].head(2) for label in (0,1)])
        examples[['source_file','source_row',*COLUMNS]].to_csv(stage/'example-rows.csv',index=False,lineterminator='\n')
        report={'schema':'sentinel.unsw-prepared-audit.v1','source_files':source_stats,'columns':list(COLUMNS),
            'features':list(FEATURES),'numeric':list(NUMERIC),'categorical':list(CATEGORICAL),
            'total_rows':len(frame),'class_counts':frame.label.value_counts().sort_index().to_dict(),
            'unique_input_patterns':len(stats),'duplicate_inputs_beyond_first':len(frame)-len(stats),
            'conflicting_binary_patterns':int((stats['nunique']>1).sum()),
            'rows_in_conflicting_patterns':int(stats.loc[stats['nunique']>1,'size'].sum()),
            'cross_source_patterns':len(common),'cross_source_rows':[int(np.isin(g,list(common)).sum()) for g in (groups[:len(frames[0])],groups[len(frames[0]):])],
            'is_ftp_login_values':frame.is_ftp_login.value_counts().sort_index().to_dict(),
            'source_semantic_crosschecks':[True,True],'normalized_text_sha256':normalized_hashes,
            'combined_full_row_duplicates':int(frame[list(COLUMNS)].duplicated().sum()),
            'combined_duplicates_without_id':int(frame[list(FEATURES)+['attack_cat','label']].duplicated().sum()),
            'all_numeric_finite':True,'blank_cells':int(frame[list(COLUMNS)].eq('').sum().sum()),'splits':split_stats,'split_group_overlap':0,
            'split_policy':'new label-blind salted-SHA256 input-pattern groups; modulo5 fold0 test,fold1 validation,fold2..4 train; salt20261128; conflicting labels retained together',
            'assignments_sha256':digest(stage/'assignments.csv'),'preprocessor_fit_partition':'train only',
            'output_feature_names':names,'models_trained':False,'preprocessing_fitted':True,
            'readiness':'prepared-table compression benchmark only; session/device independence and temporal leakage not established',
            'authenticity':'Publisher403. Pinned third-party replicas cross-checked against independent distributions; no publisher-authenticated checksum/official byte equivalence claimed.'}
        write_json(stage/'audit.json',report);stage.rename(output);return report
    except BaseException:
        shutil.rmtree(stage);raise


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=('acquire','prepare'))
    parser.add_argument('--data',required=True);parser.add_argument('--output')
    args=parser.parse_args()
    if args.action=='acquire':acquire(args.data)
    else:
        if not args.output:parser.error('--output required for prepare')
        r=prepare(args.data,args.output);print(json.dumps({'rows':r['total_rows'],'splits':r['splits'],'models_trained':False}))


if __name__=='__main__':main()
