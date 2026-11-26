"""Validation selects once; test metrics are computed only after a durable freeze."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import warnings

from common import ECO, FEATURES, sha256, write_json
from protocol import validate, sample
from train import make_models

EVALUATION_CAP = 200000


def metrics(y, prediction, scores, weights=None):
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, f1_score, average_precision_score
    matrix = confusion_matrix(y,prediction,labels=[0,1],sample_weight=weights)
    tn,fp,fn,tp = [float(v) for v in matrix.ravel()]
    precision,recall,_,support = precision_recall_fscore_support(y,prediction,labels=[0,1],zero_division=0,sample_weight=weights)
    both = len(set(y)) == 2
    return {'macro_f1':float(f1_score(y,prediction,labels=[0,1],average='macro',zero_division=0,sample_weight=weights)),
            'malicious_precision':float(precision[1]),'malicious_recall':float(recall[1]) if tp+fn else None,
            'pr_auc_ap':float(average_precision_score(y,scores,sample_weight=weights)) if both else None,
            'false_positive_rate':fp/(tn+fp) if tn+fp else None,
            'class_support':{'0':float(support[0]),'1':float(support[1])},
            'confusion_matrix':matrix.tolist(),'confusion_order':['Benign','Malicious'],
            'pr_auc_note':'average precision; null when either class is absent'}


def read_rows(dataset, protocol, partition, groups, ids=None):
    rows=[]
    with open(dataset) as source:
        for row in csv.DictReader(source):
            if protocol['assignments'][row['session']] == partition and (ids is None or row['row_id'] in ids):
                if len(rows) >= EVALUATION_CAP:
                    raise ValueError('partition exceeds bounded evaluation memory budget; no evaluation sampling allowed')
                rows.append(([float(row[n]) for n in FEATURES],int(row['label']),groups[row['session']],row['row_id']))
    # Explicit per-partition row bound, followed by predict batches of 4096.
    return rows


def score(model, rows, indices):
    import numpy as np
    predictions=[];scores=[]
    for start in range(0,len(rows),4096):
        x=np.asarray([r[0] for r in rows[start:start+4096]],dtype=np.float32)[:,indices]
        predictions.extend(map(int,model.predict(x)))
        scores.extend(map(float,model.predict_proba(x)[:,list(model.classes_).index(1)]))
    y=[r[1] for r in rows];counts=Counter(r[2] for r in rows)
    grouped={}
    for group in sorted(counts):
        ix=[i for i,r in enumerate(rows) if r[2]==group]
        grouped[group]=metrics([y[i] for i in ix],[predictions[i] for i in ix],[scores[i] for i in ix])
    weights=[1/counts[r[2]] for r in rows]
    return {'pooled':metrics(y,predictions,scores),'equal_group':metrics(y,predictions,scores,weights),'groups':grouped}


def diagnose(rows, train_rows):
    import numpy as np
    result={}
    for tier,names in [('Eco',ECO),('Precision',FEATURES)]:
        ix=[FEATURES.index(n) for n in names]
        train_signatures={tuple(r[0][i] for i in ix) for r in train_rows}
        by_vector=defaultdict(Counter)
        known=0
        for x,label,_,_ in rows:
            vector=tuple(x[i] for i in ix);by_vector[vector][label]+=1
            known+=vector in train_signatures
        result[tier]={'rows':len(rows),'distinct_vectors':len(by_vector),
                      'rows_with_training_feature_vector':known,
                      'conflicting_vector_groups':sum(len(c)>1 for c in by_vector.values()),
                      'minimum_errors_for_any_deterministic_classifier_on_these_features':sum(min(c[0],c[1]) for c in by_vector.values())}
    result['group_features']={}
    for group in sorted({r[2] for r in rows}):
        selected=[r for r in rows if r[2]==group]
        x=np.asarray([r[0] for r in selected])
        result['group_features'][group]={'support':dict(Counter(str(r[1]) for r in selected)),
            'feature_quantiles_p10_p50_p90':{name:np.quantile(x[:,i],[.1,.5,.9]).tolist() for i,name in enumerate(FEATURES)}}
    return result


def run(dataset, protocol_path, output):
    import numpy as np
    import sklearn
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    if (output/'results.json').exists() or (output/'selection.json').exists():
        raise ValueError('evaluation paths must be new; final test cannot be rerun or selection overwritten')
    protocol=json.loads(Path(protocol_path).read_text())
    groups,_=validate(dataset,protocol)
    ids,sampling=sample(dataset,protocol,groups)
    train_rows=read_rows(dataset,protocol,'train',groups,ids)
    validation=read_rows(dataset,protocol,'validation',groups)
    models={};validation_results={};warning_log={}
    for tier,names in [('Eco',ECO),('Precision',FEATURES)]:
        indices=[FEATURES.index(n) for n in names]
        x=np.asarray([r[0] for r in train_rows],dtype=np.float32)[:,indices]
        y=np.asarray([r[1] for r in train_rows],dtype=np.int64)
        for name,model in make_models().items():
            key=tier+'/'+name
            with warnings.catch_warnings(record=True) as observed:
                warnings.simplefilter('always');model.fit(x,y)
            warning_log[key]=[str(w.message) for w in observed]
            validation_results[key]=score(model,validation,indices)
            models[key]=(model,indices)
    order=[tier+'/'+name for tier in ('Eco','Precision') for name in make_models()]
    selected=max(order,key=lambda key:(validation_results[key]['equal_group']['macro_f1'],-order.index(key)))
    selection={'schema':'sentinel.validation-selection.v1','protocol_sha256':sha256(protocol_path),
               'dataset_sha256':sha256(dataset),'selected':selected,'validation':validation_results,
               'sampling':sampling,'fit_warnings':warning_log,
               'sklearn_version':sklearn.__version__,'numpy_version':np.__version__,
               'test_access':'test feature rows have not been loaded or evaluated'}
    # Persist selection before opening test features. Exclusive mode prevents overwrite.
    with (output/'selection.json').open('x') as destination:
        destination.write(json.dumps(selection,sort_keys=True,indent=2,allow_nan=False)+'\n')
        destination.flush()
        import os
        os.fsync(destination.fileno())
    test=read_rows(dataset,protocol,'test',groups)
    results={'schema':'sentinel.real-feasibility.v2','protocol_sha256':sha256(protocol_path),
             'selection_sha256':sha256(output/'selection.json'),'dataset_sha256':sha256(dataset),
             'selected':selected,'test':{key:score(model,test,ix) for key,(model,ix) in models.items()},
             'validation_diagnostics':diagnose(validation,train_rows),'test_diagnostics':diagnose(test,train_rows)}
    write_json(output/'results.json',results)
    print(json.dumps({'selected':selected,'test':results['test'][selected]['pooled']}))
    return results


def main():
    parser=argparse.ArgumentParser()
    for name in ('dataset','protocol','output'):parser.add_argument('--'+name,required=True)
    args=parser.parse_args();run(args.dataset,args.protocol,args.output)


if __name__=='__main__':main()
