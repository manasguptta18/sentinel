"""One bounded direct/distilled MLP pair, validation only, no new dependencies."""
from ml import baselines as b
from ml import tune as t
import argparse
import copy
import datetime
import importlib.metadata
import json
from pathlib import Path
import platform
import shutil
import time

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.metrics import log_loss
from sklearn.neural_network import MLPClassifier
from threadpoolctl import threadpool_limits

from ml.unsw import digest, write_json

PROTOCOL = Path(__file__).resolve().parents[1] / 'docs/ml-research/neural/protocol.json'


def configuration():
    return json.loads(PROTOCOL.read_text())


def verify(prepared, baseline, tuning, protocol):
    if protocol['frozen_inputs'] != b.configuration()['inputs']:
        raise ValueError('cannot change inputs or access test artifacts')
    if digest(b.PROTOCOL) != protocol['baseline_protocol_sha256'] or digest(t.PROTOCOL) != protocol['tuning_protocol_sha256']:
        raise ValueError('historical protocol changed')
    b.verify_inputs(prepared, b.configuration())
    for info in protocol['prior_models'].values():
        root = tuning if info['source'] == 'tuning' else baseline
        if digest(root / info['file']) != info['model_sha256'] or digest(root / info['scores']) != info['scores_sha256']:
            raise ValueError('saved model or validation predictions changed')
    for filename, key in [('benchmark-raw.joblib','benchmark_raw_sha256'),
                          ('validation-metadata.csv','validation_metadata_sha256')]:
        if digest(baseline / filename) != protocol[key]:
            raise ValueError('cached validation workload/provenance changed')


def targets(y, teacher=None, fraction=0.):
    y = np.asarray(y)
    if y.ndim != 1 or set(np.unique(y)) - {0, 1} or not 0 <= fraction <= 1:
        raise ValueError('invalid training labels or teacher fraction')
    if fraction == 0:
        return y.astype(np.float64)
    teacher = np.asarray(teacher)
    if teacher.shape != y.shape or not np.isfinite(teacher).all() or np.any((teacher < 0) | (teacher > 1)):
        raise ValueError('teacher targets must align with training rows')
    return (1 - fraction) * y + fraction * teacher


def balanced_weights(y):
    counts = np.bincount(y, minlength=2)
    if len(counts) != 2 or np.any(counts == 0):
        raise ValueError('both training classes required')
    return len(y) / (2 * counts[y])


def expand_batch(matrix, soft, weights):
    """Exactly weighted soft BCE, not rounded teacher pseudo-labels."""
    soft, weights = np.asarray(soft), np.asarray(weights)
    if soft.shape != weights.shape or soft.shape != (matrix.shape[0],):
        raise ValueError('batch shape mismatch')
    if not np.isfinite(soft).all() or np.any((soft < 0) | (soft > 1)) or not np.isfinite(weights).all() or np.any(weights <= 0):
        raise ValueError('invalid soft target/weight')
    n = len(soft)
    return (sparse.vstack((matrix, matrix), format='csr'),
            np.r_[np.zeros(n, dtype=np.int8), np.ones(n, dtype=np.int8)],
            np.r_[weights * (1 - soft), weights * soft])


def inference_copy(model):
    result = copy.deepcopy(model)
    # These are training state, not parameters or learned preprocessing.
    for key in ('_optimizer', 'loss_curve_', 'validation_scores_'):
        result.__dict__.pop(key, None)
    return result


def teacher_worker(prepared, baseline, tuning, output):
    protocol = configuration()
    verify(prepared, baseline, tuning, protocol)
    model = joblib.load(baseline / protocol['prior_models']['forest']['file'])
    matrix = sparse.load_npz(prepared / 'train.npz')
    start, cpu = time.perf_counter(), time.process_time()
    probability = np.concatenate([b.probabilities(model, matrix[i:i+4096]) for i in range(0, matrix.shape[0], 4096)])
    if probability.shape != (156357,) or not np.isfinite(probability).all():
        raise ValueError('invalid training teacher targets')
    np.save(output / 'teacher-training-probabilities.npy', probability)
    write_json(output / 'teacher.json', {
        'target_partition': 'train only', 'rows': len(probability),
        'teacher_sha256': protocol['prior_models']['forest']['model_sha256'],
        'probabilities_sha256': digest(output / 'teacher-training-probabilities.npy'),
        'generation_wall_seconds': time.perf_counter() - start,
        'generation_cpu_seconds': time.process_time() - cpu,
        'process_peak_RSS_MiB': b.peak_mib(), 'temperature': 1., 'test_access': False,
    })


def fit_worker(name, prepared, output):
    protocol = configuration()
    if name not in protocol['variants']:
        raise ValueError('unplanned neural variant')
    b.verify_inputs(prepared, b.configuration())
    x = sparse.load_npz(prepared / 'train.npz')
    y = np.load(prepared / 'train-labels.npy', allow_pickle=False)
    validation = sparse.load_npz(prepared / 'validation.npz')
    validation_y = np.load(prepared / 'validation-labels.npy', allow_pickle=False)
    teacher = None
    if name == 'distilled':
        record = json.loads((output / 'teacher.json').read_text())
        if digest(output / 'teacher-training-probabilities.npy') != record['probabilities_sha256']:
            raise ValueError('teacher targets changed')
        teacher = np.load(output / 'teacher-training-probabilities.npy', allow_pickle=False)
    soft = targets(y, teacher, protocol['variants'][name]['teacher_fraction'])
    weights = balanced_weights(y)
    training = protocol['training']
    batch_size = training['original_rows_per_batch']
    model = MLPClassifier(**protocol['network'], batch_size=2*batch_size)
    rng = np.random.RandomState(training['seed'])
    history, best_model, best_loss, patience_loss, stale = [], None, float('inf'), float('inf'), 0
    start, cpu = time.perf_counter(), time.process_time()
    stop = 'epoch cap'
    for epoch in range(1, training['max_epochs'] + 1):
        order = rng.permutation(len(y))
        online_loss, online_weight = 0., 0.
        for offset in range(0, len(y), batch_size):
            ids = order[offset:offset+batch_size]
            expanded, labels, sw = expand_batch(x[ids], soft[ids], weights[ids])
            # One update for the full paired batch; never split a zero-weight half.
            model.batch_size = len(labels)
            model.partial_fit(expanded, labels, classes=[0,1], sample_weight=sw)
            online_loss += float(model.loss_) * sw.sum()
            online_weight += sw.sum()
        scores = b.probabilities(model, validation)
        loss = float(log_loss(validation_y, scores, labels=[0,1]))
        if not np.isfinite(loss) or not all(np.isfinite(a).all() for a in model.coefs_ + model.intercepts_):
            raise ValueError('nonfinite MLP checkpoint')
        if loss < best_loss:
            best_loss, best_epoch = loss, epoch
            best_model = copy.deepcopy(model)
            joblib.dump(best_model, output / (name + '-training.joblib'), compress=0)
        if loss < patience_loss - training['min_delta']:
            patience_loss, stale = loss, 0
        else:
            stale += 1
        history.append({'epoch': epoch, 'validation_log_loss': loss,
                        'online_minibatch_objective': online_loss / online_weight,
                        'cumulative_fit_and_selection_cpu_seconds': time.process_time() - cpu})
        print(name, 'epoch', epoch, 'validation log loss', loss, flush=True)
        if epoch >= training['min_epochs'] and stale >= training['patience']:
            stop = 'validation patience'
            break
    fit_wall, fit_cpu, peak = time.perf_counter() - start, time.process_time() - cpu, b.peak_mib()
    best_model.batch_size = 2 * batch_size
    joblib.dump(best_model, output / (name + '-training.joblib'), compress=0)
    deployed = inference_copy(best_model)
    before = b.probabilities(best_model, validation)
    after = b.probabilities(deployed, validation)
    if not np.array_equal(before, after):
        raise ValueError('training-state removal changed predictions')
    joblib.dump(deployed, output / (name + '.joblib'), compress=0)
    np.save(output / (name + '-scores.npy'), after)
    parameter_count = sum(a.size for a in deployed.coefs_ + deployed.intercepts_)
    if parameter_count != protocol['parameter_count']:
        raise ValueError('unequal/unplanned network capacity')
    write_json(output / (name + '-fit.json'), {
        'name': name, 'parameter_count': parameter_count, 'weight_dtype': str(deployed.coefs_[0].dtype),
        'layer_shapes': [list(a.shape) for a in deployed.coefs_],
        'epochs': len(history), 'best_epoch': best_epoch, 'best_validation_log_loss': best_loss,
        'stopping_reason': stop, 'history': history, 'training_completed': True,
        'optimization_convergence_claim': False, 'fit_and_epoch_selection_wall_seconds': fit_wall,
        'fit_and_epoch_selection_cpu_seconds': fit_cpu, 'fit_process_peak_RSS_MiB': peak,
        'training_artifact_bytes': (output / (name + '-training.joblib')).stat().st_size,
        'model_bytes': (output / (name + '.joblib')).stat().st_size,
        'model_sha256': digest(output / (name + '.joblib')),
        'scores_sha256': digest(output / (name + '-scores.npy')),
        'deployment_probability_parity': True, 'preprocessing_refitted': False,
        'teacher_target_partition': 'training only' if name == 'distilled' else None,
        'test_access': False,
    })


def gate(point):
    s = configuration()['selection']
    return point['metrics']['recall'] >= s['minimum_recall'] and point['metrics']['fpr'] <= s['maximum_fpr']


def promotion(candidate, tree, rule):
    m, ref = candidate['metrics'], tree['metrics']
    checks = {
        'gate': gate(candidate),
        'macro_f1_gain': m['macro_f1'] >= ref['macro_f1'] + rule['min_macro_f1_gain'],
        'recall_non_degradation': m['recall'] >= ref['recall'],
        'fpr_non_degradation': m['fpr'] <= ref['fpr'],
        'Fuzzers_non_degradation': candidate['family_detection']['Fuzzers']['malicious_recall'] >= tree['family_detection']['Fuzzers']['malicious_recall'],
        'source_fpr_safeguard': all(candidate['source_strata'][s]['fpr'] <= tree['source_strata'][s]['fpr'] + rule['maximum_source_fpr_increase'] for s in tree['source_strata']),
        'pipeline_bytes': candidate['pipeline_bytes'] <= rule['maximum_model_plus_preprocessor_bytes'],
        'pipeline_cpu': candidate['benchmark']['scopes']['pipeline_batch_1']['median_cpu_us_per_row'] <= tree['benchmark']['scopes']['pipeline_batch_1']['median_cpu_us_per_row'] * rule['maximum_pipeline_batch1_cpu_ratio'],
        'inference_RSS': candidate['benchmark']['process_peak_RSS_MiB'] <= tree['benchmark']['process_peak_RSS_MiB'] * rule['maximum_inference_peak_rss_ratio'],
    }
    return {'passed': all(checks.values()), 'checks': checks}


def fuzzers_diagnostics(output, metadata, target, points, champions):
    fuzz, normal = metadata.attack_cat.eq('Fuzzers').to_numpy(), target == 0
    shared = set(metadata.loc[fuzz,'feature_group']) & set(metadata.loc[normal,'feature_group'])
    scores = {n: np.load(output / (n + '-scores.npy'), allow_pickle=False) for n in champions}
    details, missed = {}, {}
    for name, values in scores.items():
        selected = next(p for p in points if p['id'] == champions[name])
        threshold = selected['threshold']
        missed[name] = fuzz & (values < threshold)
        details[name] = {
            'selected_threshold': threshold, 'missed_Fuzzers': int(missed[name].sum()),
            'score_quantiles_Fuzzers': np.quantile(values[fuzz],[0,.1,.25,.5,.75,.9,1]).tolist(),
            'score_quantiles_Normal': np.quantile(values[normal],[0,.1,.25,.5,.75,.9,1]).tolist(),
            'Fuzzers_score_mass_0.5_to_0.6': int(np.sum(fuzz & (values >= .5) & (values < .6))),
            'Fuzzers_recall_at_fixed_threshold': {str(th): float(np.mean(values[fuzz] >= th)) for th in (.5,.6)},
            'Normal_FPR_at_fixed_threshold': {str(th): float(np.mean(values[normal] >= th)) for th in (.5,.6)},
            'validation_teacher_probability_MAE': {
                'Fuzzers': float(np.mean(np.abs(values[fuzz]-scores['forest'][fuzz]))),
                'Normal': float(np.mean(np.abs(values[normal]-scores['forest'][normal])))},
        }
    return {'Fuzzers_rows': int(fuzz.sum()), 'Normal_rows': int(normal.sum()),
            'Fuzzers_rows_in_exact_input_groups_also_Normal': int(metadata.loc[fuzz,'feature_group'].isin(shared).sum()),
            'shared_Fuzzers_Normal_input_groups': len(shared), 'models': details,
            'missed_by_both_MLPs': int(np.sum(missed['direct'] & missed['distilled'])),
            'direct_missed_distilled_detected': int(np.sum(missed['direct'] & ~missed['distilled'])),
            'direct_detected_distilled_missed': int(np.sum(~missed['direct'] & missed['distilled'])),
            'note': 'descriptive validation-only diagnostics; paired selected thresholds can differ; fixed0.5/0.6 rows separate threshold effect; no feature/weight retuning or causal claim',
            'test_access': False}


def run(prepared, baseline, tuning, output):
    protocol = configuration()
    verify(prepared, baseline, tuning, protocol)
    if output.exists():
        raise ValueError('output must be new; preserve earlier experiments')
    output.mkdir(parents=True)
    write_json(output / 'protocol.json', protocol)
    write_json(output / 'run-start.json', {
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'protocol_sha256': digest(PROTOCOL),
        'code_sha256': digest(Path(__file__)), 'helpers_sha256': digest(Path(b.__file__)),
        'python': platform.python_version(), 'platform': platform.platform(),
        'packages': {p:importlib.metadata.version(p) for p in ('numpy','pandas','scipy','scikit-learn','joblib','threadpoolctl')},
        'cpu_model': next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')),
        'cpu_quota': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'memory_limit_bytes': Path('/sys/fs/cgroup/memory.max').read_text().strip(), 'test_access': False,
    })
    for filename in ('benchmark-raw.joblib','validation-metadata.csv'):
        shutil.copy2(baseline / filename, output / filename)
    for name, info in protocol['prior_models'].items():
        root = tuning if info['source'] == 'tuning' else baseline
        shutil.copy2(root / info['file'], output / (name + '.joblib'))
        shutil.copy2(root / info['scores'], output / (name + '-scores.npy'))
    extra = ('--baseline',str(baseline),'--tuning',str(tuning))
    print('Generate teacher targets from training rows only', flush=True)
    b.run_worker('teacher-worker','forest',prepared,output,module='ml.neural',extra_args=extra)
    fits = {}
    for name in ('direct','distilled'):
        print('Train', name, flush=True)
        b.run_worker('fit-worker',name,prepared,output,module='ml.neural',extra_args=extra)
        fits[name] = json.loads((output / (name + '-fit.json')).read_text())
        print(name, 'completed epochs',fits[name]['epochs'],'best',fits[name]['best_epoch'],flush=True)
    target = np.load(prepared / 'validation-labels.npy',allow_pickle=False)
    points, champions = [], {}
    for name in ('direct','distilled','logistic','tree','forest'):
        scores = np.load(output / (name + '-scores.npy'),allow_pickle=False)
        for threshold in protocol['thresholds']:
            points.append({'id':name+'@'+str(threshold),'candidate':name,'threshold':threshold,
                           'model_bytes':(output/(name+'.joblib')).stat().st_size,
                           'pipeline_bytes':(output/(name+'.joblib')).stat().st_size+(prepared/'preprocessor.joblib').stat().st_size,
                           'metrics':b.metrics(target,scores,threshold=threshold)})
        candidates = [p for p in points if p['candidate']==name]
        eligible = [p for p in candidates if gate(p)]
        champions[name] = min(eligible or candidates,key=t.quality_key)['id']
    metadata = pd.read_csv(output/'validation-metadata.csv')
    required = set(champions.values()) | set(protocol['benchmark']['required_fixed_points'])
    records = {}
    for number, point_id in enumerate(sorted(required)):
        point = next(p for p in points if p['id']==point_id)
        label = 'measured'+str(number)
        shutil.copy2(output/(point['candidate']+'.joblib'),output/(label+'.joblib'))
        print('Benchmark',point_id,flush=True)
        b.run_worker('benchmark-worker',label,prepared,output,module='ml.neural',
                     extra_args=(*extra,'--threshold',str(point['threshold'])))
        records[point_id] = t.detailed(point,output,target,metadata)
        records[point_id]['benchmark'] = json.loads((output/(label+'-benchmark.json')).read_text())
    leading = records[protocol['selection']['leading_candidate']]
    promotions = {name:promotion(records[champions[name]],leading,protocol['selection']['neural_promotion']) for name in fits}
    passed = [records[champions[n]] for n in fits if promotions[n]['passed']]
    winner = min(passed,key=lambda x:(x['metrics']['fpr'],-x['metrics']['recall'],-x['metrics']['macro_f1'],x['pipeline_bytes'],x['candidate']))['id'] if passed else leading['id']
    write_json(output/'fuzzers.json',fuzzers_diagnostics(output,metadata,target,points,champions))
    write_json(output/'threshold-results.json',points)
    write_json(output/'results.json',{
        'schema':'sentinel.bounded-neural-results.v1','protocol_sha256':digest(PROTOCOL),
        'fits':fits,'champions':champions,'measured_points':records,'promotion_checks':promotions,
        'recommended':winner,'leading_tree_preserved':True,'new_neural_training_runs':2,
        'parameter_counts_identical':fits['direct']['parameter_count']==fits['distilled']['parameter_count'],
        'final_test':{'arrays_opened':False,'predictions':0,'performance_consumed':False},
        'preprocessing_refitted':False,'RF_retrained':False})
    print('Recommended',winner,'promotion checks',promotions,flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('run','teacher-worker','fit-worker','benchmark-worker'))
    for field in ('prepared','baseline','tuning','output'):
        parser.add_argument('--'+field,type=Path,required=True)
    parser.add_argument('--model')
    parser.add_argument('--threshold',type=float,default=.5)
    args = parser.parse_args()
    if args.action=='run':
        run(args.prepared.resolve(),args.baseline.resolve(),args.tuning.resolve(),args.output.resolve())
    else:
        b.setup_worker()
        with threadpool_limits(limits=1):
            if args.action=='teacher-worker':teacher_worker(args.prepared,args.baseline,args.tuning,args.output)
            elif args.action=='fit-worker':fit_worker(args.model,args.prepared,args.output)
            else:b.benchmark(args.model,args.prepared,args.output,b.configuration(),threshold=args.threshold)


if __name__=='__main__':
    main()
