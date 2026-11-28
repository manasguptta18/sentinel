"""Small predeclared validation-only LR/Tree experiment; preserve the saved RF."""
from ml import baselines as b  # fixes thread environment before scientific imports
import argparse
from collections import Counter
import datetime
import importlib.metadata
import json
from pathlib import Path
import platform
import shutil
import time
import warnings

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.exceptions import ConvergenceWarning
from threadpoolctl import threadpool_limits

from ml.unsw import digest, write_json

PROTOCOL = Path(__file__).resolve().parents[1] / 'docs/ml-research/tuning/protocol.json'


def configuration():
    return json.loads(PROTOCOL.read_text())


def verify(prepared, baseline, protocol):
    if digest(b.PROTOCOL) != protocol['baseline_protocol_sha256']:
        raise ValueError('historical baseline protocol changed')
    if protocol['frozen_inputs'] != b.configuration()['inputs']:
        raise ValueError('tuning attempted to change data/preprocessing')
    b.verify_inputs(prepared, b.configuration())
    for name, expected in protocol['previous_model_hashes'].items():
        if digest(baseline / (name + '.joblib')) != expected:
            raise ValueError('saved baseline model changed')
    for name, key in [('benchmark-raw.joblib', 'cached_benchmark_raw_sha256'),
                      ('validation-metadata.csv', 'cached_validation_metadata_sha256')]:
        if digest(baseline / name) != protocol[key]:
            raise ValueError('cached validation provenance/workload changed')


def fit_worker(name, prepared, output):
    candidate = configuration()['candidates'][name]
    if candidate['reuse'] is not None:
        raise ValueError('do not refit a reused model')
    b.verify_inputs(prepared, b.configuration())
    matrix = sparse.load_npz(prepared / 'train.npz')
    target = np.load(prepared / 'train-labels.npy', allow_pickle=False)
    model = b.FACTORIES[candidate['family']](**candidate['params'])
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        wall, cpu = time.perf_counter(), time.process_time()
        model.fit(matrix, target)
        fit_wall, fit_cpu = time.perf_counter() - wall, time.process_time() - cpu
    report = {'candidate': name, 'family': candidate['family'], 'reused': False,
              'parameters': model.get_params(), 'fit_wall_seconds': fit_wall,
              'fit_cpu_seconds': fit_cpu, 'fit_peak_RSS_MiB': b.peak_mib(),
              'fit_memory_method': 'Linux current-executable VmHWM',
              'converged': not any(issubclass(w.category, ConvergenceWarning) for w in caught),
              'warnings': [str(w.message) for w in caught]}
    artifact = output / (name + '.joblib')
    joblib.dump(model, artifact, compress=0)
    validation = sparse.load_npz(prepared / 'validation.npz')
    np.save(output / (name + '-scores.npy'), b.probabilities(model, validation))
    report.update({'model_bytes': artifact.stat().st_size, 'model_sha256': digest(artifact),
                   'scores_sha256': digest(output / (name + '-scores.npy')),
                   'node_count': int(model.tree_.node_count) if hasattr(model, 'tree_') else 0,
                   'realized_depth': int(model.tree_.max_depth) if hasattr(model, 'tree_') else None,
                   'iterations': model.n_iter_.tolist() if hasattr(model, 'n_iter_') else None})
    write_json(output / (name + '-fit.json'), report)


def reuse(name, prepared, baseline, output, protocol):
    candidate = protocol['candidates'][name]
    source = candidate['reuse']
    model = joblib.load(baseline / (source + '.joblib'))
    for param, value in candidate['params'].items():
        if model.get_params()[param] != value:
            raise ValueError('reused model does not match declared configuration')
    scores_path = baseline / (source + '-validation-scores.npy')
    recorded = next(x for x in json.loads((baseline / 'results.json').read_text())['reports'] if x['name'] == source)
    if digest(scores_path) != recorded['validation_scores_sha256']:
        raise ValueError('cached predictions changed')
    # Independently ensure the cached validation scores belong to this saved model.
    matrix = sparse.load_npz(prepared / 'validation.npz')
    if not np.array_equal(b.probabilities(model, matrix), np.load(scores_path, allow_pickle=False)):
        raise ValueError('cached predictions do not match model')
    shutil.copy2(baseline / (source + '.joblib'), output / (name + '.joblib'))
    shutil.copy2(scores_path, output / (name + '-scores.npy'))
    write_json(output / (name + '-fit.json'), {
        'candidate': name, 'family': candidate['family'], 'reused': True,
        'parameters': model.get_params(), 'converged': recorded['converged'],
        'warnings': [], 'fit_wall_seconds': 0., 'fit_cpu_seconds': 0.,
        'fit_peak_RSS_MiB': None, 'fit_memory_method': 'no new fit; historical measurement preserved',
        'historical_fit_cpu_seconds': recorded['fit_cpu_seconds'],
        'model_bytes': recorded['model_bytes'], 'model_sha256': recorded['model_sha256'],
        'scores_sha256': digest(output / (name + '-scores.npy')),
        'node_count': recorded['node_count'],
        'realized_depth': int(model.tree_.max_depth) if hasattr(model, 'tree_') else None,
    })


def passes(point, selection):
    return point['converged'] and point['metrics']['recall'] >= selection['minimum_recall'] \
        and point['metrics']['fpr'] <= selection['maximum_fpr']


def quality_key(point):
    m = point['metrics']
    return (-m['macro_f1'], -m['recall'], m['fpr'], point['pipeline_bytes'],
            point['candidate'], point['threshold'])


def choose(points, selection):
    eligible = [p for p in points if passes(p, selection)]
    if not eligible:
        return {'anchor': None, 'recommended': None, 'envelope': [], 'reason': 'no gate-passing model'}
    anchor = min(eligible, key=quality_key)
    envelope = selection['quality_envelope']
    close = [p for p in eligible
             if p['metrics']['macro_f1'] >= anchor['metrics']['macro_f1'] - envelope['macro_f1_loss']
             and p['metrics']['recall'] >= anchor['metrics']['recall'] - envelope['recall_loss']
             and p['metrics']['fpr'] <= anchor['metrics']['fpr'] + envelope['fpr_increase']]
    winner = min(close, key=lambda p: (p['pipeline_bytes'], *quality_key(p)[:3], p['candidate'], p['threshold']))
    return {'anchor': anchor['id'], 'recommended': winner['id'],
            'envelope': [p['id'] for p in close], 'eligible_points': len(eligible)}


def pareto(points):
    """Exact quality/model-byte nondominance, not a claim about unmeasured runtime."""
    def dominates(a, c):
        ma, mc = a['metrics'], c['metrics']
        x = (a['pipeline_bytes'], -ma['macro_f1'], -ma['recall'], ma['fpr'])
        y = (c['pipeline_bytes'], -mc['macro_f1'], -mc['recall'], mc['fpr'])
        return all(i <= j for i, j in zip(x, y)) and any(i < j for i, j in zip(x, y))
    valid = [p for p in points if p['converged']]
    return [p['id'] for p in valid if not any(dominates(q, p) for q in valid)]


def detailed(point, output, target, metadata):
    scores = np.load(output / (point['candidate'] + '-scores.npy'), allow_pickle=False)
    multiplicity = Counter(metadata.feature_group)
    weights = np.array([1 / multiplicity[g] for g in metadata.feature_group])
    threshold = point['threshold']
    return {**point, 'family_detection': b.family_results(metadata, scores, threshold),
            'inverse_pattern_frequency': b.metrics(target, scores, weights, threshold),
            'source_strata': {source: b.metrics(target[mask], scores[mask], threshold=threshold)
                              for source in metadata.source_file.unique()
                              if (mask := metadata.source_file.eq(source).to_numpy()).any()}}


def run(prepared, baseline, output):
    protocol = configuration()
    verify(prepared, baseline, protocol)
    if output.exists():
        raise ValueError('output must be new; previous experiments stay unchanged')
    output.mkdir(parents=True)
    write_json(output / 'protocol.json', protocol)
    write_json(output / 'run-start.json', {
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'protocol_sha256': digest(PROTOCOL), 'code_sha256': digest(Path(__file__)),
        'baseline_helpers_sha256': digest(Path(b.__file__)),
        'baseline_cache_model_hashes': protocol['previous_model_hashes'],
        'python': platform.python_version(), 'platform': platform.platform(),
        'packages': {p: importlib.metadata.version(p) for p in ('numpy','pandas','scipy','scikit-learn','joblib','threadpoolctl')},
        'cpu_model': next(line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')),
        'cpu_quota': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'memory_limit_bytes': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
        'test_access': False,
    })
    shutil.copy2(baseline / 'benchmark-raw.joblib', output / 'benchmark-raw.joblib')
    shutil.copy2(baseline / 'validation-metadata.csv', output / 'validation-metadata.csv')
    target = np.load(prepared / 'validation-labels.npy', allow_pickle=False)
    points, fits = [], []
    for name, candidate in protocol['candidates'].items():
        if candidate['reuse']:
            print('Reuse', name, flush=True)
            reuse(name, prepared, baseline, output, protocol)
        else:
            print('Fit', name, flush=True)
            b.run_worker('fit-worker', name, prepared, output, module='ml.tune',
                         extra_args=('--baseline', str(baseline)))
        fit = json.loads((output / (name + '-fit.json')).read_text())
        fits.append(fit)
        scores = np.load(output / (name + '-scores.npy'), allow_pickle=False)
        for threshold in protocol['thresholds']:
            point = {'id': name + '@' + str(threshold), 'candidate': name, 'family': candidate['family'],
                     'threshold': threshold, 'converged': fit['converged'],
                     'model_bytes': fit['model_bytes'],
                     'pipeline_bytes': fit['model_bytes'] + (prepared / 'preprocessor.joblib').stat().st_size,
                     'metrics': b.metrics(target, scores, threshold=threshold)}
            points.append(point)
        print(name, 'best unconstrained macro-F1', max(p['metrics']['macro_f1'] for p in points if p['candidate'] == name), flush=True)
    selection = choose(points, protocol['selection'])
    champions = {}
    for family in ('logistic', 'tree', 'forest'):
        candidates = [p for p in points if p['family'] == family and p['converged']]
        eligible = [p for p in candidates if passes(p, protocol['selection'])]
        champions[family] = min(eligible or candidates, key=quality_key)['id']
    required = set(champions.values()) | {'forest_existing@0.5'}
    required.update(x for x in (selection['anchor'], selection['recommended']) if x)
    metadata = pd.read_csv(output / 'validation-metadata.csv')
    records = {}
    for number, point_id in enumerate(sorted(required)):
        point = next(p for p in points if p['id'] == point_id)
        label = 'measured' + str(number)
        shutil.copy2(output / (point['candidate'] + '.joblib'), output / (label + '.joblib'))
        print('Benchmark', point_id, flush=True)
        b.run_worker('benchmark-worker', label, prepared, output, module='ml.tune',
                     extra_args=('--baseline', str(baseline), '--threshold', str(point['threshold'])))
        records[point_id] = detailed(point, output, target, metadata)
        records[point_id]['benchmark'] = json.loads((output / (label + '-benchmark.json')).read_text())
    write_json(output / 'threshold-results.json', points)
    write_json(output / 'results.json', {
        'schema': 'sentinel.small-model-tuning-results.v1', 'protocol_sha256': digest(PROTOCOL),
        'fits': fits, 'threshold_point_count': len(points), 'family_champions': champions,
        'selection': selection, 'quality_size_pareto_ids': pareto(points), 'measured_points': records,
        'new_classifier_fits': sum(not f['reused'] for f in fits),
        'final_test': {'arrays_opened': False, 'predictions': 0, 'performance_consumed': False},
        'preprocessing_refitted': False, 'RF_retrained_or_compressed': False,
    })
    print('Selection:', selection, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'fit-worker', 'benchmark-worker'))
    parser.add_argument('--prepared', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--model')
    parser.add_argument('--threshold', type=float, default=.5)
    args = parser.parse_args()
    if args.action == 'run':
        run(args.prepared.resolve(), args.baseline.resolve(), args.output.resolve())
    else:
        b.setup_worker()
        with threadpool_limits(limits=1):
            if args.action == 'fit-worker':
                fit_worker(args.model, args.prepared.resolve(), args.output.resolve())
            else:
                b.benchmark(args.model, args.prepared.resolve(), args.output.resolve(),
                            b.configuration(), threshold=args.threshold)


if __name__ == '__main__':
    main()
