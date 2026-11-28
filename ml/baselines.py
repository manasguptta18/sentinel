"""Bounded validation-only baselines; never load or evaluate the final test arrays."""
import os

# Set before numpy/scikit-learn imports; same limits in every fresh worker.
for _name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS',
              'NUMEXPR_NUM_THREADS', 'VECLIB_MAXIMUM_THREADS'):
    os.environ[_name] = '1'

import argparse
from collections import Counter
import datetime
import importlib.metadata
import json
from pathlib import Path
import platform
import resource
import subprocess
import sys
import time
import warnings

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.dummy import DummyClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (accuracy_score, average_precision_score, auc,
                             confusion_matrix, f1_score, precision_recall_curve,
                             precision_score, recall_score)
from threadpoolctl import threadpool_info, threadpool_limits

from ml.unsw import FEATURES, FILES, digest, write_json

PROTOCOL = Path(__file__).resolve().parents[1] / 'docs/ml-research/baselines/protocol.json'
ALLOWED = ('assignments.csv', 'train.npz', 'train-labels.npy', 'validation.npz',
           'validation-labels.npy', 'preprocessor.joblib')
FACTORIES = {'dummy': DummyClassifier, 'logistic': LogisticRegression,
             'tree': DecisionTreeClassifier, 'forest': RandomForestClassifier}


def configuration():
    return json.loads(PROTOCOL.read_text())


def verify_inputs(prepared, protocol):
    if set(protocol['inputs']) != set(ALLOWED):
        raise ValueError('protocol may access only frozen training/validation inputs')
    for name in ALLOWED:
        if digest(Path(prepared) / name) != protocol['inputs'][name]:
            raise ValueError('frozen input digest mismatch: ' + name)
    dataset_protocol = PROTOCOL.parent.parent / 'unsw-audit/protocol.json'
    if digest(dataset_protocol) != protocol['dataset_protocol_sha256']:
        raise ValueError('dataset protocol changed')


def probabilities(model, matrix):
    index = list(model.classes_).index(1)
    return model.predict_proba(matrix)[:, index]


def metrics(y, scores, weights=None, threshold=0.5):
    y = np.asarray(y)
    scores = np.asarray(scores)
    if not np.isfinite(scores).all() or np.any((scores < 0) | (scores > 1)):
        raise ValueError('invalid probabilities')
    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError('invalid classification threshold')
    prediction = (scores >= threshold).astype(np.int8)
    cm = confusion_matrix(y, prediction, labels=[0, 1], sample_weight=weights)
    tn, fp, fn, tp = cm.ravel()
    precision, recall, _ = precision_recall_curve(y, scores, sample_weight=weights)
    return {
        'accuracy': accuracy_score(y, prediction, sample_weight=weights),
        'precision': precision_score(y, prediction, zero_division=0, sample_weight=weights),
        'recall': recall_score(y, prediction, zero_division=0, sample_weight=weights),
        'f1': f1_score(y, prediction, zero_division=0, sample_weight=weights),
        'macro_f1': f1_score(y, prediction, average='macro', zero_division=0, sample_weight=weights),
        'normal_precision': precision_score(y, prediction, pos_label=0, zero_division=0, sample_weight=weights),
        'normal_recall': recall_score(y, prediction, pos_label=0, zero_division=0, sample_weight=weights),
        'fpr': float(fp / (fp + tn)) if fp + tn else None,
        'pr_auc_average_precision': average_precision_score(y, scores, sample_weight=weights),
        'pr_auc_trapezoidal': auc(recall, precision),
        'confusion_matrix': cm.tolist(),
    }


def family_results(metadata, scores, threshold=0.5):
    prediction = np.asarray(scores) >= threshold
    results = {}
    for family in sorted(metadata.attack_cat.unique()):
        chosen = metadata.attack_cat.eq(family).to_numpy()
        flagged = int(prediction[chosen].sum())
        n = int(chosen.sum())
        results[family] = {'support': n, 'flagged_malicious': flagged,
                           'missed_attacks': n - flagged if family != 'Normal' else None,
                           'malicious_recall': flagged / n if family != 'Normal' else None,
                           'normal_fpr': flagged / n if family == 'Normal' else None}
    return results


def rss_mib():
    # Linux instantaneous resident set, distinct from process-lifetime high-water RSS.
    return int(Path('/proc/self/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE') / 2**20


def peak_mib():
    # ru_maxrss can retain the parent's pre-exec high-water mark after fork/exec.
    # VmHWM belongs to this executable's current address space on Linux.
    value = next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines()
                 if line.startswith('VmHWM:'))
    return int(value) / 1024


def setup_worker():
    if hasattr(os, 'sched_getaffinity'):
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_CPU, (180, 185))


def prepare_validation(prepared, data, output, protocol):
    """Select only validation records before constructing a raw-feature DataFrame."""
    verify_inputs(prepared, protocol)
    for filename in FILES:
        pins = json.loads(Path(__file__).with_name('unsw_sources.json').read_text())
        expected = next(p['sha256'] for p in pins if p['file'] == filename)
        if digest(data / filename) != expected:
            raise ValueError('source CSV differs from audited source')
    assignments = pd.read_csv(prepared / 'assignments.csv')
    metadata = assignments.loc[assignments.partition.eq('validation')].reset_index(drop=True)
    frames = []
    for filename in FILES:
        selected = metadata.loc[metadata.source_file.eq(filename)]
        wanted = set(selected.source_row.astype(int))
        # CSV line 0 is the header; data row numbers are 1-based. Non-validation
        # records are skipped, never transformed or sent to a classifier.
        part = pd.read_csv(data / filename, encoding='utf-8-sig', keep_default_na=False,
                           skiprows=lambda i: i != 0 and i not in wanted)
        if not np.array_equal(part.id.to_numpy(), selected.id.to_numpy()):
            raise ValueError('validation source-row identity mismatch')
        frames.append(part)
    frame = pd.concat(frames, ignore_index=True)
    y = np.load(prepared / 'validation-labels.npy', allow_pickle=False)
    if not np.array_equal(frame.label, y) or not np.array_equal(frame.attack_cat.ne('Normal'), y == 1):
        raise ValueError('validation target alignment mismatch')
    preprocessor = joblib.load(prepared / 'preprocessor.joblib')
    transformed = preprocessor.transform(frame[list(FEATURES)]).tocsr()
    transformed.eliminate_zeros()
    transformed.sort_indices()
    expected = sparse.load_npz(prepared / 'validation.npz')
    if transformed.shape != expected.shape or (transformed != expected).nnz:
        raise ValueError('raw/prepared validation transform mismatch')
    metadata['attack_cat'] = frame.attack_cat
    metadata.to_csv(output / 'validation-metadata.csv', index=False)
    rows = np.linspace(0, len(frame) - 1, protocol['benchmark']['benchmark_rows'], dtype=int)
    joblib.dump(frame.loc[rows, list(FEATURES)].reset_index(drop=True), output / 'benchmark-raw.joblib')
    write_json(output / 'validation-alignment.json', {
        'rows': len(y), 'raw_transform_exactly_matches_frozen_matrix': True,
        'test_arrays_opened': False, 'test_records_transformed_or_predicted': 0,
        'source_CSV_bytes_hashed_for_integrity': True,
        'non_validation_CSV_records': 'skipped by parser before DataFrame creation',
        'benchmark_validation_positions': rows.tolist(),
    })


def train(name, prepared, output, protocol):
    verify_inputs(prepared, protocol)
    x = sparse.load_npz(prepared / 'train.npz')
    y = np.load(prepared / 'train-labels.npy', allow_pickle=False)
    if x.shape != (156357, 196) or y.shape != (156357,) or set(y) != {0, 1}:
        raise ValueError('unexpected training dimensions/classes')
    before = rss_mib()
    model = FACTORIES[name](**protocol['models'][name])
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        wall, cpu = time.perf_counter(), time.process_time()
        model.fit(x, y)
        fit_wall, fit_cpu = time.perf_counter() - wall, time.process_time() - cpu
    warning_records = [{'category': type(w.message).__name__, 'message': str(w.message)} for w in caught]
    converged = not any(issubclass(w.category, ConvergenceWarning) for w in caught)
    fit_peak = peak_mib()
    artifact = output / (name + '.joblib')
    joblib.dump(model, artifact, compress=0)
    validation = sparse.load_npz(prepared / 'validation.npz')
    target = np.load(prepared / 'validation-labels.npy', allow_pickle=False)
    scores = probabilities(model, validation)
    # Retain reproducible predictions outside Git, validation only.
    np.save(output / (name + '-validation-scores.npy'), scores)
    metadata = pd.read_csv(output / 'validation-metadata.csv')
    counts = Counter(metadata.feature_group)
    weights = np.array([1 / counts[g] for g in metadata.feature_group])
    ambiguity = pd.DataFrame({'group': metadata.feature_group, 'label': target}).groupby('group').label.nunique()
    ambiguous = metadata.feature_group.isin(ambiguity[ambiguity > 1].index).to_numpy()
    report = {
        'name': name, 'parameters': model.get_params(), 'converged': converged, 'warnings': warning_records,
        'model_bytes': artifact.stat().st_size, 'model_sha256': digest(artifact),
        'preprocessor_bytes': (prepared / 'preprocessor.joblib').stat().st_size,
        'fit_wall_seconds': fit_wall, 'fit_cpu_seconds': fit_cpu,
        'fit_cpu_percent_one_core': 100 * fit_cpu / fit_wall,
        'rss_before_fit_MiB': before, 'fit_process_peak_RSS_MiB': fit_peak,
        'fit_peak_RSS_method': 'Linux /proc/self/status VmHWM, current executable address space',
        'validation': metrics(target, scores), 'family_detection': family_results(metadata, scores),
        'inverse_pattern_frequency_validation': metrics(target, scores, weights),
        'source_strata': {source: metrics(target[mask], scores[mask]) for source in FILES
                          if (mask := metadata.source_file.eq(source).to_numpy()).any()},
        'ambiguous_validation_rows': int(ambiguous.sum()),
        'ambiguous_validation_metrics': metrics(target[ambiguous], scores[ambiguous]) if ambiguous.any() else None,
        'validation_scores_sha256': digest(output / (name + '-validation-scores.npy')),
        'final_test_predictions': 0,
    }
    report['pipeline_bytes'] = report['model_bytes'] + report['preprocessor_bytes']
    if hasattr(model, 'n_iter_'):
        report['iterations'] = model.n_iter_.tolist()
    trees = model.estimators_ if name == 'forest' else [model] if name == 'tree' else []
    report['tree_count'] = len(trees)
    report['node_count'] = sum(t.tree_.node_count for t in trees)
    write_json(output / (name + '-fit.json'), report)


def timed_workload(operation, batches, repetitions):
    for batch in batches[:2]:
        operation(batch)
    latencies, repeat_wall, repeat_cpu = [], [], []
    for _ in range(repetitions):
        wall, cpu = time.perf_counter(), time.process_time()
        for batch in batches:
            start = time.perf_counter_ns()
            operation(batch)
            latencies.append((time.perf_counter_ns() - start) / 1e6)
        repeat_wall.append(time.perf_counter() - wall)
        repeat_cpu.append(time.process_time() - cpu)
    rows = sum(len(batch) if isinstance(batch, pd.DataFrame) else batch.shape[0] for batch in batches)
    return {
        'calls': len(latencies), 'rows_per_repetition': rows,
        'latency_ms_p50': float(np.percentile(latencies, 50)),
        'latency_ms_p95': float(np.percentile(latencies, 95)),
        'latency_ms_min': min(latencies), 'latency_ms_max': max(latencies),
        'repeat_wall_seconds': repeat_wall, 'repeat_cpu_seconds': repeat_cpu,
        'median_cpu_us_per_row': float(np.median(repeat_cpu)) / rows * 1e6,
        'aggregate_cpu_percent_one_core': 100 * sum(repeat_cpu) / sum(repeat_wall),
        'median_rows_per_second': rows / float(np.median(repeat_wall)),
        'rss_after_workload_MiB': rss_mib(), 'process_peak_RSS_MiB': peak_mib(),
    }


def benchmark_batches(values, scope, size, batch_one_count):
    # Span the entire frozen workload for batch-one too. A prefix would mostly
    # measure normal traffic because the publisher rows are ordered by scenario.
    if size == 1:
        positions = np.linspace(0, values.shape[0] - 1, batch_one_count, dtype=int)
        return [values.iloc[i:i+1] if scope == 'pipeline' else values[i:i+1] for i in positions]
    return [values.iloc[i:i+size] if scope == 'pipeline' else values[i:i+size]
            for i in range(0, values.shape[0], size)]


def benchmark(name, prepared, output, protocol, threshold=0.5):
    baseline = rss_mib()
    model = joblib.load(output / (name + '.joblib'))
    preprocessor = joblib.load(prepared / 'preprocessor.joblib')
    loaded = rss_mib()
    raw = joblib.load(output / 'benchmark-raw.joblib')
    encoded = preprocessor.transform(raw).tocsr()
    batch_one_count = protocol['benchmark']['batch_one_rows']
    batch_size = protocol['benchmark']['batch_size']
    repetitions = protocol['benchmark']['repetitions']
    operations = {
        'model': lambda batch: probabilities(model, batch) >= threshold,
        'pipeline': lambda batch: probabilities(model, preprocessor.transform(batch)) >= threshold,
    }
    scopes = {}
    for scope, values in (('model', encoded), ('pipeline', raw)):
        for size in (1, batch_size):
            batches = benchmark_batches(values, scope, size, batch_one_count)
            scopes[f'{scope}_batch_{size}'] = timed_workload(operations[scope], batches, repetitions)
    write_json(output / (name + '-benchmark.json'), {
        'name': name, 'threshold': threshold, 'rss_after_imports_MiB': baseline, 'rss_after_model_preprocessor_load_MiB': loaded,
        'process_peak_RSS_MiB': peak_mib(), 'scopes': scopes,
        'cpu_affinity': sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None,
        'threadpools': threadpool_info(), 'test_arrays_opened': False,
    })


def select_baseline(reports, selection):
    eligible = [r for r in reports if r['name'] != 'dummy' and r['converged']
                and r['validation']['recall'] >= selection['minimum_malicious_recall']
                and r['validation']['fpr'] <= selection['maximum_fpr']]
    if not eligible:
        return {'selected': None, 'reason': 'no converged model passes quality gate'}
    anchor = max(eligible, key=lambda r: (r['validation']['macro_f1'], r['name']))
    limits = selection['within_anchor']
    close = [r for r in eligible
             if r['validation']['macro_f1'] >= anchor['validation']['macro_f1'] - limits['macro_f1_absolute_loss']
             and r['validation']['recall'] >= anchor['validation']['recall'] - limits['recall_absolute_loss']
             and r['validation']['fpr'] <= anchor['validation']['fpr'] + limits['fpr_absolute_increase']]
    winner = min(close, key=lambda r: (r['pipeline_bytes'],
                 r['benchmark']['scopes']['pipeline_batch_1']['median_cpu_us_per_row'], r['name']))
    return {'selected': winner['name'], 'quality_anchor': anchor['name'],
            'within_quality_envelope': [r['name'] for r in close], 'eligible': [r['name'] for r in eligible]}


def run_worker(action, name, prepared, output, module='ml.baselines', extra_args=()):
    command = [sys.executable, '-m', module, action, '--model', name,
               '--prepared', str(prepared), '--output', str(output), *extra_args]
    with (output / f'{name}-{action}.log').open('w') as log:
        start = time.monotonic()
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            while process.poll() is None:
                try:
                    resident = int(Path(f'/proc/{process.pid}/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
                except FileNotFoundError:
                    resident = 0
                if resident > 1536 * 2**20 or time.monotonic() - start > 240:
                    raise TimeoutError(f'{name}/{action}: 240s wall or1536MiB RSS budget exceeded')
                time.sleep(0.1)
            if process.returncode:
                raise RuntimeError(f'{name}/{action} failed with exit{process.returncode}; see worker log')
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


def run(prepared, data, output):
    protocol = configuration()
    if output.exists():
        raise ValueError('output must be new; preserve previous results')
    output.mkdir(parents=True)
    write_json(output / 'protocol.json', protocol)
    write_json(output / 'run-start.json', {
        'protocol_sha256': digest(PROTOCOL), 'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'python': platform.python_version(), 'platform': platform.platform(),
        'packages': {p: importlib.metadata.version(p) for p in ('numpy','pandas','scipy','scikit-learn','joblib','threadpoolctl')},
        'cpu_model': next((line.split(':',1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), 'unknown'),
        'cpu_quota': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'memory_limit_bytes': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
        'fit_hardware': 'cloud CPU; not laptop measurements',
    })
    prepare_validation(prepared, data, output, protocol)
    print('Frozen inputs and validation raw/matrix alignment verified; test arrays not opened', flush=True)
    reports = []
    for name in protocol['models']:
        for action in ('fit-worker', 'benchmark-worker'):
            print(name, action, flush=True)
            run_worker(action, name, prepared, output)
        result = json.loads((output / (name + '-fit.json')).read_text())
        result['benchmark'] = json.loads((output / (name + '-benchmark.json')).read_text())
        reports.append(result)
        print(name, 'validation macro-F1', result['validation']['macro_f1'], flush=True)
    write_json(output / 'results.json', {
        'schema': 'sentinel.baseline-results.v1', 'protocol_sha256': digest(PROTOCOL),
        'reports': reports, 'selection': select_baseline(reports, protocol['selection']),
        'final_test': {'arrays_opened': False, 'predictions': 0, 'performance_consumed': False},
    })
    print('Selected:', select_baseline(reports, protocol['selection']), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'fit-worker', 'benchmark-worker'))
    parser.add_argument('--prepared', type=Path, required=True)
    parser.add_argument('--data', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--model', choices=tuple(FACTORIES))
    args = parser.parse_args()
    if args.action == 'run':
        if args.data is None:
            parser.error('--data required for validation provenance')
        run(args.prepared.resolve(), args.data.resolve(), args.output.resolve())
    else:
        if args.model is None:
            parser.error('--model required for worker')
        setup_worker()
        with threadpool_limits(limits=1):
            function = train if args.action == 'fit-worker' else benchmark
            function(args.model, args.prepared.resolve(), args.output.resolve(), configuration())


if __name__ == '__main__':
    main()
