"""Independent metric/protocol regressions; no model fitting or final-test access."""
import copy
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from ml import baselines as b


class BaselineContracts(unittest.TestCase):
    def test_confusion_rates_and_declared_threshold(self):
        # TN1, FP1, FN1, TP2; a tie at0.5 is explicitly malicious.
        m = b.metrics([0, 0, 1, 1, 1], [.1, .7, .4, .5, .9])
        self.assertEqual(m['confusion_matrix'], [[1, 1], [1, 2]])
        self.assertAlmostEqual(m['accuracy'], 3/5)
        self.assertAlmostEqual(m['precision'], 2/3)
        self.assertAlmostEqual(m['recall'], 2/3)
        self.assertAlmostEqual(m['fpr'], .5)

    def test_average_precision_not_trapezoid_and_dummy_prevalence(self):
        m = b.metrics([0, 1, 1, 1], [.75]*4)
        self.assertEqual(m['pr_auc_average_precision'], .75)
        self.assertEqual(m['pr_auc_trapezoidal'], .875)
        self.assertEqual(m['fpr'], 1)
        self.assertEqual(m['normal_recall'], 0)

    def test_weighted_metrics_use_inverse_pattern_multiplicity(self):
        m = b.metrics([0, 0, 0, 1], [.1, .1, .1, .1], [1/3]*3 + [1])
        self.assertEqual(m['confusion_matrix'], [[1., 0.], [1., 0.]])
        self.assertEqual(m['accuracy'], .5)

    def test_bad_probabilities_rejected(self):
        for scores in ([float('nan'), .2], [-.1, .2], [.1, 1.1]):
            with self.assertRaises(ValueError):
                b.metrics([0, 1], scores)

    def test_memory_peak_uses_current_executable_not_inherited_rusage(self):
        with patch('pathlib.Path.read_text', return_value='VmSize: 999999 kB\nVmHWM: 4096 kB\n'), \
             patch('resource.getrusage', side_effect=AssertionError('ancestor high-water is not valid here')):
            self.assertEqual(b.peak_mib(), 4)

    def test_attack_family_rate_is_recall_not_multiclass_accuracy(self):
        meta = pd.DataFrame({'attack_cat': ['Normal','Normal','Worms','Worms','Generic']})
        report = b.family_results(meta, [.8,.2,.9,.1,.7])
        self.assertEqual(report['Normal']['normal_fpr'], .5)
        self.assertIsNone(report['Normal']['malicious_recall'])
        self.assertEqual(report['Worms']['malicious_recall'], .5)
        self.assertEqual(report['Worms']['missed_attacks'], 1)
        self.assertEqual(report['Generic']['support'], 1)

    def test_no_test_artifact_can_enter_input_allowlist(self):
        protocol = b.configuration()
        self.assertEqual(set(protocol['inputs']), set(b.ALLOWED))
        self.assertFalse(any(name.startswith('test') for name in b.ALLOWED))
        changed = copy.deepcopy(protocol)
        changed['inputs']['test.npz'] = 'forbidden'
        with self.assertRaisesRegex(ValueError, 'only frozen training/validation'):
            b.verify_inputs(Path('/not-opened'), changed)

    def test_input_corruption_is_rejected_before_training(self):
        protocol = b.configuration()
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'assignments.csv').write_text('corrupt')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                b.verify_inputs(Path(d), protocol)

    def test_predeclared_models_have_bounded_capacity(self):
        p = b.configuration()
        self.assertEqual(set(p['models']), {'dummy','logistic','tree','forest'})
        self.assertEqual(p['models']['forest']['n_estimators'], 64)
        self.assertEqual(p['models']['forest']['n_jobs'], 1)
        self.assertEqual(p['models']['forest']['max_leaf_nodes'], 1024)
        self.assertEqual(p['models']['tree']['max_leaf_nodes'], 2048)
        self.assertEqual(p['models']['logistic']['max_iter'], 1000)

    def test_batch_one_spans_full_workload_not_scenario_sorted_prefix(self):
        from scipy import sparse
        values = pd.DataFrame({'dur': np.arange(2048)})
        batches = b.benchmark_batches(values, 'pipeline', 1, 256)
        positions = [int(x.iloc[0, 0]) for x in batches]
        self.assertEqual(positions, np.linspace(0, 2047, 256, dtype=int).tolist())
        encoded = sparse.csr_matrix(values.to_numpy())
        np.testing.assert_array_equal([x.toarray()[0, 0] for x in b.benchmark_batches(encoded, 'model', 1, 256)], positions)
        self.assertEqual(sum(len(x) for x in b.benchmark_batches(values, 'pipeline', 256, 256)), 2048)

    def test_selection_prefers_size_only_inside_quality_envelope(self):
        def report(name, f1, recall, fpr, size, converged=True):
            return {'name':name,'converged':converged,'pipeline_bytes':size,
                    'validation':{'macro_f1':f1,'recall':recall,'fpr':fpr},
                    'benchmark':{'scopes':{'pipeline_batch_1':{'median_cpu_us_per_row':10}}}}
        forest = report('forest', .97, .97, .02, 1000)
        tree = report('tree', .966, .965, .023, 100)
        logistic = report('logistic', .94, .94, .04, 10)
        dummy = report('dummy', 1, 1, 0, 1)
        policy = b.configuration()['selection']
        r = b.select_baseline([forest,tree,logistic,dummy], policy)
        self.assertEqual(r['selected'], 'tree')
        self.assertEqual(r['quality_anchor'], 'forest')
        tree['validation']['fpr'] = .03
        self.assertEqual(b.select_baseline([forest,tree], policy)['selected'], 'forest')
        forest['converged'] = False
        tree['validation']['recall'] = .5
        self.assertIsNone(b.select_baseline([forest,tree], policy)['selected'])


if __name__ == '__main__':
    unittest.main()
