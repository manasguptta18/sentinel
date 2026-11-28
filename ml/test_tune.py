"""Independent selection/threshold/grid guards; no classifiers are fitted here."""
import copy
from pathlib import Path
import unittest

import numpy as np
import pandas as pd

from ml import tune as t


def point(name, size, macro=.96, recall=.95, fpr=.03, converged=True):
    return {'id':name+'@0.5','candidate':name,'threshold':.5,'pipeline_bytes':size,
            'converged':converged,'metrics':{'macro_f1':macro,'recall':recall,'fpr':fpr}}


class TuningContracts(unittest.TestCase):
    def test_threshold_changes_confusion_not_ranking_AP(self):
        y = [0, 0, 1, 1]
        s = [.2, .6, .5, .9]
        a, c = t.b.metrics(y, s), t.b.metrics(y, s, threshold=.6)
        self.assertEqual(a['confusion_matrix'], [[1, 1], [0, 2]])
        self.assertEqual(c['confusion_matrix'], [[1, 1], [1, 1]])
        self.assertEqual(a['pr_auc_average_precision'], c['pr_auc_average_precision'])

    def test_default_threshold_preserves_old_results_and_higher_threshold_is_monotone(self):
        y = [0, 0, 1, 1]
        s = [.1, .6, .4, .9]
        self.assertEqual(t.b.metrics(y, s), t.b.metrics(y, s, threshold=.5))
        values = [t.b.metrics(y, s, threshold=x) for x in [.3,.5,.7,.95]]
        self.assertEqual([v['recall'] for v in values], sorted([v['recall'] for v in values], reverse=True))
        self.assertEqual([v['fpr'] for v in values], sorted([v['fpr'] for v in values], reverse=True))

    def test_invalid_thresholds_are_rejected(self):
        for value in [float('nan'), float('inf'), -.1, 1.1]:
            with self.assertRaises(ValueError):
                t.b.metrics([0,1], [.2,.8], threshold=value)

    def test_family_rates_follow_selected_threshold(self):
        meta = pd.DataFrame({'attack_cat':['Normal','Normal','Worms','Worms']})
        s = [.2,.6,.5,.9]
        a = t.b.family_results(meta, s, threshold=.7)
        self.assertEqual(a['Normal']['normal_fpr'], 0)
        self.assertEqual(a['Worms']['malicious_recall'], .5)

    def test_grid_is_small_and_reuse_prevents_duplicate_fitting(self):
        p = t.configuration();configs = p['candidates']
        self.assertEqual(len(configs), 14)
        self.assertEqual(sum(c['reuse'] is None for c in configs.values()), 11)
        self.assertEqual(len(p['thresholds']), 8)
        lr = [c for c in configs.values() if c['family']=='logistic']
        self.assertEqual(len(lr), 6)
        self.assertEqual({c['params']['C'] for c in lr}, {.1,1.,10.})
        self.assertEqual({c['params']['class_weight'] for c in lr}, {None,'balanced'})
        trees = [c for c in configs.values() if c['family']=='tree']
        self.assertEqual(len(trees), 7)
        self.assertEqual({c['params']['ccp_alpha'] for c in trees}, {0.,.0001,.0005})
        self.assertTrue(all(c['params']['max_leaf_nodes']==2048 for c in trees))
        self.assertEqual(configs['forest_existing']['reuse'], 'forest')

    def test_resource_choice_respects_all_quality_limits(self):
        anchor = point('large', 1000000)
        small = point('small', 1000, macro=.958, recall=.945, fpr=.025)
        poor = point('tiny', 10, macro=.959, recall=.92, fpr=.02)
        selected = t.choose([anchor,small,poor], t.configuration()['selection'])
        self.assertEqual(selected['anchor'], anchor['id'])
        self.assertEqual(selected['recommended'], small['id'])
        small['metrics']['fpr'] = .045
        self.assertEqual(t.choose([anchor,small], t.configuration()['selection'])['recommended'],anchor['id'])

    def test_no_qualifying_point_is_reported_instead_of_relaxing_gate(self):
        p = [point('bad_recall',1,recall=.8),point('bad_fpr',1,fpr=.1),point('failed',1,converged=False)]
        self.assertIsNone(t.choose(p,t.configuration()['selection'])['recommended'])

    def test_pareto_does_not_confuse_cheapest_with_universal_best(self):
        a, c = point('cheap',100,macro=.94),point('quality',1000,macro=.97)
        bad = point('dominated',10000,macro=.94)
        self.assertEqual(set(t.pareto([a,c,bad])), {a['id'],c['id']})

    def test_cannot_change_frozen_inputs_or_add_test_artifacts(self):
        p = copy.deepcopy(t.configuration());p['frozen_inputs']['test.npz']='forbidden'
        with self.assertRaisesRegex(ValueError,'change data/preprocessing'):
            t.verify(Path('/not-opened'),Path('/not-opened'),p)


if __name__ == '__main__':
    unittest.main()
