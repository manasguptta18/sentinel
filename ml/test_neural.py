"""Soft-loss/API/serialization regressions; synthetic checks are not IDS evidence."""
import copy
import tempfile
from pathlib import Path
import unittest

import joblib
import numpy as np
from scipy import sparse
from scipy.special import expit
from sklearn.neural_network import MLPClassifier

from ml import neural as n


class NeuralContracts(unittest.TestCase):
    def test_soft_targets_preserve_probabilities_and_mix_ground_truth(self):
        y = np.array([0,1,1,0]);teacher=np.array([.2,.7,.4,.1])
        np.testing.assert_array_equal(n.targets(y),y)
        np.testing.assert_allclose(n.targets(y,teacher,.5),[.1,.85,.7,.05])
        self.assertNotIn(n.targets(y,teacher,.5)[0], [0,1])
        for bad in [teacher[:2],np.array([np.nan,.1,.2,.3]),np.array([1.1,.1,.2,.3])]:
            with self.assertRaises(ValueError):n.targets(y,bad,.5)
        with self.assertRaises(ValueError):n.targets(np.array([0,2]))

    def test_balanced_weights_use_training_counts_and_equalize_class_mass(self):
        y=np.array([0,0,0,1]);w=n.balanced_weights(y)
        np.testing.assert_allclose(w,[2/3,2/3,2/3,2])
        self.assertAlmostEqual(w[y==0].sum(),w[y==1].sum())
        self.assertAlmostEqual(w.sum(),len(y))
        with self.assertRaises(ValueError):n.balanced_weights(np.zeros(4,dtype=int))

    def test_paired_weighted_loss_equals_soft_BCE_and_preserves_weight_mass(self):
        matrix=sparse.csr_matrix([[1.,0],[0,1],[2,3]])
        q=np.array([.15,.8,.3]);w=np.array([2.,1.,3.]);p=np.array([.2,.6,.9])
        expanded,labels,sw=n.expand_batch(matrix,q,w)
        np.testing.assert_array_equal(expanded.toarray(),np.vstack([matrix.toarray()]*2))
        self.assertAlmostEqual(sw.sum(),w.sum())
        soft=-np.sum(w*(q*np.log(p)+(1-q)*np.log1p(-p)))/w.sum()
        repeated=np.r_[p,p]
        paired=-np.sum(sw*(labels*np.log(repeated)+(1-labels)*np.log1p(-repeated)))/sw.sum()
        self.assertAlmostEqual(soft,paired,places=14)

    def test_paired_logit_gradient_matches_independent_finite_difference(self):
        z=np.array([-.4,.7,1.2]);q=np.array([.1,.7,.4]);w=np.array([2.,1.,3.])
        _,labels,sw=n.expand_batch(sparse.eye(3,format='csr'),q,w)
        derivative=(sw*(np.r_[expit(z),expit(z)]-labels)).reshape(2,3).sum(axis=0)/sw.sum()
        def loss(logits):
            # Stable independent soft BCE in logit space.
            return np.sum(w*(np.logaddexp(0,logits)-q*logits))/w.sum()
        numerical=[]
        for i in range(3):
            delta=np.zeros(3);delta[i]=1e-6
            numerical.append((loss(z+delta)-loss(z-delta))/2e-6)
        np.testing.assert_allclose(derivative,numerical,atol=1e-9,rtol=1e-7)

    def test_direct_paired_update_matches_native_hard_label_update(self):
        x=sparse.csr_matrix([[1.,0],[0,1],[1,2],[2,1]]);y=np.array([0,0,1,1]);w=n.balanced_weights(y)
        common=dict(hidden_layer_sizes=(3,),random_state=9,shuffle=False,alpha=0.,max_iter=1)
        native=MLPClassifier(**common,batch_size=4)
        native.partial_fit(x,y,classes=[0,1],sample_weight=w)
        paired=MLPClassifier(**common,batch_size=8)
        xx,yy,ww=n.expand_batch(x,y,w)
        paired.partial_fit(xx,yy,classes=[0,1],sample_weight=ww)
        for a,c in zip(native.coefs_+native.intercepts_,paired.coefs_+paired.intercepts_):
            np.testing.assert_allclose(a,c,atol=1e-12,rtol=1e-12)

    def test_inference_serialization_removes_only_training_state(self):
        x=sparse.csr_matrix([[1.,0],[0,1],[1,2],[2,1]]);y=np.array([0,0,1,1])
        full=MLPClassifier(hidden_layer_sizes=(3,),random_state=9,batch_size=4,max_iter=1)
        full.partial_fit(x,y,classes=[0,1])
        deployed=n.inference_copy(full)
        self.assertTrue(hasattr(full,'_optimizer'));self.assertFalse(hasattr(deployed,'_optimizer'))
        np.testing.assert_array_equal(full.predict_proba(x),deployed.predict_proba(x))
        for a,c in zip(full.coefs_+full.intercepts_,deployed.coefs_+deployed.intercepts_):
            np.testing.assert_array_equal(a,c)
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'mlp.joblib';joblib.dump(deployed,path)
            np.testing.assert_array_equal(joblib.load(path).predict_proba(x),full.predict_proba(x))

    def test_protocol_has_one_equal_architecture_two_variants_and_fixed_budget(self):
        p=n.configuration()
        self.assertEqual(p['new_fits'],2);self.assertEqual(set(p['variants']),{'direct','distilled'})
        self.assertEqual(p['network']['hidden_layer_sizes'],[32]);self.assertEqual(p['parameter_count'],196*32+32+32+1)
        self.assertEqual(p['training']['max_epochs'],30);self.assertFalse(p['network']['early_stopping'])
        self.assertEqual(p['teacher']['temperature'],1.);self.assertIn('training only',p['teacher']['target_rows'])
        self.assertEqual(p['thresholds'],[.3,.4,.5,.6,.7,.8,.9,.95])

    def test_final_test_cannot_enter_frozen_input_map(self):
        p=copy.deepcopy(n.configuration());p['frozen_inputs']['test.npz']='forbidden'
        with self.assertRaisesRegex(ValueError,'access test artifacts'):
            n.verify(Path('/unused'),Path('/unused'),Path('/unused'),p)

    def test_neural_promotion_requires_quality_Fuzzers_and_resource_improvement(self):
        def record(f1,recall,fpr,fuzz,cpu,rss,size):
            return {'metrics':{'macro_f1':f1,'recall':recall,'fpr':fpr},
                    'family_detection':{'Fuzzers':{'malicious_recall':fuzz}},
                    'source_strata':{'session':{'fpr':fpr}},'pipeline_bytes':size,
                    'benchmark':{'process_peak_RSS_MiB':rss,'scopes':{'pipeline_batch_1':{'median_cpu_us_per_row':cpu}}}}
        tree=record(.93,.92,.04,.6,100,100,20000)
        candidate=record(.94,.94,.03,.7,110,105,60000)
        rule=n.configuration()['selection']['neural_promotion']
        self.assertTrue(n.promotion(candidate,tree,rule)['passed'])
        candidate['family_detection']['Fuzzers']['malicious_recall']=.59
        self.assertFalse(n.promotion(candidate,tree,rule)['passed'])
        candidate['family_detection']['Fuzzers']['malicious_recall']=.7
        candidate['benchmark']['scopes']['pipeline_batch_1']['median_cpu_us_per_row']=126
        self.assertFalse(n.promotion(candidate,tree,rule)['passed'])


if __name__=='__main__':
    unittest.main()
