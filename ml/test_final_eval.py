"""Final gate/metric and trusted-kit safety checks; never open actual heldout arrays."""
import ast
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
from ml import final_eval as f


class FrozenFinalContracts(unittest.TestCase):
    def test_acceptance_uses_unrounded_joint_boundaries(self):
        self.assertTrue(f.acceptance({'recall':.9,'fpr':.05})['joint_pass'])
        self.assertFalse(f.acceptance({'recall':.899999999,'fpr':.04})['joint_pass'])
        self.assertFalse(f.acceptance({'recall':.95,'fpr':.050000001})['joint_pass'])

    def test_complete_binary_metrics_against_independent_example(self):
        m=f.all_metrics(np.array([0,0,1,1]),np.array([.1,.6,.7,.4]),.5)
        self.assertEqual(m['confusion_matrix'],[[1,1],[1,1]])
        for key in ['accuracy','balanced_accuracy','precision','recall','f1','normal_f1','specificity','fpr','fnr']:
            self.assertEqual(m[key],.5)
        self.assertEqual(m['MCC'],0.)
        self.assertAlmostEqual(m['roc_auc'],.75)
        self.assertAlmostEqual(m['pr_auc_average_precision'],5/6)

    def test_comparisons_and_selected_policy_frozen(self):
        m,p=f.manifest(),f.protocol()
        self.assertEqual(m['selected'],p['selected_model'])
        self.assertEqual(m['selected']['threshold'],.6)
        self.assertEqual(m['selected']['node_count'],179)
        self.assertEqual(len(m['models']),9);self.assertEqual(len(m['points']),11)
        self.assertEqual(m['models']['selected_tree']['sha256'],'031f4dd389fe6d3ec7bc7055f001cf5168e7058a98b90a38ddde2c2f46c81bd2')
        self.assertIn({'id':'original_tree@0.5','model':'original_tree','threshold':.5},m['points'])
        self.assertEqual(p['expected_test']['rows'],50693)
        self.assertTrue(p['no_post_test_selection'])
        self.assertEqual(m['workload']['test_rows'],0)

    def make_archive(self,root,kind='valid'):
        expected={'files':{'payload.txt':{'bytes':3,'sha256':''}}}
        data=root/'payload';data.write_bytes(b'abc');expected['files']['payload.txt']['sha256']=f.digest(data)
        if kind=='path':expected={'files':{'../escape':{'bytes':3,'sha256':f.digest(data)}}}
        archive=root/'test.tar.xz'
        with tarfile.open(archive,'w:xz') as tar:
            name='../escape' if kind=='path' else 'payload.txt'
            info=tarfile.TarInfo(name);info.size=3
            if kind=='link':info.type=tarfile.SYMTYPE;info.linkname='/tmp/escape';info.size=0
            tar.addfile(info,io.BytesIO(b'xyz' if kind=='payload' else b'abc') if kind!='link' else None)
            if kind=='duplicate':
                info=tarfile.TarInfo(name);info.size=3;tar.addfile(info,io.BytesIO(b'abc'))
            content=json.dumps(expected).encode();info=tarfile.TarInfo('manifest.json');info.size=len(content);tar.addfile(info,io.BytesIO(content))
        return archive,expected

    def test_valid_kit_verified_without_deserializing_any_pickle(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive,expected=self.make_archive(root)
            with patch('joblib.load',side_effect=AssertionError('must not deserialize during extraction')):
                f.extract_verified(archive,root/'out',expected,f.digest(archive))
            self.assertEqual((root/'out/payload.txt').read_bytes(),b'abc')

    def test_corrupt_archive_rejected_before_output_or_deserialization(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive,expected=self.make_archive(root)
            with patch('joblib.load',side_effect=AssertionError('untrusted pickle')):
                with self.assertRaisesRegex(ValueError,'checksum'):
                    f.extract_verified(archive,root/'out',expected,'0'*64)
            self.assertFalse((root/'out').exists())

    def test_paths_links_duplicates_rejected(self):
        for kind in ['path','link','duplicate']:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);archive,expected=self.make_archive(root,kind)
                with self.assertRaises(ValueError):f.extract_verified(archive,root/'out',expected,f.digest(archive))
                self.assertFalse((root/'out').exists())

    def test_payload_checksum_failure_cleans_only_new_staging_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive,expected=self.make_archive(root,'payload')
            with self.assertRaisesRegex(ValueError,'payload checksum'):
                f.extract_verified(archive,root/'out',expected,f.digest(archive))
            self.assertFalse((root/'out').exists());self.assertTrue(archive.exists())

    def test_no_training_or_threshold_search_is_exposed_in_final_module(self):
        tree=ast.parse(Path(f.__file__).read_text())
        forbidden={'fit','partial_fit','fit_transform','GridSearchCV','RandomizedSearchCV'}
        calls=[node.func.attr if isinstance(node.func,ast.Attribute) else node.func.id if isinstance(node.func,ast.Name) else ''
               for node in ast.walk(tree) if isinstance(node,ast.Call)]
        self.assertFalse(set(calls)&forbidden)

    def test_laptop_metadata_tolerates_missing_container_quota_files(self):
        from ml import laptop_benchmark as laptop
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(laptop.optional_text(Path(directory)/'not-exposed'))
            path=Path(directory)/'quota';path.write_text('max 100000\n')
            self.assertEqual(laptop.optional_text(path),'max 100000')


if __name__=='__main__':unittest.main()
