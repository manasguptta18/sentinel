"""Small independent correctness tests; preprocessors only, never classifiers."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import numpy as np
import joblib
import pandas as pd
from scipy import sparse
from ml import unsw


def fixture(n=200):
    f=pd.DataFrame({name:np.zeros(n) for name in unsw.COLUMNS})
    f['id']=np.arange(1,n+1);f['dur']=np.arange(n,dtype=float)
    f['proto']='tcp';f['service']='-';f['state']='FIN'
    f['label']=np.arange(n)%2
    f['attack_cat']=np.where(f.label.eq(0),'Normal','Fuzzers')
    return f


class PreparedData(unittest.TestCase):
    def test_whitelist_is42_and_forbidden_metadata_never_changes_transform(self):
        f=fixture(10);p=unsw.make_preprocessor();a=p.fit_transform(f)
        self.assertEqual(len(unsw.FEATURES),42);self.assertEqual(len(unsw.NUMERIC),39)
        changed=f.copy();changed['label']=1-changed.label;changed['attack_cat']='SECRET';changed['id']+=10000
        b=p.transform(changed)
        np.testing.assert_array_equal(a.toarray() if sparse.issparse(a) else a,b.toarray() if sparse.issparse(b) else b)
        self.assertFalse(any(x.endswith(('__id','__label','__attack_cat')) for x in p.get_feature_names_out()))

    def test_train_only_statistics_and_unknown_categories(self):
        train=fixture(10);validation=fixture(3);validation['dur']=1000000;validation['proto']='unseen'
        p=unsw.make_preprocessor().fit(train[list(unsw.FEATURES)])
        scaler=p.named_transformers_['numeric'].named_steps['scale']
        before=scaler.mean_.copy();result=p.transform(validation[list(unsw.FEATURES)])
        self.assertEqual(scaler.mean_[0],4.5);np.testing.assert_array_equal(before,scaler.mean_)
        self.assertEqual(p.named_transformers_['categorical'].categories_[0].tolist(),['tcp'])
        self.assertTrue(np.isfinite(result.data).all())
        dense=result.toarray() if sparse.issparse(result) else result
        self.assertEqual(np.count_nonzero(dense[:,len(unsw.NUMERIC)]),0)

    def test_groups_ignore_labels_ids_and_normalize_signed_zero(self):
        a=fixture(3);b=a.copy();b['id']+=100;b['label']=1-b.label;b['attack_cat']='other';b['source_file']='different'
        np.testing.assert_array_equal(unsw.patterns(a),unsw.patterns(b))
        b['dur']=a.dur;b.loc[0,'dur']=-0.0
        np.testing.assert_array_equal(unsw.patterns(a),unsw.patterns(b))
        b.loc[0,'dur']=0.1;self.assertNotEqual(unsw.patterns(a)[0],unsw.patterns(b)[0])

    def test_split_is_deterministic_and_conflicting_duplicates_never_cross(self):
        f=fixture();conflicting=f.iloc[:20].copy();conflicting['label']=1-conflicting.label
        f=pd.concat([f,conflicting],ignore_index=True);groups=unsw.patterns(f)
        p=unsw.split_groups(f,groups);np.testing.assert_array_equal(p,unsw.split_groups(f,groups))
        np.testing.assert_array_equal(p[:20],p[200:])
        self.assertEqual(set(p),{'train','validation','test'})
        self.assertEqual(pd.DataFrame({'g':groups,'p':p}).groupby('g').p.nunique().max(),1)

    def test_loader_rejects_missing_unknown_and_inconsistent_labels(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'x.csv';f=fixture(10)
            f.to_csv(path,index=False);self.assertEqual(len(unsw.read_table(path)),10)
            for column,value in [('label',2),('label',1),('attack_cat','Unknown'),('dur',np.inf),('state','')]:
                bad=f.copy();bad.loc[0,column]=value;bad.to_csv(path,index=False)
                with self.assertRaises(ValueError):unsw.read_table(path)
            f.drop(columns='proto').to_csv(path,index=False)
            with self.assertRaises(ValueError):unsw.read_table(path)

    def test_cached_corruption_never_silently_overwrites_or_downloads(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/unsw.FILES[0];path.write_text('corrupt')
            with patch('urllib.request.urlopen') as request:
                with self.assertRaises(ValueError):unsw.acquire(d)
                request.assert_not_called()
            self.assertEqual(path.read_text(),'corrupt')

    def test_source_normalization_is_only_bom_and_newlines(self):
        with tempfile.TemporaryDirectory() as d:
            a,b=Path(d)/'a',Path(d)/'b'
            a.write_bytes(b'\xef\xbb\xbfx,y\r\n1,2\r\n');b.write_bytes(b'x,y\n1,2\n')
            self.assertEqual(unsw.normalized_digest(a),unsw.normalized_digest(b))
            b.write_bytes(b'x,y\n1,3\n')
            self.assertNotEqual(unsw.normalized_digest(a),unsw.normalized_digest(b))

    def test_preprocessor_serialization_preserves_names_and_values(self):
        f=fixture(10);p=unsw.make_preprocessor().fit(f[list(unsw.FEATURES)])
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'preprocessor.joblib';joblib.dump(p,path);q=joblib.load(path)
            np.testing.assert_array_equal(p.transform(f),q.transform(f))
            np.testing.assert_array_equal(p.get_feature_names_out(),q.get_feature_names_out())

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'evidence';path.write_text('preserved')
            with self.assertRaisesRegex(ValueError,'output must be new'):unsw.prepare('/not-needed',path)
            self.assertEqual(path.read_text(),'preserved')


if __name__=='__main__':unittest.main(verbosity=2)
