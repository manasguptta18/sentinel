import io,json,subprocess,tempfile,unittest
from pathlib import Path
import numpy as np
from .data import integer,NAMES
from .train import metrics,choose,sample,fit
ROOT=Path(__file__).resolve().parents[1]
BUILD=Path(__import__('os').environ.get('SENTINEL_CSV_BUILD',str(ROOT/'build-csv')))

class DataTests(unittest.TestCase):
 def test_integer_measurements(self):
  self.assertEqual(integer('1.2E3'),1200)
  for bad in ['-1','nan','Infinity','0.5','9007199254740993']:
   with self.assertRaises((ValueError,__import__('decimal').InvalidOperation)):integer(bad)
 def test_metrics_and_fpr(self):
  m=metrics(np.array([0,0,1,1]),np.array([.9,.1,.9,.1]),.5)
  self.assertEqual(m['confusion_matrix'],[[1,1],[1,1]]);self.assertEqual(m['recall'],.5);self.assertEqual(m['fpr'],.5)
 def test_threshold_selection_keeps_fpr_constraint(self):
  a=dict(metrics=dict(targets_met=False,recall=.5,fpr=.04,f1=.2));b=dict(metrics=dict(targets_met=False,recall=.9,fpr=.5,f1=.6))
  self.assertIs(choose([a,b]),a)
 def test_sampling_reproducible_and_grouped(self):
  y=np.array([0]*30+[1]*20);f=np.array([0]*30+[1]*10+[2]*10);d=np.array([0]*20+[1]*30)
  a=sample(y,f,d,cap=20);self.assertTrue(np.array_equal(a,sample(y,f,d,cap=20)));self.assertEqual(len(set(a)),20);self.assertEqual(sum(y[a]),10);self.assertEqual(set(f[a]),{0,1,2})
 def test_frozen_experiment_refuses_refit(self):
  with tempfile.TemporaryDirectory() as folder:
   p=Path(folder);(p/'FROZEN.json').write_text('{}')
   with self.assertRaises(RuntimeError):fit(p)

class NativeTests(unittest.TestCase):
 def test_native_shared_features_and_invalid_stats(self):
  r=subprocess.run([str(BUILD/'sentinel-cic-features')],input='3,2,25,5,8\n0,2,0,0,8\n3,2,25,5,0\n3,2,30,5,8\n',text=True,capture_output=True,check=True)
  lines=r.stdout.splitlines();self.assertEqual(lines[1:],['unknown']*3)
  actual=list(map(float,lines[0].split(',')));expected=[8/1e6,5,25,5,5,(8/1e6)/4,.4,25/(8/1e6),5/(8/1e6)]
  self.assertEqual(actual,expected)
 def test_native_validation_and_numeric_unknown(self):
  with tempfile.TemporaryDirectory() as folder:
   path=Path(folder)/'x.csv';path.write_text(','.join(NAMES)+'\n'+','.join(['nan']*9)+'\n')
   self.assertEqual(subprocess.run([str(BUILD/'sentinel-csv-predict'),str(path)],capture_output=True).returncode,2)
 def test_recorded_shadow_and_loss(self):
  fixture=Path('/workspace/work/hf-cic-parity/verified-125-segments.pcap')
  if not fixture.exists():self.skipTest('optional recorded cache not present')
  r=subprocess.run([str(BUILD/'sentinel-cic-shadow'),'--offline',str(fixture)],text=True,capture_output=True,check=True)
  rows=[json.loads(l) for l in r.stdout.splitlines()];self.assertEqual(sum(x['type']=='shadow_prediction' for x in rows),125)
  summary=json.loads(r.stderr);self.assertFalse(summary['coverage_lost']);self.assertEqual(summary['records'],3856)
  r=subprocess.run([str(BUILD/'sentinel-cic-shadow'),'--offline',str(fixture),'--reported-loss','5'],text=True,capture_output=True)
  self.assertEqual(r.returncode,2);self.assertEqual(len(r.stdout.splitlines()),1);self.assertTrue(json.loads(r.stderr)['coverage_lost'])
 def test_flow_capacity_forwarded_and_reported(self):
  fixture=Path('/workspace/work/hf-cic-parity/verified-125-segments.pcap')
  if not fixture.exists():self.skipTest('optional recorded cache not present')
  r=subprocess.run([str(BUILD/'sentinel-cic-shadow'),'--offline',str(fixture),'--flow-capacity','1'],text=True,capture_output=True,check=True)
  summary=json.loads(r.stderr);self.assertLessEqual(summary['peak_flows'],1);self.assertGreater(summary['unknown']['capacity'],0)
 def test_shadow_invalid_file_and_arguments(self):
  for args in [['--authorized-interface','any'],['--offline','/missing'],['--offline','/missing','--flow-capacity','0']]:
   self.assertEqual(subprocess.run([str(BUILD/'sentinel-cic-shadow'),*args],capture_output=True).returncode,2)

if __name__=='__main__':unittest.main()
