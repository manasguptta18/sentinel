"""Independent CLI failure/contract regression tests (set SENTINEL_NATIVE_BUILD)."""
import csv
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from ml.cpp_export import ROOT


class NativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build=Path(os.environ.get('SENTINEL_NATIVE_BUILD',ROOT/'build-inference-release')).resolve()
        cls.binary=cls.build/'sentinel-tree'
        if not cls.binary.exists():raise unittest.SkipTest('build standalone inference first')
        cls.plan=json.loads((ROOT/'docs/ml-research/native/FEATURE_PLAN.json').read_text())
        cls.columns=cls.plan['required_raw'];cls.row=['0']*24+['udp','-','REQ']

    def run_csv(self,rows,header=None):
        stream=io.StringIO();writer=csv.writer(stream);writer.writerow(header or self.columns);writer.writerows(rows)
        return subprocess.run([str(self.binary),'-'],input=stream.getvalue(),text=True,capture_output=True,timeout=10)

    def test_reordered_header_and_extra_unused_fields(self):
        a=self.run_csv([self.row]);b=self.run_csv([list(reversed(self.row))+['ignored']],list(reversed(self.columns))+['rate'])
        self.assertEqual(a.returncode,0);self.assertEqual(a.stdout,b.stdout)

    def test_invalid_required_values(self):
        for value in ('inf','-inf','0x1p0','1e400','2junk','1e','a'*129):
            row=self.row.copy();row[0]=value;r=self.run_csv([row]);self.assertNotEqual(r.returncode,0,value);self.assertIn('discard partial output',r.stderr)

    def test_unknown_category_and_csv_quoting(self):
        for value in ('unknown','u,dp','u"dp','','UDP'):
            row=self.row.copy();row[24]=value;self.assertEqual(self.run_csv([row]).returncode,0)
        row=self.row.copy();row[24]='x'*65;self.assertNotEqual(self.run_csv([row]).returncode,0)

    def test_partial_failure_count(self):
        bad=self.row.copy();bad[4]='bad';r=self.run_csv([self.row,bad,self.row]);self.assertNotEqual(r.returncode,0)
        self.assertIn('FAILED after rows=1',r.stderr);self.assertEqual(len(r.stdout.splitlines()),2)

    def test_header_and_row_failures(self):
        self.assertNotEqual(self.run_csv([self.row[:-1]]).returncode,0)
        self.assertNotEqual(self.run_csv([self.row],self.columns[:-1]+[self.columns[0]]).returncode,0)
        for value in ('\0','x'*16385):
            row=self.row.copy();row[24]=value;self.assertNotEqual(self.run_csv([row]).returncode,0)

    def test_missing_imputation_and_zero_rows(self):
        row=self.row.copy();row[0]='';self.assertEqual(self.run_csv([row]).returncode,0)
        r=self.run_csv([]);self.assertEqual(r.returncode,0);self.assertIn('complete rows=0',r.stderr)

    def test_model_identity(self):
        r=subprocess.run([str(self.binary),'--info'],text=True,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0);self.assertIn(self.plan['model_sha256'],r.stdout)
        self.assertIn('179 nodes; threshold 0.6',r.stdout)


if __name__=='__main__':unittest.main()
