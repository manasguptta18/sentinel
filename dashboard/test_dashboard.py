"""Offline dashboard contracts. No model fitting or final-test data access."""
import copy,csv,hashlib,http.client,io,json,math,os,subprocess,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
from dashboard import server as s
from dashboard.build import BINARY,ROOT,build


class ValidationTests(unittest.TestCase):
    def setUp(self):self.features=copy.deepcopy(s.EXAMPLES['examples'][0]['features'])
    def test_all27_match_frozen_plan(self):
        plan=json.loads((ROOT/'docs/ml-research/native/FEATURE_PLAN.json').read_text());self.assertEqual([f['key'] for f in s.FIELDS],plan['required_raw']);self.assertEqual(len(s.validate({'features':self.features})),27)
    def test_missing_extra_and_threshold_rejected(self):
        for data in [{},{'features':{}},{'features':self.features,'threshold':0.5},{'features':{**self.features,'attack_cat':'Normal'}}]:
            with self.subTest(data=list(data)):
                with self.assertRaises(ValueError):s.validate(data)
    def test_invalid_numeric_values(self):
        for value in [None,True,'2',float('nan'),float('inf'),-1,10**400]:
            with self.subTest(value=str(value)[:30]):
                f={**self.features,'dur':value}
                with self.assertRaises(ValueError):s.validate({'features':f})
    def test_integer_ttl_and_rule_code_ranges(self):
        for name,value in [('spkts',1.5),('sttl',256),('ct_state_ttl',7),('ct_srv_src',2**53)]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):s.validate({'features':{**self.features,name:value}})
    def test_categories_and_case_preserved(self):
        for value in ['a\nb','é','',('x'*65),'<script>']:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):s.validate({'features':{**self.features,'proto':value}})
        f=s.validate({'features':{**self.features,'state':'req','proto':'custom-proto'}});self.assertEqual(f['state'],'req');self.assertEqual(f['proto'],'custom-proto')
    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):json.loads('{"features":{},"features":{}}',object_pairs_hook=s.unique_object)
    def test_evidence_pins_and_arithmetic(self):
        e=s.EVIDENCE
        for p,pin in e['source_sha256'].items():self.assertEqual(hashlib.sha256((ROOT/p).read_bytes()).hexdigest(),pin)
        self.assertEqual(e['model']['threshold'],0.6);self.assertAlmostEqual(e['compression']['ratio'],222217/15657);self.assertAlmostEqual(e['resources']['reduction_percent'],100*(1-3.01171875/130.86328125))
    def test_only_validation_examples(self):
        self.assertEqual(len(s.EXAMPLES['examples']),2)
        for example in s.EXAMPLES['examples']:
            self.assertEqual(example['provenance']['partition'],'validation');self.assertEqual(len(example['features']),27);self.assertNotIn('label',example['features'])


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BINARY.exists():build()
        cls.native=s.NativeEngine()
    def test_original_cli_probability_label_and_leaf_parity(self):
        # Compile the preserved original CLI,not a Python model or copied tree.
        with tempfile.TemporaryDirectory() as tmp:
            original=Path(tmp)/'original'
            subprocess.run(['c++','-std=c++20','-O2','-fno-fast-math','-ffp-contract=off',str(ROOT/'inference/main.cpp'),'-o',str(original)],check=True,timeout=60)
            for example in s.EXAMPLES['examples']:
                f=example['features'];buf=io.StringIO();writer=csv.writer(buf);writer.writerow([x['key'] for x in s.FIELDS]);writer.writerow([f[x['key']] for x in s.FIELDS])
                result=subprocess.run([str(original),'-'],input=buf.getvalue(),capture_output=True,text=True,check=True,timeout=5);reference=next(csv.DictReader(result.stdout.splitlines()));actual=self.native.predict(f)
                self.assertEqual(actual['p_malicious'],float(reference['p_malicious']));self.assertEqual(actual['p_normal'],float(reference['p_normal']));self.assertEqual(actual['label'],int(reference['prediction']));self.assertEqual(actual['leaf'],int(reference['leaf']));self.assertGreaterEqual(actual['inference_ns'],0);self.assertGreater(actual['native_process_ms'],0)
    def test_examples_use_actual_model(self):
        for example in s.EXAMPLES['examples']:
            r=self.native.predict(example['features']);self.assertEqual(r['classification'],example['ground_truth']);self.assertEqual(r['threshold'],0.6)
    def test_missing_binary_fails(self):
        with self.assertRaises(RuntimeError):s.NativeEngine('/nonexistent/binary')
    def test_changed_binary_fails_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'predictor';p.write_bytes(b'not the engine');p.with_suffix('.build.json').write_text('{"binary_sha256":"wrong"}')
            with self.assertRaisesRegex(RuntimeError,'changed'):s.NativeEngine(p)
    def test_adapter_rejects_multiple_records(self):
        f=s.EXAMPLES['examples'][0]['features'];buf=io.StringIO();w=csv.writer(buf);w.writerow(f);w.writerow(f.values());w.writerow(f.values());p=subprocess.run([str(BINARY)],input=buf.getvalue(),capture_output=True,text=True,timeout=5);self.assertNotEqual(p.returncode,0);self.assertEqual(p.stdout,'')


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BINARY.exists():build()
        cls.http=s.Server(('127.0.0.1',0),s.NativeEngine());cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start();cls.port=cls.http.server_port
    @classmethod
    def tearDownClass(cls):cls.http.shutdown();cls.http.server_close();cls.thread.join()
    def request(self,method,path,data=None,headers=None):
        c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=10);c.request(method,path,body=data,headers=headers or {});r=c.getresponse();raw=r.read();c.close();return r.status,r.headers,raw
    def test_static_and_disclosure(self):
        status,h,b=self.request('GET','/');self.assertEqual(status,200);self.assertIn(b'Offline network intrusion classification prototype',b);self.assertIn("frame-ancestors 'none'",h['Content-Security-Policy'])
    def test_meta_and_examples_routes(self):
        self.assertEqual(len(json.loads(self.request('GET','/api/meta')[2])['fields']),27);self.assertEqual(len(json.loads(self.request('GET','/api/examples')[2])['examples']),2)
    def test_predict_actual_cpp(self):
        for x in s.EXAMPLES['examples']:
            status,h,b=self.request('POST','/api/predict',json.dumps({'features':x['features']}),{'Content-Type':'application/json'});self.assertEqual(status,200);self.assertEqual(json.loads(b)['classification'],x['ground_truth'])
    def test_cross_origin_and_host_rejected(self):
        self.assertEqual(self.request('GET','/',headers={'Host':'attacker.example'})[0],403);self.assertEqual(self.request('POST','/api/predict','{}',{'Content-Type':'application/json','Origin':'https://attacker.example'})[0],403)
    def test_missing_fields_wrong_type_and_bad_json(self):
        for body in ['{','{"features":{}}','{"features":{},"features":{}}','{"features":NaN}']:
            self.assertEqual(self.request('POST','/api/predict',body,{'Content-Type':'application/json'})[0],400)
        self.assertEqual(self.request('POST','/api/predict','{}')[0],415)
    def test_body_bound(self):self.assertEqual(self.request('POST','/api/predict','x'*32769,{'Content-Type':'application/json'})[0],413)
    def test_no_file_serving_outside_whitelist(self):self.assertEqual(self.request('GET','/../inference/generated_tree.hpp')[0],404)
    def test_engine_failure_has_no_partial_prediction(self):
        with patch.object(self.http.engine,'predict',side_effect=RuntimeError('failure')):
            status,h,b=self.request('POST','/api/predict',json.dumps({'features':s.EXAMPLES['examples'][0]['features']}),{'Content-Type':'application/json'});self.assertEqual(status,503);self.assertNotIn('p_malicious',json.loads(b))

if __name__=='__main__':unittest.main()
