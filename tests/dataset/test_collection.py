"""Dataset audit contracts only; no estimators or performance evaluation."""
import csv
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools/dataset'))
import audit_collection as collection
from bridge_v2_pilot import META,NAMES,PLAN
from common import sha256,write_json
from labels import import_labels,create_tables


class Collection(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.runs=[];self.manifests=[]
        for i in range(2):
            sid=f's{i}';folder=self.root/sid;folder.mkdir()
            session={'id':sid,'device_group':sid,'capture_group':sid,'pcap':{'sha256':str(i)*64}}
            manifest=self.root/(sid+'.json');write_json(manifest,{'origin':'synthetic','sessions':[session]})
            values=['0']*28;values[1]='1'
            with (folder/'dataset.csv').open('w',newline='') as out:
                writer=csv.writer(out,lineterminator='\n');writer.writerow((*META,*NAMES))
                writer.writerow((str(i)*64,sid,sid,sid,str(i)*64,str(i),*values))
            write_json(folder/'report.json',{'plan_id':PLAN,'features':NAMES,'models_trained':False,'engine_sha256':'f'*64,
                       'dataset_sha256':sha256(folder/'dataset.csv'),'sessions':{sid:{}},'accepted_classes':{str(i):1}})
            self.runs.append(folder);self.manifests.append(manifest)
        self.policy=self.root/'policy.json'
        write_json(self.policy,{'components':{'s0':'s0','s1':'s1'},'historically_consumed_sessions':['s0']})

    def run_audit(self,name='out'):
        return collection.audit(self.runs,self.manifests,self.policy,self.root/name,30)

    def test_patterns_conflicting_labels_and_blocked_split_are_honest(self):
        r=self.run_audit();again=self.run_audit('again')
        self.assertEqual(r,again)
        self.assertEqual(r['classes'],{'0':1,'1':1})
        self.assertEqual(r['patterns']['unique_float32_vectors'],1)
        self.assertEqual(r['patterns']['duplicate_rows_beyond_first'],1)
        self.assertEqual(r['patterns']['vectors_shared_across_sessions'],1)
        self.assertEqual(r['patterns']['vectors_with_both_labels'],1)
        self.assertEqual(r['patterns']['rows_in_vectors_with_both_labels'],2)
        self.assertEqual(r['split_readiness']['status'],'blocked')
        self.assertIsNone(r['split_readiness']['assignments'])
        self.assertFalse(r['models_trained'])
        with self.assertRaisesRegex(ValueError,'output must be new'):self.run_audit()

    def test_digest_tampering(self):
        with (self.runs[0]/'dataset.csv').open('a') as f:f.write('changed\n')
        with self.assertRaisesRegex(ValueError,'digest differs'):self.run_audit()

    def test_duplicate_captures_and_shared_identity(self):
        m=json.loads(self.manifests[1].read_text());m['sessions'][0]['pcap']['sha256']='0'*64
        write_json(self.manifests[1],m)
        with self.assertRaisesRegex(ValueError,'duplicate session or capture'):self.run_audit()
        m['sessions'][0]['pcap']['sha256']='1'*64;m['sessions'][0]['device_group']='s0';write_json(self.manifests[1],m)
        with self.assertRaisesRegex(ValueError,'splits shared'):self.run_audit()

    def test_no_source_label_inference(self):
        source=self.root/'advertised-labelled.log'
        source.write_text('#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto duration missed_bytes\n')
        db=sqlite3.connect(':memory:');self.addCleanup(db.close);create_tables(db)
        with self.assertRaisesRegex(ValueError,'missing required original Zeek label fields'):
            import_labels(db,{'id':'missing','labels':{'resolved_path':str(source)}})

    def test_failure_cleans_staged_outputs(self):
        report=json.loads((self.runs[1]/'report.json').read_text());report['accepted_classes']={'0':20}
        write_json(self.runs[1]/'report.json',report)
        with self.assertRaisesRegex(ValueError,'class totals differ'):self.run_audit()
        self.assertFalse((self.root/'out').exists());self.assertFalse(list(self.root.glob('.collection-*')))


if __name__=='__main__':unittest.main(verbosity=2)
