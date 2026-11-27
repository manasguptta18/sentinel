"""Inspection contracts use synthetic headers only; no network is opened."""
import csv
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

INSPECT,CORE,PCAP,FIXTURE=sys.argv[1:];sys.argv=[sys.argv[0]]

def invoke(*args):
    return subprocess.run([INSPECT,*args],capture_output=True,text=True,timeout=20)

def metrics(result):
    return next(json.loads(line) for line in result.stderr.splitlines() if line.startswith('{') and json.loads(line).get('type')=='inspection_metrics')

class Inspection(unittest.TestCase):
    def test_bounded_benchmark_and_samples(self):
        for mode in ('decode','features'):
            r=invoke('--benchmark','--packets','1000','--flows','8','--samples','2','--quiet','--mode',mode)
            self.assertEqual(r.returncode,0,r.stderr)
            m=metrics(r)
            self.assertEqual((m['records'],m['decoded']),(1000,1000))
            self.assertFalse(m['training_eligible'])
            self.assertGreater(m['peak_rss_kib'],0)
            self.assertGreater(m['wall_seconds'],0)
            self.assertGreaterEqual(m['cpu_seconds'],0)
            self.assertEqual(r.stdout,'')
            samples=[json.loads(x) for x in r.stderr.splitlines() if x.startswith('{') and json.loads(x)['type']=='packet_sample']
            self.assertEqual(len(samples),2)
            self.assertEqual(samples[0]['ip_bytes'],28)
            self.assertEqual(samples[0]['direction'],'unknown')
            if mode=='features':
                summary=next(json.loads(x) for x in r.stderr.splitlines() if x.startswith('{') and json.loads(x)['type']=='summary')
                self.assertEqual(summary['aggregated'],1000)
                self.assertLessEqual(m['peak_flows'],16)
                self.assertLessEqual(m['peak_reorder'],101)
                for loss in ('late','flow_dropped','reorder_dropped','overflow'):self.assertEqual(summary[loss],0)

    def test_options_fail_before_any_capture(self):
        for args in [[],['--interface','eth0'],['--authorized-interface','any'],['--authorized-interface','x'*16],
                     ['--benchmark','--packets','0'],['--benchmark','--packets','10000001'],
                     ['--benchmark','--seconds','301'],['--benchmark','--samples','17'],
                     ['--benchmark','--flows','1025'],['--benchmark','--mode','bad'],
                     ['--offline','unused','--mode','decode'],['--benchmark','--offline','unused'],['--offline','unused','--packets','1'],['--benchmark','--seconds','1']]:
            self.assertNotEqual(invoke(*args).returncode,0,args)
        self.assertEqual(invoke('--help').returncode,0)
        if PCAP=='OFF':
            r=invoke('--authorized-interface','unused','--seconds','1','--quiet')
            self.assertNotEqual(r.returncode,0)
            self.assertIn('SENTINEL_ENABLE_PCAP=ON',r.stderr)

    @unittest.skipUnless(PCAP=='ON','requires optional libpcap fixture')
    def test_simulated_live_control_and_loss(self):
        for scenario in ('normal','drop','stats-failure','bad-metadata','read-error','cooked','idle'):
            args=[FIXTURE,'--authorized-interface','test-only','--packets','2','--seconds','1','--quiet']
            r=subprocess.run(args,capture_output=True,text=True,timeout=10,env={**os.environ,'SENTINEL_PCAP_FIXTURE':scenario})
            if scenario in ('bad-metadata','read-error','cooked'):
                self.assertNotEqual(r.returncode,0,scenario)
                continue
            self.assertEqual(r.returncode,0,r.stderr)
            m=metrics(r)
            self.assertEqual(m['records'],0 if scenario=='idle' else 2)
            if scenario=='idle':self.assertEqual(m['stop'],'duration_limit')
            if scenario in ('drop','stats-failure'):
                summary=next(json.loads(x) for x in r.stderr.splitlines() if json.loads(x)['type']=='summary')
                self.assertFalse(summary['read_complete'])
                self.assertTrue(summary['capture_degraded'])
            self.assertFalse(m['training_eligible'])
        # The same two normalized observations must have identical feature bytes.
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'equivalent.pcap'
            frame=bytes.fromhex('00000000000000000000000008004500001c00000000401100000a0000010a00000204d2003500080000')
            data=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
            for sec in (1,2):data+=struct.pack('<IIII',sec,0,len(frame),len(frame))+frame
            path.write_bytes(data)
            offline=subprocess.run([CORE,'--offline',str(path)],capture_output=True,text=True,timeout=10)
            live=subprocess.run([FIXTURE,'--authorized-interface','test-only','--packets','2'],capture_output=True,text=True,timeout=10,env={**os.environ,'SENTINEL_PCAP_FIXTURE':'normal'})
            self.assertEqual(live.returncode,0,live.stderr)
            self.assertEqual(live.stdout,offline.stdout)

    @unittest.skipUnless(PCAP=='ON','requires optional libpcap')
    def test_offline_parity_and_invalid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'synthetic.pcap'
            frame=bytes.fromhex('00000000000000000000000008004500001c00000000401100000a0000010a00000204d2003500080000')
            data=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
            for sec in range(5):data+=struct.pack('<IIII',sec,0,len(frame),len(frame))+frame
            path.write_bytes(data)
            old=subprocess.run([CORE,'--offline',str(path)],capture_output=True,text=True,timeout=20)
            new=invoke('--offline',str(path),'--samples','1')
            self.assertEqual(new.returncode,0,new.stderr)
            self.assertEqual(new.stdout,old.stdout)
            self.assertEqual(metrics(new)['decoded'],5)
            self.assertIsNone(metrics(new)['records'])
            old_summary=next(json.loads(x) for x in old.stderr.splitlines() if json.loads(x)['type']=='summary')
            new_summary=next(json.loads(x) for x in new.stderr.splitlines() if json.loads(x)['type']=='summary')
            self.assertEqual(old_summary,new_summary)
            path.write_bytes(data[:-1])
            broken=invoke('--offline',str(path),'--quiet')
            self.assertNotEqual(broken.returncode,0)
            self.assertFalse(any('inspection_metrics' in x for x in broken.stderr.splitlines()))
            path.write_bytes(data)
            with open('/dev/full','w') as full:
                failed=subprocess.run([INSPECT,'--offline',str(path)],stdout=full,stderr=subprocess.PIPE,text=True,timeout=20)
                self.assertNotEqual(failed.returncode,0)

if __name__=='__main__':unittest.main()
