"""libpcap link-time fixtures only: no live interface or socket is opened."""
import json,os,struct,subprocess,tempfile,unittest
from pathlib import Path
from .test_pipeline import BUILD
from .data import NAMES

def frame(flags,reverse=False,seq=10,ack=0):
    b=bytearray(54);b[12:14]=b'\x08\x00';b[14]=0x45;b[16:18]=(40).to_bytes(2,'big');b[23]=6
    b[26:30]=bytes([10,0,0,2 if reverse else 1]);b[30:34]=bytes([10,0,0,1 if reverse else 2])
    b[34:38]=struct.pack('!HH',80 if reverse else 1000,1000 if reverse else 80);b[38:46]=struct.pack('!II',seq,ack);b[46]=0x50;b[47]=flags
    return b

def pcap():
    out=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,262144,1)
    for t,b in [(1,frame(2)),(2,frame(18,True,30,11)),(3,frame(16,False,11,31)),(10,frame(17,True,31,11))]:out+=struct.pack('<4I',1,t,len(b),len(b))+b
    return out

class PassiveAdapterTests(unittest.TestCase):
 def run_fixture(self,mode,data=None):
    if not (BUILD/'sentinel-csv-live-fixture').exists():self.skipTest('libpcap fixture not built')
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'safe.pcap';path.write_bytes(pcap() if data is None else data)
        env=dict(os.environ,SENTINEL_PCAP_FIXTURE=mode,SENTINEL_PCAP_FIXTURE_FILE=str(path))
        return subprocess.run([str(BUILD/'sentinel-csv-live-fixture'),'--authorized-interface','fixture','--seconds','1','--packets','4'],env=env,text=True,capture_output=True,timeout=10)
 def test_full_passive_path_scores_actual_model(self):
    r=self.run_fixture('file');self.assertEqual(r.returncode,0,r.stderr)
    rows=list(map(json.loads,r.stdout.splitlines()));scores=[x for x in rows if x['type']=='shadow_prediction'];self.assertEqual(len(scores),1);self.assertEqual(scores[0]['features'][1],4)
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'features.csv';path.write_text(','.join(NAMES)+'\n'+','.join(format(v,'.17g') for v in scores[0]['features'])+'\n')
        direct=subprocess.run([str(BUILD/'sentinel-csv-predict'),str(path)],text=True,capture_output=True,check=True)
        expected=float(direct.stdout.splitlines()[1].split(',')[0]);self.assertEqual(scores[0]['malicious_probability'],expected)
    self.assertTrue(0<=scores[0]['malicious_probability']<=1);self.assertGreaterEqual(scores[0]['inference_ns'],0)
    self.assertFalse(json.loads(r.stderr.splitlines()[-1])['coverage_lost'])
 def test_drop_before_completion_is_unknown(self):
    r=self.run_fixture('drop');self.assertEqual(r.returncode,2)
    self.assertNotIn('shadow_prediction',r.stdout);s=json.loads(r.stderr.splitlines()[-1]);self.assertEqual(s['reported_lost'],5);self.assertEqual(s['unknown']['coverage'],4)
 def test_statistics_failure_and_unsupported_link(self):
    for mode in ('stats-failure','cooked','read-error','bad-metadata','bad-time'):
        r=self.run_fixture(mode);self.assertEqual(r.returncode,2);self.assertNotIn('shadow_prediction',r.stdout);self.assertIn('unknown capture_error',r.stderr)
 def test_unfinished_connection_never_normal(self):
    b=pcap();r=self.run_fixture('file',b[:24+3*(16+54)])
    self.assertEqual(r.returncode,2);self.assertNotIn('shadow_prediction',r.stdout)

if __name__=='__main__':unittest.main()
