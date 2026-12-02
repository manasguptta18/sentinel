"""Reproduce the bounded125-segment research pilot;never trains or starts capture."""
import json,subprocess,sys,hashlib
from ranges import ROOT,fetch
BASE=__import__('pathlib').Path(__file__).resolve().parent
def run(name):subprocess.run([sys.executable,str(BASE/name)],check=True,timeout=120)
def main():
 fetch('bencorn','csvs/GeneratedLabelledFlows.zip',283876488-65557,65557,'labels-zip-tail.bin')
 fetch('bencorn','pcaps/Tuesday-WorkingHours.pcap',0,4*1024*1024,'tuesday-first-4m.bin')
 run('inspect_sources.py');run('get_tuesday_labels.py')
 specs=[('tuesday-labelled-ftp-8m.bin',8101491628,8388608,'ftp-target-location.json'),('tuesday-ftp-midpoint-16m.bin',7128602428,16777216,'ftp-midpoint-location.json')]
 for name,offset,size,meta in specs:
  fetch('bencorn','pcaps/Tuesday-WorkingHours.pcap',offset,size,name)
  (ROOT/meta).write_text(json.dumps({'sample_start':offset,'sample_size':size})+'\n')
 from compare import compare
 compare((ROOT/'tuesday-first-4m.bin').read_bytes(),0,'benign-oriented')
 compare((ROOT/'tuesday-labelled-ftp-8m.bin').read_bytes(),8101491628,'ftp-labelled')
 compare((ROOT/'tuesday-ftp-midpoint-16m.bin').read_bytes(),7128602428,'ftp-midpoint')
 run('verify_witnesses.py');run('feature_parity.py');run('make_probe_input.py')
 result=json.loads((ROOT/'nine-feature-parity.json').read_text())
 if result['segments']!=125 or result['label_counts']!={'BENIGN':115,'FTP-Patator':10} or result['binary64_mismatches']!=0:raise RuntimeError('Pinned pilot result changed;investigate,do notadaptlabels')
 print('125 source-matchedsegments;1125/1125 derivedfeaturecomparisons. Not a traineddetector.')
if __name__=='__main__':main()
