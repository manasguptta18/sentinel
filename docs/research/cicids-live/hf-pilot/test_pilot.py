"""Cached research checks only;never fetches data or loads a model."""
import unittest,json,struct,tempfile,hashlib
from pathlib import Path
from unittest.mock import patch
import ranges
from ranges import ROOT
from pcapng import records,decode,key,build
class PilotChecks(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.data=(ROOT/'tuesday-first-4m.bin').read_bytes();cls.rows=list(records(cls.data));cls.result=json.loads((ROOT/'pilot-results.json').read_text())
 def test_pcapng_header_and_packet_count(self):self.assertEqual(len(self.rows),16694);self.assertEqual(self.rows[0]['offset'],92)
 def test_partial_tail_not_a_packet(self):
  self.assertEqual(len(list(records(self.data[:584]))),1)
 def test_corrupt_block_trailer_rejected(self):
  b=bytearray(self.data[:584]);b[580]^=1
  with self.assertRaises(ValueError):list(records(bytes(b)))
 def test_random_bytes_do_not_resynchronize(self):
  with self.assertRaises(ValueError):list(records(b'\0'*1024,1000))
 def test_fragment_is_not_decoded(self):
  r=next(x for x in self.rows if x['frame'][12:14]==b'\x08\x00' and x['frame'][23]==6);b=bytearray(r['frame']);b[20]|=0x20
  with self.assertRaisesRegex(ValueError,'fragment'):decode({**r,'frame':bytes(b)})
 def test_tcp_bounds_checked(self):
  r=next(x for x in self.rows if x['frame'][12:14]==b'\x08\x00' and x['frame'][23]==6);b=bytearray(r['frame']);off=14+(b[14]&15)*4;b[off+12]=0
  with self.assertRaisesRegex(ValueError,'tcp'):decode({**r,'frame':bytes(b)})
 def test_reverse_direction_same_lookup_key(self):
  p=next(decode(x) for x in self.rows if x['frame'][12:14]==b'\x08\x00' and x['frame'][23]==6);self.assertEqual(key(p),key({**p,'source':p['dest'],'dest':p['source']}))
 def test_source_packet_reconciliation(self):
  for d in self.result['source_diagnostics']:
   c=d['counters'];self.assertEqual(c['decoded'],c.get('closed_packets',0)+c.get('active_timeout_packets',0)+d['open_packets_excluded'])
 def test_only_unambiguous_joined_segments(self):
  self.assertEqual(self.result['matched_segments'],125);self.assertEqual(self.result['label_counts'],{'BENIGN':115,'FTP-Patator':10});self.assertTrue(self.result['join_uses_no_candidate_feature_values'])
 def test_nine_feature_parity(self):
  j=json.loads((ROOT/'nine-feature-parity.json').read_text());self.assertEqual((j['segments'],j['comparisons'],j['binary64_mismatches']),(125,1125,0))
 def test_small_raw_samples_roundtrip(self):
  for a in self.result['extracted_sample_artifacts']:
   b=(ROOT/a['file']).read_bytes();self.assertEqual(hashlib.sha256(b).hexdigest(),a['sha256']);self.assertEqual(len(list(records(b))),len(a['source_epbs']))
 def test_range_cache_fails_closed(self):
  with tempfile.TemporaryDirectory() as tmp,patch.object(ranges,'ROOT',Path(tmp)),patch('urllib.request.urlopen',side_effect=AssertionError('No network in tests')):
   (Path(tmp)/'bad').write_bytes(b'changed')
   with self.assertRaisesRegex(RuntimeError,'identity/hash'):ranges.fetch('bencorn','pcaps/Tuesday-WorkingHours.pcap',0,7,'bad')
 def test_transfer_budget_fails_before_network(self):
  with tempfile.TemporaryDirectory() as tmp,patch.object(ranges,'ROOT',Path(tmp)),patch('urllib.request.urlopen',side_effect=AssertionError('No network in tests')):
   (Path(tmp)/'ranges.json').write_text(json.dumps([{'bytes_read':ranges.LIMIT}]))
   with self.assertRaisesRegex(RuntimeError,'budget'):ranges.fetch('bencorn','pcaps/Tuesday-WorkingHours.pcap',0,1,'not-downloaded')
if __name__=='__main__':unittest.main(verbosity=2)
