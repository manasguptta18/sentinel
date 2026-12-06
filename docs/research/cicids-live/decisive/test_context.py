import copy
import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'cohort'))
from admission import candidate, legacy_segments, CONTEXT_US
from context import load_context, REVISION, SOURCE


def packet(t, flags):
    return dict(time=t, flags=flags)


class ContextTests(unittest.TestCase):
    def test_one_second_guard_is_not_legacy_history(self):
        flow=[packet(1_000_001,2),packet(2_000_000,17)]
        self.assertFalse(candidate(flow,0,10_000_000))
        self.assertTrue(candidate(flow,0,10_000_000,capture_start=True))

    def test_exact_timeout_context_boundary(self):
        flow=[packet(CONTEXT_US,2),packet(CONTEXT_US+1,17)]
        self.assertTrue(candidate(flow,0,CONTEXT_US+1_000_001))
        self.assertFalse(candidate(flow,1,CONTEXT_US+1_000_001))

    def test_warm_start_with_new_syn_is_not_initial_syn(self):
        flow=[packet(130_000_000,16),packet(140_000_000,2),packet(140_000_001,17)]
        segments=list(legacy_segments(flow))
        self.assertEqual(len(segments),1)
        self.assertFalse(candidate(segments[0][1],0,200_000_000))

    def test_timeout_precedes_fin_and_rst_does_not_close(self):
        packets=[packet(0,16),packet(1,4),packet(CONTEXT_US,16),packet(CONTEXT_US+1,17)]
        parts=list(legacy_segments(packets))
        self.assertEqual([p[0] for p in parts],['timeout','range_end'])
        self.assertEqual(len(parts[0][1]),3)

    def test_nonmonotonic_tuple_is_rejected(self):
        with self.assertRaises(ValueError):
            list(legacy_segments([packet(10,2),packet(9,16)]))

    def test_real_row_177188_is_appendix_and_matches_base_statistics(self):
        witness=json.loads((Path(__file__).with_name('witness.json')).read_text())
        packets=[p for s in witness['segments'] for p in s['packets']]
        replay=list(legacy_segments(packets))
        target=next(f for reason,f in replay if f[0]['time']==1499262602942144)
        annotation=next(a['values'] for a in witness['annotations'] if a['ordinal']==177188)
        forward=target[0]['source']
        self.assertEqual(target[0]['flags'],16)
        self.assertEqual(target[0]['window'],274)
        self.assertEqual(target[-1]['time']-target[0]['time'],int(annotation['Flow Duration']))
        self.assertEqual(sum(p['source']==forward for p in target),int(annotation['Total Fwd Packets']))
        self.assertEqual(sum(p['source']!=forward for p in target),int(annotation['Total Backward Packets']))
        self.assertEqual(sum(p['payload'] for p in target if p['source']==forward),int(annotation['Total Length of Fwd Packets']))
        self.assertEqual(sum(p['payload'] for p in target if p['source']!=forward),int(annotation['Total Length of Bwd Packets']))
        self.assertEqual(max(p['payload'] for p in target),int(annotation['Max Packet Length']))
        self.assertEqual(sum(p['flags']&0x17==2 for p in target),1)
        self.assertFalse(candidate(target,witness['first_us'],witness['last_us']))

    def test_old_short_range_witness_belongs_to_previous_legacy_segment(self):
        witness=json.loads(Path(__file__).with_name('witness.json').read_text())
        previous=next(s['packets'] for s in witness['segments']
                      if any(p['offset']==9054047920 for p in s['packets']))
        self.assertEqual(previous[0]['flags'],4)
        old=[p for p in previous if 1499262602938716<=p['time']<=1499262602941349]
        self.assertEqual(len(old),9)
        self.assertEqual(old[-1]['time']-old[0]['time'],2633)
        self.assertEqual(sum(p['payload'] for p in old),11922)
        self.assertFalse(candidate(previous,witness['first_us'],witness['last_us']))

    def test_contiguous_source_cache_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);payload=b'checked source';name='Wednesday-workingHours-100-14.gz'
            (root/name).write_bytes(gzip.compress(payload))
            manifest=dict(path=SOURCE,start=100,chunks=[dict(start=100,bytes=len(payload))])
            receipt=dict(path=SOURCE,revision=REVISION,start=100,bytes=len(payload),cache_file=name,
                         sha256=hashlib.sha256(payload).hexdigest())
            (root/'Wednesday-context.json').write_text(json.dumps(manifest))
            (root/'ranges.json').write_text(json.dumps([receipt]))
            self.assertEqual(load_context(root)[0],payload)
            broken=copy.deepcopy(manifest);broken['chunks'][0]['start']=101
            (root/'Wednesday-context.json').write_text(json.dumps(broken))
            with self.assertRaises(ValueError):load_context(root)
            (root/'Wednesday-context.json').write_text(json.dumps(manifest))
            receipt['sha256']='0'*64;(root/'ranges.json').write_text(json.dumps([receipt]))
            with self.assertRaises(ValueError):load_context(root)


if __name__=='__main__':unittest.main()
