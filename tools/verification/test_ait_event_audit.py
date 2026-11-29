"""Independent fixtures for packet/event QC;no trained models or raw datasets."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from tools.verification.ait_event_audit import read_events,records,correspondence,audit
from tools.verification.test_kitsune_audit import ipv4,tcp


def event(label=1,second=1642996613):return {'source':'1.2.3.4','second':second,'method':'GET','target_hash':hashlib.sha256(b'/').hexdigest(),'label':label,'line':1}
def request(second=1642996613):return {**event(second=second),'tuple_hash':'tuple','ordinal':7,'timestamp_ns':second*1000000000+1}

class EventAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
    def pair(self,labels):
        log=self.root/'log';lab=self.root/'labels'
        log.write_text('1.2.3.4 - - [24/Jan/2022:03:56:53 +0000] "GET / HTTP/1.1" 200 123 "-" "agent"\n')
        lab.write_text(''.join(json.dumps(x)+'\n' for x in labels));return log,lab
    def test_one_based_original_lines_and_normal_log_semantics(self):
        log,lab=self.pair([]);events,info=read_events(log,lab);self.assertEqual(events[0]['label'],0);self.assertEqual(events[0]['second'],1642996613)
        lab.write_text(json.dumps({'line':1,'labels':['scan']})+'\n');self.assertEqual(read_events(log,lab)[0][0]['label'],1)
    def test_invalid_and_duplicate_label_lines(self):
        for labels in [[{'line':0,'labels':['a']}],[{'line':2,'labels':['a']}],[{'line':1,'labels':[]}],[{'line':1,'labels':['a']}]*2,[{'line':1,'labels':'attack'}],[{'line':1,'labels':[1]}],[{'line':1,'labels':['a','a']}]]:
            with self.subTest(labels=labels):
                log,lab=self.pair(labels)
                with self.assertRaises(ValueError):read_events(log,lab)
    def test_unique_witness(self):
        r=correspondence([event()],[request()]);self.assertEqual(r['counts']['label_1_unique_request_witness'],1);self.assertFalse(r['all_packet_labels_generated'])
    def test_two_packet_candidates_quarantined(self):
        r=correspondence([event()],[request(),request()]);self.assertEqual(r['counts']['label_1_ambiguous'],1)
    def test_one_packet_two_log_lines_quarantined(self):
        r=correspondence([event(),event()],[request()]);self.assertEqual(r['counts']['label_1_ambiguous'],2)
    def test_port_label_shortcut_is_reported(self):
        normal=request();normal['server_port']=80
        attack=request(1642996614);attack['server_port']=443
        result=correspondence([event(0),event(1,1642996614)],[normal,attack])
        self.assertEqual(result['unique_witness_server_ports_by_label'],{'0':{'80':1},'1':{'443':1}})
    def test_other_second_not_widened(self):
        r=correspondence([event()],[request(second=1642996614)]);self.assertEqual(r['counts']['label_1_unmatched'],1)
    def test_source_method_target_all_required(self):
        for key,value in [('source','8.8.8.8'),('method','POST'),('target_hash','different')]:
            with self.subTest(key=key):
                r=request();r[key]=value;self.assertEqual(correspondence([event()],[r])['counts']['label_1_unmatched'],1)
    def test_mixed_tuple_not_silently_labelled(self):
        r=correspondence([event(0),event(1,1642996614)],[request(),request(1642996614)]);self.assertEqual(r['mixed_label_tuple_keys'],1)
    def test_full_stream_original_ordinal_and_retransmission_dedup(self):
        log,lab=self.pair([{'line':1,'labels':['scan']}]);packet=ipv4(tcp()+b'GET / HTTP/1.1\r\nHost: test\r\n\r\n')
        raw=b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,262144,1)
        for sec in [1642996613,1642996613]:raw+=struct.pack('<IIII',sec,1,len(packet),len(packet))+packet
        p=self.root/'pcap';p.write_bytes(raw);r=audit(p,log,lab,'5.6.7.8')
        self.assertEqual(r['packet_counts']['packets'],2);self.assertEqual(r['packet_counts']['request_line_retransmission_duplicates'],1)
        self.assertEqual(r['correspondence']['counts']['label_1_unique_request_witness'],1)
        self.assertEqual(r['correspondence']['example_witnesses'][0]['packet_ordinal'],0)
        self.assertEqual(r,audit(p,log,lab,'5.6.7.8'))
    def test_short_record_rejected(self):
        p=self.root/'pcap';p.write_bytes(b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,262144,1)+b'abc')
        with self.assertRaisesRegex(ValueError,'short record'):list(records(p))
    def test_caplen_exceeds_wire_rejected(self):
        p=self.root/'pcap';p.write_bytes(b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,262144,1)+struct.pack('<IIII',1,1,8,4)+b'abcdabcd')
        with self.assertRaises(ValueError):list(records(p))
    def test_bad_pcap_rejected(self):
        p=self.root/'pcap';p.write_bytes(b'invalid')
        with self.assertRaisesRegex(ValueError,'classic PCAP'):list(records(p))

class TSharkAndAcquisitionTests(unittest.TestCase):
    def test_tshark_schema_rejected(self):
        from tools.verification.ait_event_audit import read_tshark_fields
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'tsv';p.write_text('wrong\n')
            with self.assertRaisesRegex(ValueError,'schema'):read_tshark_fields(p)
    def test_tshark_fields_taint_and_request(self):
        import csv
        from tools.verification.ait_event_audit import read_tshark_fields
        keys=['frame.number','frame.time_epoch','ip.src','ip.dst','tcp.srcport','tcp.dstport','tcp.stream','tcp.seq_raw','http.request.method','http.request.uri','ip.len','frame.len','frame.cap_len']
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'tsv'
            with p.open('w',newline='') as f:
                w=csv.writer(f,delimiter='\t');w.writerow(keys)
                w.writerow([1,'1642996613.000001','1.2.3.4','10.143.2.4',123,443,0,10,'GET','/',40,54,54])
                w.writerow([2,'1642996613.5','10.143.2.4','1.2.3.4',443,123,0,20,'','',2000,1500,1500])
            req,taint,c=read_tshark_fields(p);self.assertEqual(len(req),1);self.assertIn(req[0]['tuple_hash'],taint);self.assertEqual(c['inconsistent_ip_length_rows'],1)
            self.assertEqual(correspondence([event()],req,taint)['counts']['label_1_observed_length_taint'],1)
    def test_http_fields_multiple_messages_quarantined(self):
        import csv
        from tools.verification.ait_event_audit import read_tshark_fields
        keys=['frame.number','frame.time_epoch','ip.src','ip.dst','tcp.srcport','tcp.dstport','tcp.stream','tcp.seq_raw','http.request.method','http.request.uri','ip.len','frame.len','frame.cap_len']
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'tsv'
            with p.open('w',newline='') as f:
                w=csv.writer(f,delimiter='\t');w.writerow(keys);w.writerow([1,'1642996613','1.2.3.4','10.143.2.4',123,80,0,1,'GET|GET','/|/a',40,54,54])
            req,taint,c=read_tshark_fields(p);self.assertEqual(req,[]);self.assertEqual(c['multivalued_or_invalid_rows'],1)
    def test_exact_range_rejects_full_archive_response(self):
        from unittest.mock import patch,MagicMock
        from tools.verification import ait_member_acquire as m
        response=MagicMock();response.status=200;response.headers={};response.__enter__.return_value=response
        with patch.object(m.urllib.request,'urlopen',return_value=response):
            with self.assertRaisesRegex(ValueError,'range not honored'):m.get(0,30)
        response.read.assert_not_called()
    def test_exact_range_and_size(self):
        from unittest.mock import patch,MagicMock
        from tools.verification import ait_member_acquire as m
        response=MagicMock();response.status=206;response.headers={'Content-Range':f'bytes 4-6/{m.TOTAL}'};response.read.return_value=b'abc';response.__enter__.return_value=response
        with patch.object(m.urllib.request,'urlopen',return_value=response):self.assertEqual(m.get(4,3),b'abc')
        response.read.return_value=b'ab'
        with patch.object(m.urllib.request,'urlopen',return_value=response):
            with self.assertRaisesRegex(ValueError,'size mismatch'):m.get(4,3)
    def test_range_budget_checked_before_network(self):
        from unittest.mock import patch
        from tools.verification import ait_member_acquire as m
        with patch.object(m.urllib.request,'urlopen') as request:
            with self.assertRaisesRegex(ValueError,'budget'):m.get(0,17*1024**2)
            request.assert_not_called()

if __name__=='__main__':unittest.main()
