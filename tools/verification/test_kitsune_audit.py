"""Synthetic QC regression tests. No training data or runtime feature engine."""
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from tools.verification.kitsune_audit import Pcapng,audit,classic,digest_stream,options,parse_header


def block(kind,body,en='<'):
    n=len(body)+12
    return struct.pack(en+'II',kind,n)+body+struct.pack(en+'I',n)


def capture(packets,en='<',resolution=None):
    sh=block(0x0a0d0d0a,struct.pack(en+'IHHq',0x1a2b3c4d,1,0,-1),en)
    opts=b'' if resolution is None else struct.pack(en+'HH',9,1)+bytes([resolution])+b'\0'*3
    out=sh+block(1,struct.pack(en+'HHI',1,0,262144)+opts,en)
    for ts,data,wire in packets:
        out+=block(6,struct.pack(en+'IIIII',0,ts>>32,ts&0xffffffff,len(data),wire)+data+b'\0'*((-len(data))%4),en)
    return out


def ethernet(etype,payload):return b'\0'*12+struct.pack('!H',etype)+payload


def ipv4(payload,proto=6,ihl=5,frag=0):
    h=bytearray(ihl*4);h[0]=0x40|ihl;h[2:4]=struct.pack('!H',len(h)+len(payload));h[6:8]=struct.pack('!H',frag);h[8]=64;h[9]=proto;h[12:20]=b'\x01\x02\x03\x04\x05\x06\x07\x08'
    return ethernet(0x0800,bytes(h)+payload)


def tcp(flags=2):
    return struct.pack('!HHII',1234,80,17,0)+bytes([0x50,flags])+b'\0'*6


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
    def write(self,name,data):
        p=self.root/name;p.write_bytes(data);return p
    def pair(self,packets,labels=b'0\n1\n',en='<'):
        return self.write('in.pcapng',capture(packets,en)),self.write('labels.csv',labels)
    def test_original_ordinal_not_timestamp_sort(self):
        data=ipv4(tcp());p,l=self.pair([(2000,data,len(data)),(1900,data,len(data))])
        a=audit(p,l);self.assertEqual(a['packets'],2);self.assertEqual(a['timestamp_regressions'],1)
        self.assertEqual(a['label_transitions'][1]['zero_based_packet_index'],1)
        self.assertEqual(a['label_transitions'][1]['timestamp_ns'],1900000)
        self.assertEqual(a['maximum_running_highwater_lateness_ns'],100000)
        self.assertEqual(a['retained_frame_equality_diagnostics']['cross_label_repeated_frame_observations'],1)
        self.assertFalse(a['semantic_packet_ground_truth_independently_verified'])
    def test_determinism(self):
        data=ipv4(tcp());p,l=self.pair([(2000,data,len(data)),(3000,data,len(data))]);self.assertEqual(audit(p,l),audit(p,l))
    def test_both_endiannesses(self):
        for en in ('<','>'):
            p=self.write('in',capture([(7,b'abcd',4)],en));r=list(Pcapng(p));self.assertEqual(r[0][:4],(7000,4,4,b'abcd'))
    def test_binary_timestamp_resolution(self):
        p=self.write('in',capture([(1024,b'abcd',4)],resolution=0x8a));self.assertEqual(list(Pcapng(p))[0][0],1000000000)
    def test_bad_block_trailer(self):
        p=self.write('in',capture([])[:-4]+b'\0'*4)
        with self.assertRaisesRegex(ValueError,'trailer'):list(Pcapng(p))
    def test_short_block(self):
        p=self.write('in',capture([(7,b'abcd',4)])[:-1])
        with self.assertRaisesRegex(ValueError,'short block'):list(Pcapng(p))
    def test_unknown_interface(self):
        raw=capture([])+block(6,struct.pack('<IIIII',1,0,1,4,4)+b'abcd');p=self.write('in',raw)
        with self.assertRaisesRegex(ValueError,'unknown packet interface'):list(Pcapng(p))
    def test_caplen_exceeds_wire(self):
        p=self.write('in',capture([(7,b'abcd',3)]))
        with self.assertRaisesRegex(ValueError,'lengths'):list(Pcapng(p))
    def test_no_timestamp_rejected(self):
        p=self.write('in',capture([])+block(3,struct.pack('<I',4)+b'abcd'))
        with self.assertRaisesRegex(ValueError,'no timestamp'):list(Pcapng(p))
    def test_missing_extra_header_labels(self):
        for labels,message in [(b'0\n','fewer'),(b'0\n1\n0\n','more'),(b'label\n1\n','nonbinary'),(b'0\n2\n','nonbinary')]:
            with self.subTest(labels=labels):
                p,l=self.pair([(1,b'abcd',4),(2,b'abcd',4)],labels)
                with self.assertRaisesRegex(ValueError,message):audit(p,l)
    def test_empty_recording(self):
        p,l=self.pair([],b'')
        with self.assertRaisesRegex(ValueError,'empty'):audit(p,l)
    def test_bad_option(self):
        with self.assertRaisesRegex(ValueError,'short option'):options(struct.pack('<HH',9,5)+b'abcd','<')
    def test_ipv4_tcp_complete_with_missing_payload(self):
        full=ipv4(tcp()+b'x'*300);r=parse_header(full[:200],len(full),1)
        self.assertEqual(r['transport_status'],'tcp_complete');self.assertEqual(r['seq'],17);self.assertFalse(r['payload_fully_captured'])
    def test_ipv4_options_and_bad_lengths(self):
        data=ipv4(tcp(),ihl=6);self.assertTrue(parse_header(data,len(data),1)['ip_options'])
        self.assertEqual(parse_header(data,len(data)-1,1)['kind'],'bad_ipv4_length')
    def test_short_tcp_options(self):
        t=bytearray(tcp()+b'abcd');t[12]=0x60;full=ipv4(t)
        self.assertEqual(parse_header(full[:-1],len(full),1)['transport_status'],'short_tcp_options')
    def test_noninitial_fragment_has_no_ports(self):
        data=ipv4(b'abcd',frag=1);r=parse_header(data,len(data),1);self.assertTrue(r['noninitial_fragment']);self.assertNotIn('sport',r)
    def test_ipv6_udp_extension(self):
        udp=struct.pack('!HHHH',123,456,8,0);ext=bytes([17,0])+b'\0'*6;h=bytearray(40);h[0]=0x60;h[4:6]=struct.pack('!H',16);h[6]=0;h[7]=64
        data=ethernet(0x86dd,bytes(h)+ext+udp);r=parse_header(data,len(data),1)
        self.assertEqual(r['kind'],'ipv6');self.assertEqual(r['terminal_protocol'],17);self.assertEqual(r['transport_status'],'udp_complete')
    def test_ipv6_extension_truncation(self):
        h=bytearray(40);h[0]=0x60;h[4:6]=struct.pack('!H',8);h[6]=0
        data=ethernet(0x86dd,bytes(h)+b'\x11');self.assertEqual(parse_header(data,len(data)+7,1)['transport_status'],'short_ipv6_extension')
    def test_ipv6_tcp(self):
        h=bytearray(40);h[0]=0x60;h[4:6]=struct.pack('!H',20);h[6]=6;h[7]=64
        data=ethernet(0x86dd,bytes(h)+tcp());r=parse_header(data,len(data),1)
        self.assertEqual(r['transport_status'],'tcp_complete');self.assertEqual(r['seq'],17)
    def test_ipv6_noninitial_fragment_no_ports(self):
        h=bytearray(40);h[0]=0x60;h[4:6]=struct.pack('!H',16);h[6]=44
        fragment=bytes([17,0])+struct.pack('!H',8)+b'\0'*4
        data=ethernet(0x86dd,bytes(h)+fragment+b'payload!');r=parse_header(data,len(data),1)
        self.assertTrue(r['noninitial_fragment']);self.assertNotIn('sport',r)
    def test_arp_and_unsupported(self):
        data=ethernet(0x0806,b'\0'*6+b'\0\x01'+b'\0'*20);r=parse_header(data,len(data),1);self.assertTrue(r['arp_complete']);self.assertEqual(r['arp_opcode'],1)
        self.assertEqual(parse_header(data,len(data),113)['kind'],'unsupported_link')
    def test_independent_reference_and_link_mismatch(self):
        data=ipv4(tcp());p,l=self.pair([(2000,data,len(data))],b'0\n')
        h=b'\x4d\x3c\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,262144,1)
        body=struct.pack('<IIII',0,2000000,len(data),len(data))+data
        ref=self.write('ref',h+body);self.assertTrue(audit(p,l,ref)['independent_libpcap_export']['exact_normalized_packet_stream_match'])
        ref.write_bytes(h[:-4]+struct.pack('<I',113)+body)
        with self.assertRaisesRegex(ValueError,'independent stream mismatch'):audit(p,l,ref)
    def test_independent_short_record(self):
        p=self.write('ref',b'\x4d\x3c\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,262144,1)+b'ab')
        with self.assertRaisesRegex(ValueError,'short independent record'):list(classic(p))


class DownloadTests(unittest.TestCase):
    def test_matching_cache_no_network(self):
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'sample').write_bytes(b'abc')
            files=(('sample','original/key',3,hashlib.sha256(b'abc').hexdigest()),)
            with patch.object(d,'FILES',files),patch.object(d.urllib.request,'urlopen') as request:
                self.assertTrue(d.acquire(root)[0]['reused_cache']);request.assert_not_called()
    def test_mismatching_cache_preserved(self):
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'sample').write_bytes(b'wrong')
            with patch.object(d,'FILES',(('sample','key',3,'unused'),)):
                with self.assertRaisesRegex(ValueError,'preserved'):d.acquire(root)
            self.assertEqual((root/'sample').read_bytes(),b'wrong')
    def test_failed_new_download_cleans_own_partial(self):
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(d,'FILES',(('sample','key',3,'unused'),)),patch.object(d.urllib.request,'urlopen',side_effect=OSError('offline')):
                with self.assertRaisesRegex(OSError,'offline'):d.acquire(root)
            self.assertEqual(list(root.iterdir()),[])
    def test_existing_partial_preserved(self):
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'sample.part').write_bytes(b'previous operation')
            with patch.object(d,'FILES',(('sample','key',3,'unused'),)):
                with self.assertRaises(FileExistsError):d.acquire(root)
            self.assertEqual((root/'sample.part').read_bytes(),b'previous operation')

    def test_successful_pinned_download(self):
        from io import BytesIO
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);response=BytesIO(b'abc');response.status=200
            files=(('sample','key',3,hashlib.sha256(b'abc').hexdigest()),)
            with patch.object(d,'FILES',files),patch.object(d.urllib.request,'urlopen',return_value=response):
                self.assertFalse(d.acquire(root)[0]['reused_cache'])
            self.assertEqual((root/'sample').read_bytes(),b'abc');self.assertFalse((root/'sample.part').exists())
    def test_bad_hash_not_published(self):
        from io import BytesIO
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);response=BytesIO(b'abc');response.status=200
            with patch.object(d,'FILES',(('sample','key',3,'wrong'),)),patch.object(d.urllib.request,'urlopen',return_value=response):
                with self.assertRaisesRegex(ValueError,'hash/size'):d.acquire(root)
            self.assertEqual(list(root.iterdir()),[])
    def test_overlong_response_not_published(self):
        from io import BytesIO
        from unittest.mock import patch
        from tools.verification import download_kitsune_pilot as d
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);response=BytesIO(b'abcd');response.status=200
            with patch.object(d,'FILES',(('sample','key',3,'unused'),)),patch.object(d.urllib.request,'urlopen',return_value=response):
                with self.assertRaisesRegex(ValueError,'budget'):d.acquire(root)
            self.assertEqual(list(root.iterdir()),[])

if __name__=='__main__':unittest.main()
