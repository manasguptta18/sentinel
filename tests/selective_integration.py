"""Independent PCAP/live-adapter feature contracts. Synthetic files; never a real interface."""
import csv
import io
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

CORE, INSPECT, ENABLED, FIXTURE = sys.argv[1:]
sys.argv = [sys.argv[0]]
NAMES = ('protocol packets ip_bytes min_ip_bytes max_ip_bytes mean_ip_bytes span_ms mean_gap_ms '
         'minor_direction_fraction is_bidirectional ip_version packets_a packets_b ip_bytes_a ip_bytes_b '
         'ip_bytes_stddev gap_stddev_ms gap_min_ms gap_max_ms syn_count ack_count fin_count rst_count '
         'psh_count urg_count ece_count cwr_count syn_without_ack_count').split()


def frame(version=4,tcp=True,length=0,reverse=False,flags=0,extension=False,options=False):
    th=24 if options and tcp else 20 if tcp else 8
    transport=bytearray(th+length)
    struct.pack_into('!HH',transport,0,*((2000,1000) if reverse else (1000,2000)))
    if tcp: transport[12],transport[13]=th//4<<4,flags
    else: struct.pack_into('!H',transport,4,len(transport))
    if version==4:
        ip=bytearray(24 if options else 20);ip[0]=0x40+len(ip)//4;ip[8]=64;ip[9]=6 if tcp else 17
        struct.pack_into('!H',ip,2,len(ip)+len(transport))
        ip[12:16],ip[16:20]=(bytes((10,0,0,n)) for n in ((2,1) if reverse else (1,2)))
        extra=b''
    else:
        ip=bytearray(40);ip[0]=0x60;ip[6]=60 if extension else 6 if tcp else 17;ip[7]=64
        extra=bytes((6 if tcp else 17,0))+bytes(6) if extension else b''
        struct.pack_into('!H',ip,4,len(extra)+len(transport))
        ip[8:24],ip[24:40]=(bytes(15)+bytes((n,)) for n in ((2,1) if reverse else (1,2)))
    return bytes(12)+struct.pack('!H',0x800 if version==4 else 0x86dd)+ip+extra+transport


def write_pcap(path,records):
    data=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
    for ts,packet in records:
        data+=struct.pack('<IIII',ts//1_000_000,ts%1_000_000,len(packet),len(packet))+packet
    path.write_bytes(data)


def run(binary,*args,**kwargs):
    return subprocess.run([binary,*map(str,args)],capture_output=True,text=True,timeout=15,**kwargs)


def exports(result):
    if result.returncode: raise AssertionError(result.stderr)
    reader=csv.DictReader(io.StringIO(result.stdout))
    if len(reader.fieldnames)!=len(set(reader.fieldnames)): raise AssertionError('duplicate CSV header')
    return list(reader),[json.loads(x) for x in result.stderr.splitlines() if x.startswith('{')]


class Selective(unittest.TestCase):
    def test_selection_validation_before_input(self):
        self.assertEqual(len(run(CORE,'--list-features').stdout.splitlines()),28)
        for binary,args in [(CORE,['--offline','does-not-exist']),(INSPECT,['--authorized-interface','unused'])]:
            for selection in ('','packets,packets','bad','packets,','ttl_hlim_min'):
                r=run(binary,*args,'--features',selection)
                self.assertNotEqual(r.returncode,0)
                self.assertNotIn('cannot read',r.stderr)
            self.assertNotEqual(run(binary,*args,'--features','packets','--features','protocol').returncode,0)
        self.assertNotEqual(run(INSPECT,'--benchmark','--mode','decode','--features','packets').returncode,0)

    @unittest.skipUnless(ENABLED=='ON','offline/live PCAP adapter unavailable')
    def test_ip_protocol_options_and_projection(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'input.pcap'
            for version,tcp,ext,opt in ((4,True,False,False),(4,False,False,False),(6,True,False,False),
                    (6,False,False,False),(6,True,True,True),(6,False,True,False),(4,True,False,True)):
                data=[(0,frame(version,tcp,extension=ext,options=opt))]
                for t,size,rev,flags in [(1_000_000,0,False,2),(1_100_000,10,True,0x12),(1_100_000,20,False,255)]:
                    data.append((t,frame(version,tcp,size,rev,flags,ext,opt)))
                data.append((2_000_000,frame(version,tcp,extension=ext,options=opt)))
                write_pcap(path,data)
                first=run(CORE,'--offline',path,'--features','all')
                self.assertEqual(first.stdout,run(CORE,'--offline',path,'--features','all').stdout)
                rows,diag=exports(first);row=next(r for r in rows if r['window_start_ns']=='1000000000')
                h=(24 if version==4 and opt else 20 if version==4 else 40)+(24 if tcp and opt else 20 if tcp else 8)+(8 if ext else 0)
                expected=[version,2,1,2*h+20,h+10,math.sqrt(200/3),50,0,100]+([3,2,1,1,1,1,1,1,1] if tcp else [0]*9)
                for name,value in zip(NAMES[10:],expected): self.assertAlmostEqual(float(row[name]),value,places=5,msg=name)
                old,_=exports(run(CORE,'--offline',path))
                for new,legacy in zip(rows,old):
                    for name in NAMES[:10]: self.assertEqual(new[name],legacy[name],name)
                for name in NAMES:
                    one,_=exports(run(CORE,'--offline',path,'--features',name))
                    self.assertEqual([r[name] for r in one],[r[name] for r in rows])
                small='syn_count,mean_ip_bytes,protocol,packets'
                subset,ds=exports(run(CORE,'--offline',path,'--features',small))
                work=next(x for x in ds if x['type']=='feature_work')
                self.assertEqual(work['size_moments'],0);self.assertEqual(work['gap_moments'],0)
                self.assertEqual(work['gap_min'],0);self.assertEqual(work['direction_bytes'],0)
                self.assertEqual(work['flag_counters'],len(data) if tcp else 0)
                self.assertLess(work['state_bytes'],next(x for x in diag if x['type']=='feature_work')['state_bytes'])
                offline=run(INSPECT,'--offline',path,'--features','all')
                self.assertEqual(offline.stdout,first.stdout)
                live=run(FIXTURE,'--authorized-interface','test-only','--packets',len(data),'--features','all',
                    env={**os.environ,'SENTINEL_PCAP_FIXTURE':'file','SENTINEL_PCAP_FIXTURE_FILE':str(path)})
                self.assertEqual(live.returncode,0,live.stderr)
                self.assertEqual(live.stdout,first.stdout,'simulated live/offline feature mismatch')
                # Selective packet sidecar has a distinct version and optional flag column.
                events=Path(folder)/f'events-{version}-{tcp}-{ext}-{opt}.csv'
                event_run=run(CORE,'--offline',path,'--features','all','--packet-events',events)
                self.assertEqual(event_run.returncode,0,event_run.stderr)
                event_rows=list(csv.DictReader(events.open()))
                self.assertEqual(event_rows[1]['tcp_flags'],'2' if tcp else '')
                self.assertEqual(next(x for x in diag if x['type']=='config')['packet_schema'],'sentinel.packet.v2')

    @unittest.skipUnless(ENABLED=='ON','offline PCAP adapter unavailable')
    def test_rejections_loss_output_and_order(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'input.pcap';p=frame()
            write_pcap(path,[(0,p),(50_000,frame(length=10)),(40_000,frame(length=20)),(2_000_000,p),(0,p)])
            outcomes=[]
            for selection in ('all','packets','gap_stddev_ms,gap_min_ms,gap_max_ms'):
                rows,diag=exports(run(CORE,'--offline',path,'--features',selection))
                outcomes.append(next(x for x in diag if x['type']=='summary'))
            self.assertEqual(outcomes[0],outcomes[1]);self.assertEqual(outcomes[0],outcomes[2])
            self.assertEqual(outcomes[0]['late'],1)
            rows,_=exports(run(CORE,'--offline',path,'--features','all'))
            self.assertAlmostEqual(float(rows[0]['gap_stddev_ms']),15)
            self.assertEqual(float(rows[0]['gap_min_ms']),10);self.assertEqual(float(rows[0]['gap_max_ms']),40)
            for option in ('--max-flows','--max-reorder'):
                self.assertEqual(run(CORE,'--offline',path,'--features','all',option,1).returncode,0)
            with open('/dev/full','w') as full:
                r=subprocess.run([CORE,'--offline',str(path),'--features','all'],stdout=full,stderr=subprocess.PIPE,timeout=15)
                self.assertNotEqual(r.returncode,0)
            # A truncated supported header degrades every selected mode consistently.
            write_pcap(path,[(0,p[:25]),(1_000_000,p)])
            summaries=[]
            for selection in ('all','protocol'):
                _,diag=exports(run(CORE,'--offline',path,'--features',selection))
                summaries.append(next(x for x in diag if x['type']=='summary'))
            self.assertEqual(summaries[0],summaries[1]);self.assertTrue(summaries[0]['capture_degraded'])


if __name__=='__main__': unittest.main()
