import ast
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch,MagicMock
from tools.lab import two_vm as lab
from tools.lab.guest import cloud_config,SERVER,SMOKE


def links():
    return [{'ifname':'lo','ifindex':1},{'ifname':lab.BRIDGE,'ifindex':2,'linkinfo':{'info_kind':'bridge'}},*[{'ifname':tap,'ifindex':n,'master':lab.BRIDGE,'linkinfo':{'info_kind':'tun'}} for n,tap in enumerate(lab.TAPS.values(),3)]]


class IsolationTests(unittest.TestCase):
    def test_exact_unnumbered_private_topology(self):lab.validate_network(links(),[{'ifname':n,'addr_info':[]} for n in ['lo',lab.BRIDGE,*lab.TAPS.values()]],[])
    def test_unknown_link_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'interface'):lab.validate_network(links()+[{'ifname':'veth-external'}],[],[])
    def test_missing_tap_rejected(self):
        with self.assertRaises(ValueError):lab.validate_network(links()[:-1],[],[])
    def test_veth_cannot_masquerade_as_tap(self):
        x=links();x[-1]['linkinfo']['info_kind']='veth'
        with self.assertRaisesRegex(ValueError,'TAP'):lab.validate_network(x,[],[])
    def test_tap_on_wrong_bridge_rejected(self):
        x=links();x[-1]['master']='external'
        with self.assertRaises(ValueError):lab.validate_network(x,[],[])
    def test_host_side_address_rejected(self):
        with self.assertRaisesRegex(ValueError,'no IP'):lab.validate_network(links(),[{'ifname':lab.BRIDGE,'addr_info':[{'local':'10.77.0.1'}]}],[])
    def test_external_route_rejected(self):
        with self.assertRaisesRegex(ValueError,'route'):lab.validate_network(links(),[],[{'dst':'default','gateway':'10.77.0.1'}])
    def test_numeric_bridge_master(self):
        x=links();x[-1]['master']=2;lab.validate_network(x,[],[])


class ConfigurationTests(unittest.TestCase):
    def test_two_vm_budgets_and_only_tap_network(self):
        for role in lab.ROLES:
            args=lab.qemu_args(role,Path('/tmp/sentinel-lab'),{'uuids':{role:'test-uuid'}})
            self.assertEqual(args[args.index('-m')+1],'512');self.assertEqual(args[args.index('-smp')+1],'1');self.assertEqual(args[args.index('-accel')+1],'kvm')
            self.assertEqual(args.count('-netdev'),1);self.assertIn('ifname='+lab.TAPS[role],args[args.index('-netdev')+1]);self.assertNotIn('-nic',args);self.assertIn('-nodefaults',args)
    def test_no_external_firmware_or_shared_host_mount(self):
        args=lab.qemu_args('target',Path('/tmp/sentinel-lab'),{'uuids':{'target':'test'}})
        self.assertNotIn('-virtfs',args);self.assertNotIn('-fsdev',args);self.assertNotIn('-vnc',args)
        self.assertTrue(any('gso=off' in a and 'mrg_rxbuf=off' in a for a in args))
    def test_guest_configs_use_no_package_downloads(self):
        for role in lab.ROLES:
            c=cloud_config(role,'CERT','PRIVATE')
            self.assertFalse(c['package_update']);self.assertFalse(c['package_upgrade']);self.assertNotIn('packages',c);self.assertTrue(c['users'][0]['lock_passwd'])
            for f in c['write_files']:
                if f['path'].endswith('.py'):compile(f['content'],f['path'],'exec')
    def test_client_never_receives_server_private_key(self):
        c=cloud_config('client','CERT','PRIVATE');self.assertNotIn('PRIVATE',json.dumps(c));self.assertIn('/opt/sentinel/smoke.py',[f['path'] for f in c['write_files']])
    def test_server_key_and_memory_caps(self):
        files=cloud_config('target','CERT','PRIVATE')['write_files'];key=next(f for f in files if f['path'].endswith('/key.pem'));self.assertEqual(key['permissions'],'0600')
        services=[f for f in files if f['path'].endswith('.service')];self.assertEqual(len(services),2);self.assertTrue(all('MemoryMax=64M' in f['content'] for f in services))
    def test_state_must_be_outside_repo_and_safe_for_qemu(self):
        for bad in [lab.ROOT/'lab-state','/tmp/bad,comma','/tmp/'+('x'*110)]:
            with self.assertRaises(ValueError):lab.state_path(bad)
    def test_bad_image_pin_creates_no_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);image=root/'image';image.write_bytes(b'fixture')
            with patch('os.geteuid',return_value=1000):
                with self.assertRaisesRegex(ValueError,'SHA512'):lab.prepare(root/'state',image,'0'*128)
            self.assertFalse((root/'state').exists())
    def test_existing_state_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch('os.geteuid',return_value=1000):
                with self.assertRaisesRegex(ValueError,'existing state'):lab.prepare(root,root/'absent','0'*128)
    def test_plan_has_no_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)/'not-created';r=subprocess.run(['python3','-m','tools.lab.two_vm','plan','--state',str(state)],capture_output=True,text=True,check=True)
            self.assertEqual(json.loads(r.stdout)['memory_mib_total'],1024);self.assertFalse(state.exists())
    def test_preflight_does_not_create_vm(self):
        with patch.object(lab,'available_kib',return_value=4000000),patch('os.open',return_value=12),patch('os.close'),patch('fcntl.ioctl',return_value=12),patch('shutil.which',return_value='/tool'),patch.object(lab,'run',return_value=types.SimpleNamespace(stdout=' '.join(lab.OFFLOAD_KEYS))) as command:
            self.assertTrue(lab.preflight()['ready_for_local_start']);command.assert_called_once_with(['qemu-system-x86_64','-device','virtio-net-pci,help'])
    def test_existing_foreign_namespace_not_touched(self):
        user=types.SimpleNamespace(pw_name='operator')
        with patch.object(lab,'load',return_value=({'netns_inode':None},user)),patch.object(lab,'available_kib',return_value=4000000),patch.object(lab,'run',return_value=types.SimpleNamespace(stdout=lab.NS+'\n')) as command:
            with self.assertRaisesRegex(ValueError,'already exists'):lab.start(Path('/tmp/state'))
            self.assertEqual(command.call_count,1);self.assertEqual(command.call_args.args[0],['ip','netns','list'])


class ServerTests(unittest.TestCase):
    def handler(self,path):
        tree=ast.parse(SERVER);cls=next(x for x in tree.body if isinstance(x,ast.ClassDef));scope={'persist_event':lambda e:print(json.dumps(e))};exec('import http.server,json,time\n',scope);exec(compile(ast.Module(body=[cls],type_ignores=[]),'server','exec'),scope)
        h=scope['Handler'].__new__(scope['Handler']);h.path=path;h.client_address=('10.77.0.20',41234);h.server=types.SimpleNamespace(server_port=8080);h.headers={'X-Sentinel-Op':'same-format-id'};h.wfile=io.BytesIO()
        for m in ['send_response','send_header','end_headers','send_error']:setattr(h,m,MagicMock())
        return h
    def test_health_payload_and_tuple_log(self):
        h=self.handler('/healthz')
        with contextlib.redirect_stdout(io.StringIO()) as log:h.do_GET()
        self.assertEqual(json.loads(h.wfile.getvalue())['status'],'ok');event=json.loads(log.getvalue());self.assertEqual(event['client_port'],41234);self.assertEqual(event['op_id'],'same-format-id');h.send_response.assert_called_once_with(200)
    def test_unknown_path_not_a_workload_endpoint(self):
        h=self.handler('/anything')
        with contextlib.redirect_stdout(io.StringIO()):h.do_GET()
        h.send_error.assert_called_once_with(404);self.assertEqual(h.wfile.getvalue(),b'')
    def test_smoke_is_six_verified_gets_no_external_destination(self):
        calls=[]
        class Sock:
            def settimeout(self,t):pass
            def bind(self,a):calls.append(('bind',a))
            def getsockname(self):return ('10.77.0.20',41000+len(calls))
            def connect(self,a):calls.append(('connect',a))
            def close(self):pass
        class Conn:
            def __init__(self,*a,**kw):pass
            def request(self,method,path,headers):calls.append((method,path,headers))
            def getresponse(self):return types.SimpleNamespace(status=200,read=lambda n:b'{"status":"ok"}')
            def close(self):pass
        ctx=MagicMock();ctx.wrap_socket.side_effect=lambda sock,**kw:sock
        with patch('sys.argv',['smoke.py']),patch('subprocess.run'),patch('subprocess.check_output',side_effect=[b'[]',b'[]']),patch('socket.socket',side_effect=Sock),patch('http.client.HTTPConnection',Conn),patch('ssl.create_default_context',return_value=ctx) as tls,patch('time.sleep'),contextlib.redirect_stdout(io.StringIO()) as output:
            exec(SMOKE,{})
        connections=[x[1] for x in calls if x[0]=='connect'];self.assertEqual(connections,[('10.77.0.10',p) for p in [8080,8443]*3]);self.assertEqual(sum(c[0]=='GET' for c in calls),6);self.assertEqual(tls.call_count,3);tls.assert_called_with(cafile='/opt/sentinel/cert.pem');self.assertIn('SENTINEL_SMOKE_OK',output.getvalue())


class LifecycleAndEvidenceTests(unittest.TestCase):
    def test_capture_cannot_start_without_isolation_proof(self):
        with patch.object(lab,'load',return_value=({},None)),patch.object(lab,'isolation',side_effect=ValueError('foreign topology')),patch('subprocess.Popen') as process:
            with self.assertRaises(ValueError):lab.capture(Path('/unused'),20)
            process.assert_not_called()
    def test_stop_foreign_namespace_does_not_signal_any_vm(self):
        cfg={'netns_inode':1}
        with patch.object(lab,'load',return_value=(cfg,None)),patch('pathlib.Path.stat',return_value=types.SimpleNamespace(st_ino=2)),patch.object(lab,'qmp_powerdown') as power:
            with self.assertRaisesRegex(ValueError,'ownership'):lab.stop(Path('/unused'))
            power.assert_not_called()
    def test_active_capture_prevents_shutdown(self):
        cfg={'netns_inode':1}
        values=[types.SimpleNamespace(stdout=json.dumps(links())),types.SimpleNamespace(stdout='123 999')]
        with patch.object(lab,'load',return_value=(cfg,None)),patch('pathlib.Path.stat',return_value=types.SimpleNamespace(st_ino=1)),patch.object(lab,'run',side_effect=values),patch.object(lab,'owned_pid',return_value=123),patch.object(lab,'qmp_powerdown') as power:
            with self.assertRaisesRegex(ValueError,'capture active'):lab.stop(Path('/unused'))
            power.assert_not_called()
    def test_reused_pid_with_other_command_is_preserved(self):
        real_path=Path
        with tempfile.TemporaryDirectory() as tmp:
            state=real_path(tmp);proc=state/'proc'/'123';(proc/'ns').mkdir(parents=True);(proc/'ns/net').write_text('namespace fixture');(proc/'cmdline').write_bytes(b'unrelated-program\0');(state/'target.pid').write_text('123')
            cfg={'uid':os.getuid(),'netns_inode':(proc/'ns/net').stat().st_ino,'uuids':{'target':'test'}}
            with patch.object(lab,'Path',side_effect=lambda x:state/'proc' if str(x)=='/proc' else real_path(x)):
                with self.assertRaisesRegex(ValueError,'refusing'):lab.owned_pid(state,'target',cfg)
            self.assertEqual((proc/'cmdline').read_bytes(),b'unrelated-program\0')
    def serial_smoke(self,fresh):
        import uuid
        ident=uuid.UUID('11111111-1111-4111-8111-111111111111')
        class Channel:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def settimeout(self,t):pass
            def connect(self,p):pass
            def sendall(self,b):pass
            def recv(self,n):return chunks.pop(0) if chunks else b''
        marker=str(ident) if fresh else '22222222-2222-4222-8222-222222222222';chunks=[('SENTINEL_SMOKE_OK '+marker).encode()]
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            for role in lab.ROLES:(state/(role+'.console.log')).write_text('SENTINEL_BOOTSTRAP_FINISHED')
            with patch('os.geteuid',return_value=1000),patch.object(lab,'load',return_value=({},None)),patch.object(lab,'owned_pid',return_value=123),patch('socket.socket',return_value=Channel()),patch('uuid.uuid4',return_value=ident),contextlib.redirect_stdout(io.StringIO()) as result:
                if fresh:lab.smoke(state);self.assertEqual(json.loads(result.getvalue())['smoke'],'PASS')
                else:
                    with self.assertRaisesRegex(ValueError,'fresh completion'):lab.smoke(state)
    def test_fresh_smoke_nonce_passes(self):self.serial_smoke(True)
    def test_stale_smoke_marker_cannot_pass(self):self.serial_smoke(False)
    def test_primary_event_log_fails_closed_at_bound(self):
        tree=ast.parse(SERVER);fn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='persist_event')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'events';scope={'json':json,'os':os,'LOG_PATH':str(path),'MAX_EVENT_BYTES':100}
            exec(compile(ast.Module(body=[fn],type_ignores=[]),'event-log','exec'),scope)
            scope['persist_event']({'op_id':'first'});before=path.read_bytes()
            with self.assertRaisesRegex(SystemExit,'LOG_FULL'):scope['persist_event']({'op_id':'x'*200})
            self.assertEqual(path.read_bytes(),before)
    def test_event_log_is_append_only(self):
        tree=ast.parse(SERVER);fn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='persist_event')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'events';scope={'json':json,'os':os,'LOG_PATH':str(path),'MAX_EVENT_BYTES':1000};exec(compile(ast.Module(body=[fn],type_ignores=[]),'event-log','exec'),scope)
            scope['persist_event']({'op_id':'one'});scope['persist_event']({'op_id':'two'});self.assertEqual([json.loads(x)['op_id'] for x in path.read_text().splitlines()],['one','two'])


@unittest.skipUnless(shutil.which('openssl'),'OpenSSL optional certificate test dependency unavailable')
class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();root=Path(cls.tmp.name);cls.key=root/'key.pem';cls.cert=root/'cert.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=sentinel-target','-addext','subjectAltName=DNS:sentinel-target,IP:10.77.0.10','-keyout',str(cls.key),'-out',str(cls.cert)],check=True,capture_output=True,timeout=20)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def handshake(self,hostname):
        import ssl
        server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_context.load_cert_chain(self.cert,self.key)
        client_context=ssl.create_default_context(cafile=str(self.cert));ci,co,si,so=[ssl.MemoryBIO() for _ in range(4)];client=client_context.wrap_bio(ci,co,server_side=False,server_hostname=hostname);server=server_context.wrap_bio(si,so,server_side=True)
        done=[False,False]
        for _ in range(30):
            for i,peer in enumerate([client,server]):
                if not done[i]:
                    try:peer.do_handshake();done[i]=True
                    except ssl.SSLWantReadError:pass
            if co.pending:si.write(co.read())
            if so.pending:ci.write(so.read())
            if all(done):return client
        raise AssertionError('in-memory TLS handshake did not finish')
    def test_real_tls_certificate_verified_without_network(self):self.assertIsNotNone(self.handshake('sentinel-target').cipher())
    def test_wrong_hostname_rejected(self):
        import ssl
        with self.assertRaises(ssl.SSLCertVerificationError):self.handshake('untrusted.example')


class CaptureReportTests(unittest.TestCase):
    def test_port_presence_alone_is_not_tls_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'capture';p.write_bytes(b'x')
            counts=[10,0,0,5,5,0,5,5,0,3,0]
            with patch.object(lab,'run',side_effect=[types.SimpleNamespace(stdout='1\n'*n) for n in counts]):r=lab.capture_report(p)
            self.assertFalse(r['packet_checks_pass']);self.assertFalse(r['training_eligible'])
    def test_quality_failure_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'capture';p.write_bytes(b'x');counts=[10,0,1,5,5,0,5,5,3,3,0]
            with patch.object(lab,'run',side_effect=[types.SimpleNamespace(stdout='1\n'*n) for n in counts]):self.assertFalse(lab.capture_report(p)['packet_checks_pass'])
    def test_complete_checks_still_not_training_eligible(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'capture';p.write_bytes(b'x');counts=[10,0,0,5,5,0,5,5,3,3,0]
            with patch.object(lab,'run',side_effect=[types.SimpleNamespace(stdout='1\n'*n) for n in counts]):r=lab.capture_report(p)
            self.assertTrue(r['packet_checks_pass']);self.assertFalse(r['training_eligible']);self.assertIn('dumpcap.log',r['drops'])


@unittest.skipUnless(shutil.which('tshark'),'TShark optional integration dependency unavailable')
class TSharkIntegrationTests(unittest.TestCase):
    def test_real_decoder_reports_direction_and_length_defect(self):
        from tools.verification.test_kitsune_audit import ipv4,tcp
        import ipaddress
        packets=[]
        for source,dest,port in [('10.77.0.20','10.77.0.10',8080),('10.77.0.10','10.77.0.20',8443)]:
            t=bytearray(tcp()+b'GET /healthz HTTP/1.1\r\nHost: sentinel-target\r\n\r\n');t[2:4]=struct.pack('!H',port);data=bytearray(ipv4(t));data[26:30]=ipaddress.ip_address(source).packed;data[30:34]=ipaddress.ip_address(dest).packed;packets.append(bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'fixture.pcap'
            raw=b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,65535,1)
            for i,b in enumerate(packets):raw+=struct.pack('<IIII',1,i,len(b),len(b))+b
            p.write_bytes(raw);r=lab.capture_report(p);self.assertEqual(r['client_to_target'],1);self.assertEqual(r['target_to_client'],1);self.assertEqual(r['invalid_ipv4_lengths'],0)
            corrupt=bytearray(packets[0]);corrupt[16:18]=struct.pack('!H',4000);p.write_bytes(raw[:24]+struct.pack('<IIII',1,0,len(corrupt),len(corrupt))+corrupt)
            self.assertEqual(lab.capture_report(p)['invalid_ipv4_lengths'],1)

if __name__=='__main__':unittest.main()
