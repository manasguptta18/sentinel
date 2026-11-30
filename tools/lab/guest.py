"""Small guest programs used only for harmless laboratory checks."""
SERVER = r'''import argparse,http.server,json,ssl,time,os
p=argparse.ArgumentParser();p.add_argument('--tls',action='store_true');a=p.parse_args()
LOG_PATH='/var/log/sentinel/'+('https' if a.tls else 'http')+'.jsonl'
MAX_EVENT_BYTES=4*1024**2
def persist_event(event):
    line=(json.dumps(event)+'\n').encode()
    with open(LOG_PATH,'ab') as f:
        if f.tell()+len(line)>MAX_EVENT_BYTES:raise SystemExit('SENTINEL_EVENT_LOG_FULL:stop and archive this run')
        if f.write(line)!=len(line):raise OSError('short event write')
        f.flush();os.fsync(f.fileno())
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path!='/healthz':self.send_error(404);return
        event={'timestamp_ns':time.time_ns(),'client_ip':self.client_address[0],'client_port':self.client_address[1],'server_port':self.server.server_port,'op_id':self.headers.get('X-Sentinel-Op',''),'method':'GET','path':'/healthz','purpose':'harmless_setup_check'}
        persist_event(event)
        body=json.dumps({'status':'ok','server_time_ns':event['timestamp_ns']}).encode()
        self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,*args):pass
server=http.server.HTTPServer(('10.77.0.10',8443 if a.tls else 8080),Handler)
if a.tls:
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain('/opt/sentinel/cert.pem','/opt/sentinel/key.pem');server.socket=ctx.wrap_socket(server.socket,server_side=True)
server.serve_forever()
'''
SMOKE = r'''import argparse,http.client,json,socket,ssl,time,uuid,subprocess
p=argparse.ArgumentParser();p.add_argument('--run-id',default=str(uuid.uuid4()));run_id=p.parse_args().run_id
if str(uuid.UUID(run_id))!=run_id:raise SystemExit('invalid run id')
# No DNS,external connection,scan or attack is used. Exactly six GET requests.
subprocess.run(['python3','/opt/sentinel/check.py'],check=True)
for iface in json.loads(subprocess.check_output(['ip','-j','addr'])):
    for addr in iface.get('addr_info',[]):
        if iface['ifname']!='lo' and addr['family']=='inet' and addr['local']!='10.77.0.20':raise SystemExit('unexpected guest address')
if json.loads(subprocess.check_output(['ip','-j','route','show','default'])):raise SystemExit('unexpected default route')
for i in range(6):
    port=8080 if i%2==0 else 8443;op=str(uuid.uuid4());sock=socket.socket();sock.settimeout(5);sock.bind(('10.77.0.20',0));local_port=sock.getsockname()[1];start=time.time_ns();result='error'
    try:
        sock.connect(('10.77.0.10',port))
        if port==8443:sock=ssl.create_default_context(cafile='/opt/sentinel/cert.pem').wrap_socket(sock,server_hostname='sentinel-target')
        conn=http.client.HTTPConnection('10.77.0.10',port,timeout=5);conn.sock=sock;conn.request('GET','/healthz',headers={'X-Sentinel-Op':op});response=conn.getresponse();body=json.loads(response.read(4096));conn.close()
        if response.status!=200 or body.get('status')!='ok':raise ValueError('unexpected server response')
        result='ok'
    finally:
        sock.close();print(json.dumps({'op_id':op,'start_ns':start,'end_ns':time.time_ns(),'local_ip':'10.77.0.20','local_port':local_port,'remote_ip':'10.77.0.10','remote_port':port,'result':result,'purpose':'harmless_setup_check','run_id':run_id}),flush=True)
    time.sleep(1)
print('SENTINEL_SMOKE_OK '+run_id,flush=True)
'''

CHECK = r'''import json,subprocess
links=json.loads(subprocess.check_output(['ip','-j','link']))
nonlo=[x for x in links if x['ifname']!='lo']
if len(nonlo)!=1 or nonlo[0]['address']!=EXPECTED_MAC or nonlo[0]['mtu']!=1500:raise SystemExit('guest NIC inventory/MTU mismatch')
addresses=json.loads(subprocess.check_output(['ip','-j','addr']))
actual=[a['local'] for i in addresses if i['ifname']!='lo' for a in i.get('addr_info',[])]
if actual!=[EXPECTED_IP]:raise SystemExit('guest must have only the planned IPv4 address')
for family in ['-4','-6']:
    routes=json.loads(subprocess.check_output(['ip',family,'-j','route','show','table','main']))
    if any(x.get('dst')!='10.77.0.0/24' or 'gateway' in x for x in routes):raise SystemExit('unexpected guest route')
print(json.dumps({'guest_network_check':'PASS','ip':EXPECTED_IP,'external_route':False}))
'''

def cloud_config(role, cert, key):
    check='EXPECTED_IP='+repr('10.77.0.10' if role=='target' else '10.77.0.20')+'\nEXPECTED_MAC='+repr('52:54:00:77:00:10' if role=='target' else '52:54:00:77:00:20')+'\n'+CHECK
    files=[{'path':'/opt/sentinel/check.py','permissions':'0644','content':check},{'path':'/opt/sentinel/cert.pem','permissions':'0644','content':cert},
           {'path':'/etc/sysctl.d/90-sentinel-ipv4.conf','permissions':'0644','content':'net.ipv6.conf.all.disable_ipv6=1\nnet.ipv6.conf.default.disable_ipv6=1\n'},
           {'path':'/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf','permissions':'0644','content':'[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin sentinel --noclear --keep-baud 115200,57600,38400,9600 - vt220\n'},
           {'path':'/etc/systemd/journald.conf.d/sentinel.conf','permissions':'0644','content':'[Journal]\nStorage=volatile\nRuntimeMaxUse=8M\nRateLimitIntervalSec=30s\nRateLimitBurst=200\n'}]
    commands=['set -eu',['sysctl','--system'],['sh','-c','systemctl disable --now ssh.service ssh.socket 2>/dev/null || true'],['systemctl','daemon-reload']]
    if role=='target':
        commands += [['install','-d','-o','sentinel','-g','sentinel','-m','0700','/var/log/sentinel'],['chown','sentinel:sentinel','/opt/sentinel/key.pem']]
        files += [{'path':'/opt/sentinel/key.pem','permissions':'0600','content':key},{'path':'/opt/sentinel/server.py','permissions':'0644','content':SERVER}]
        for name,option in [('http',''),('https',' --tls')]:
            files.append({'path':f'/etc/systemd/system/sentinel-{name}.service','permissions':'0644','content':'[Unit]\nAfter=network-online.target\nWants=network-online.target\n[Service]\nExecStart=/usr/bin/python3 /opt/sentinel/server.py'+option+'\nUser=sentinel\nGroup=sentinel\nUMask=0077\nNoNewPrivileges=true\nRestart=no\nMemoryMax=64M\nTasksMax=8\n[Install]\nWantedBy=multi-user.target\n'})
            commands.append(['systemctl','enable','--now',f'sentinel-{name}.service'])
    else:files.append({'path':'/opt/sentinel/smoke.py','permissions':'0644','content':SMOKE})
    commands += [['python3','/opt/sentinel/check.py'],['systemctl','restart','serial-getty@ttyS0.service'],['sh','-c',"echo SENTINEL_BOOTSTRAP_FINISHED >/dev/ttyS0"]]
    return {'hostname':'sentinel-'+role,'manage_etc_hosts':True,'ssh_pwauth':False,'disable_root':True,'package_update':False,'package_upgrade':False,'users':[{'name':'sentinel','shell':'/bin/bash','lock_passwd':True}], 'write_files':files,'runcmd':commands}
