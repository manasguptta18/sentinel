"""Local-only two-VM helper. No attacks,feature extraction or model training.
plan/preflight are read-only;prepare writes external user files;start/capture/stop
require explicit local sudo. Cloud tests never call privileged operations.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import resource
import shutil
import socket
import struct
import subprocess
import sys
import time
import uuid
from tools.lab.guest import cloud_config

NS='sntl-lab';BRIDGE='slbr0';ROLES=('target','client')
TAPS={'target':'sltarget','client':'slclient'}
MACS={'target':'52:54:00:77:00:10','client':'52:54:00:77:00:20'}
IPS={'target':'10.77.0.10','client':'10.77.0.20'}
ROOT=Path(__file__).resolve().parents[2]
MIN_AVAILABLE_KIB=2500*1024
OFFLOAD_KEYS=('gso','guest_tso4','guest_tso6','guest_ecn','guest_ufo','host_tso4','host_tso6','host_ecn','host_ufo','guest_csum','csum','mrg_rxbuf')


def run(args,**kwargs):
    return subprocess.run([str(x) for x in args],check=True,text=True,capture_output=True,timeout=kwargs.pop('timeout',30),**kwargs)


def digest(path):
    h=hashlib.sha512()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1024**2),b''):h.update(b)
    return h.hexdigest()


def state_path(value):
    p=Path(value).expanduser().resolve()
    if p.is_relative_to(ROOT) or any(c in str(p) for c in ',\n\r') or len(str(p/'target.serial'))>=100:
        raise ValueError('state must be outside Git,without commas/newlines,and short enough for Unix sockets')
    return p


def owner():
    uid=int(os.environ.get('SUDO_UID','0')) if os.geteuid()==0 else os.getuid()
    if uid<=0:raise ValueError('run as your ordinary user,or through sudo from that user')
    return pwd.getpwuid(uid)


def save(state,cfg):
    path=state/'state.json';tmp=state/'state.json.tmp';tmp.write_text(json.dumps(cfg,indent=2)+'\n');tmp.chmod(0o600)
    if os.geteuid()==0:os.chown(tmp,cfg['uid'],cfg['gid'])
    tmp.replace(path)


def load(state):
    cfg=json.loads((state/'state.json').read_text());user=owner()
    if cfg['uid']!=user.pw_uid or state.stat().st_uid!=user.pw_uid or state.stat().st_mode&0o077:
        raise ValueError('state must be private and owned by the invoking ordinary user')
    return cfg,user


def qemu_args(role,state,cfg):
    device='virtio-net-pci,netdev=n,mac='+MACS[role]+',gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,host_tso4=off,host_tso6=off,host_ecn=off,host_ufo=off,guest_csum=off,csum=off,mrg_rxbuf=off'
    return ['qemu-system-x86_64','-name','sentinel-'+role,'-uuid',cfg['uuids'][role],'-machine','q35','-accel','kvm','-cpu','host','-smp','1','-m','512','-nodefaults','-display','none','-daemonize',
            '-drive',f'file={state/role/"disk.qcow2"},format=qcow2,if=virtio,cache=none',
            '-drive',f'file={state/role/"seed.iso"},format=raw,if=virtio,readonly=on',
            '-netdev',f'tap,id=n,ifname={TAPS[role]},script=no,downscript=no,vhost=off','-device',device,
            '-chardev',f'socket,id=serial0,path={state/(role+".serial")},server=on,wait=off,logfile={state/(role+".console.log")},logappend=on','-serial','chardev:serial0',
            '-qmp',f'unix:{state/(role+".qmp")},server=on,wait=off','-monitor','none','-pidfile',str(state/(role+'.pid')),'-rtc','base=utc,clock=host']


def available_kib():
    return int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))


def preflight():
    result={'logical_cpus':os.cpu_count(),'mem_available_kib':available_kib(),'tools':{p:shutil.which(p) for p in ['qemu-system-x86_64','qemu-img','xorriso','socat','openssl','dumpcap','tshark','ip','runuser','sysctl']}}
    try:
        fd=os.open('/dev/kvm',os.O_RDWR|os.O_CLOEXEC)
        try:result['kvm_api']=fcntl.ioctl(fd,0xAE00,0)
        finally:os.close(fd)
    except OSError as e:result['kvm_error']=str(e)
    result['offload_options_available']=False
    if result['tools']['qemu-system-x86_64']:
        try:
            help_text=run(['qemu-system-x86_64','-device','virtio-net-pci,help']).stdout
            result['offload_options_available']=all(key in help_text for key in OFFLOAD_KEYS)
        except (OSError,subprocess.SubprocessError) as e:result['qemu_help_error']=str(e)
    result['ready_for_local_start']=result['offload_options_available'] and result.get('kvm_api')==12 and result['mem_available_kib']>=MIN_AVAILABLE_KIB and all(result['tools'].values())
    return result


def prepare(state,image,pin):
    if os.geteuid()==0:raise ValueError('prepare must run without sudo')
    if state.exists():raise ValueError('existing state preserved;choose a new empty path')
    if len(pin)!=128 or any(x not in '0123456789abcdef' for x in pin.lower()) or digest(image)!=pin.lower():raise ValueError('image SHA512 mismatch')
    info=json.loads(run(['qemu-img','info','--output=json',image]).stdout)
    if info.get('format')!='qcow2' or info.get('backing-filename') or info['virtual-size']>6*1024**3:raise ValueError('unexpected image format/backing/size')
    state.parent.mkdir(parents=True,exist_ok=True)
    if shutil.disk_usage(state.parent).free<16*1024**3:raise ValueError('need16GiB free for two bounded disks and capture headroom')
    state.mkdir(mode=0o700);user=owner();cfg={'uid':user.pw_uid,'gid':user.pw_gid,'image_sha512':pin.lower(),'uuids':{r:str(uuid.uuid4()) for r in ROLES},'netns_inode':None,'memory_mib_each':512,'schema':'sentinel.two-vm.v1'};save(state,cfg)
    shutil.copyfile(image,state/'base.qcow2');(state/'base.qcow2').chmod(0o444)
    run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','30','-subj','/CN=sentinel-target','-addext','subjectAltName=IP:10.77.0.10,DNS:sentinel-target','-keyout',state/'key.pem','-out',state/'cert.pem'])
    (state/'key.pem').chmod(0o600);cert=(state/'cert.pem').read_text();key=(state/'key.pem').read_text()
    for role in ROLES:
        d=state/role;d.mkdir(mode=0o700)
        run(['qemu-img','create','-f','qcow2','-F','qcow2','-b',state/'base.qcow2',d/'disk.qcow2'])
        run(['qemu-img','resize',d/'disk.qcow2','6G'])
        (d/'user-data').write_text('#cloud-config\n'+json.dumps(cloud_config(role,cert,key),indent=2)+'\n')
        (d/'meta-data').write_text(json.dumps({'instance-id':cfg['uuids'][role],'local-hostname':'sentinel-'+role})+'\n')
        (d/'network-config').write_text(json.dumps({'version':1,'config':[{'type':'physical','name':'eth0','mac_address':MACS[role],'subnets':[{'type':'static','address':IPS[role]+'/24'}]}]})+'\n')
        run(['xorriso','-as','mkisofs','-V','cidata','-J','-r','-o',d/'seed.iso',d/'user-data',d/'meta-data',d/'network-config'])
    print('Prepared private local state. No VM or network has been started.')


def validate_network(links,addresses,routes):
    by_name={i['ifname']:i for i in links}
    if set(by_name)!={'lo',BRIDGE,*TAPS.values()}:raise ValueError('unexpected or missing namespace interface')
    if by_name[BRIDGE].get('linkinfo',{}).get('info_kind')!='bridge':raise ValueError('expected private bridge')
    for tap in TAPS.values():
        i=by_name[tap]
        if i.get('linkinfo',{}).get('info_kind')!='tun' or i.get('master') not in (BRIDGE,by_name[BRIDGE]['ifindex']):raise ValueError('expected TAP on private bridge')
    for iface in addresses:
        if iface['ifname']!='lo' and iface.get('addr_info'):raise ValueError('private host interfaces must have no IP addresses')
    if any(r.get('dst')!='127.0.0.0/8' for r in routes):raise ValueError('unexpected namespace route')


def isolation(state,cfg):
    if not cfg.get('netns_inode') or Path('/run/netns/'+NS).stat().st_ino!=cfg['netns_inode']:raise ValueError('namespace ownership marker mismatch')
    links=json.loads(run(['ip','-n',NS,'-d','-j','link','show']).stdout)
    addresses=json.loads(run(['ip','-n',NS,'-j','addr','show']).stdout)
    routes=[]
    for family in ['-4','-6']:routes+=json.loads(run(['ip','-n',NS,family,'-j','route','show','table','main']).stdout)
    validate_network(links,addresses,routes)
    return {'namespace':NS,'links':links,'addresses':addresses,'main_routes':routes,'external_link':False}


def owned_pid(state,role,cfg):
    p=state/(role+'.pid')
    if not p.exists():return None
    pid=int(p.read_text());proc=Path('/proc')/str(pid)
    if not proc.exists():return None
    args=(proc/'cmdline').read_bytes().split(b'\0');expected=[x.encode() for x in qemu_args(role,state,cfg)]
    # Executable may be expanded to an absolute path;every argument must match.
    if args[-1:]==[b'']:args=args[:-1]
    if args[1:]!=expected[1:] or proc.stat().st_uid!=cfg['uid'] or (proc/'ns/net').stat().st_ino!=cfg['netns_inode']:
        raise ValueError('PID is not the exact owned lab VM;refusing to control it')
    return pid


def start(state):
    cfg,user=load(state)
    if cfg.get('netns_inode'):raise ValueError('recorded lab exists;inspect/stop it first')
    if available_kib()<MIN_AVAILABLE_KIB:raise ValueError('less than2.5GiB available;close applications and retry')
    if NS in [l.split()[0] for l in run(['ip','netns','list']).stdout.splitlines()]:raise ValueError('namespace already exists;preserved')
    for tool in ['qemu-system-x86_64','ip','runuser','sysctl']:
        if not shutil.which(tool):raise ValueError('missing local runtime tool:'+tool)
    for file in [state/'base.qcow2',*(state/r/f for r in ROLES for f in ['disk.qcow2','seed.iso'])]:
        if not file.is_file():raise ValueError('incomplete preparation;missing '+str(file))
    if digest(state/'base.qcow2')!=cfg['image_sha512']:raise ValueError('base image changed;preserved without starting')
    run(['ip','netns','add',NS]);cfg['netns_inode']=Path('/run/netns/'+NS).stat().st_ino;save(state,cfg)
    try:
        for key in ['net.ipv6.conf.all.disable_ipv6=1','net.ipv6.conf.default.disable_ipv6=1','net.ipv4.ip_forward=0']:
            run(['ip','netns','exec',NS,'sysctl','-q','-w',key])
        run(['ip','-n',NS,'link','set','lo','up']);run(['ip','-n',NS,'link','add',BRIDGE,'type','bridge','stp_state','0'])
        for role in ROLES:
            tap=TAPS[role];run(['ip','netns','exec',NS,'ip','tuntap','add','dev',tap,'mode','tap','user',str(cfg['uid']),'vnet_hdr']);run(['ip','-n',NS,'link','set',tap,'master',BRIDGE]);run(['ip','-n',NS,'link','set',tap,'mtu','1500','up'])
        run(['ip','-n',NS,'link','set',BRIDGE,'mtu','1500','up']);isolation(state,cfg)
        for role in ROLES:
            run(['ip','netns','exec',NS,'runuser','-u',user.pw_name,'--',*qemu_args(role,state,cfg)])
            owned_pid(state,role,cfg)
    except Exception:
        print('Start failed. Private namespace/state retained for inspection;use stop after correcting the issue.')
        raise
    print('Two guests booting in an isolated namespace. Wait for cloud-init and verify guest state through consoles.')


def qmp_powerdown(path):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3);s.connect(str(path));f=s.makefile('rwb',buffering=0);json.loads(f.readline())
        for command in ['qmp_capabilities','system_powerdown']:
            f.write(json.dumps({'execute':command}).encode()+b'\n')
            while True:
                line=f.readline()
                if not line:break
                answer=json.loads(line)
                if 'error' in answer:raise ValueError(answer)
                if 'return' in answer:break


def stop(state):
    cfg,user=load(state)
    if not cfg.get('netns_inode'):print('No managed network recorded.');return
    if Path('/run/netns/'+NS).stat().st_ino!=cfg['netns_inode']:raise ValueError('namespace ownership marker mismatch')
    links=json.loads(run(['ip','-n',NS,'-d','-j','link','show']).stdout)
    if not {x['ifname'] for x in links}.issubset({'lo',BRIDGE,*TAPS.values()}):raise ValueError('unexpected namespace interface;preserved')
    for link in links:
        if link['ifname'] in TAPS.values() and link.get('linkinfo',{}).get('info_kind')!='tun':raise ValueError('unexpected interface kind;preserved')
        if link['ifname']==BRIDGE and link.get('linkinfo',{}).get('info_kind')!='bridge':raise ValueError('unexpected bridge kind;preserved')
    pids={pid for r in ROLES if (pid:=owned_pid(state,r,cfg)) is not None}
    present={int(p) for p in run(['ip','netns','pids',NS]).stdout.split()}
    if present-pids:raise ValueError('other namespace process/capture active;preserved. Stop it first.')
    for r in ROLES:
        if owned_pid(state,r,cfg):qmp_powerdown(state/(r+'.qmp'))
    for _ in range(450):
        if not run(['ip','netns','pids',NS]).stdout.strip():break
        time.sleep(.1)
    if run(['ip','netns','pids',NS]).stdout.strip():raise ValueError('VM did not exit;namespace preserved')
    run(['ip','netns','delete',NS]);cfg['netns_inode']=None;save(state,cfg);print('Owned VMs stopped and private namespace removed;disks and evidence preserved.')


def proc_sample(pid):
    text=Path(f'/proc/{pid}/stat').read_text();fields=text[text.rfind(')')+2:].split()
    ticks=int(fields[11])+int(fields[12]);rss=int(next(x.split()[1] for x in Path(f'/proc/{pid}/status').read_text().splitlines() if x.startswith('VmRSS:')))
    return ticks,rss


def resources(state,seconds):
    cfg,user=load(state);isolation(state,cfg);pids={r:owned_pid(state,r,cfg) for r in ROLES}
    if not all(pids.values()):raise ValueError('both owned VMs must be running')
    begin=time.monotonic();initial={r:proc_sample(p) for r,p in pids.items()};peaks={r:v[1] for r,v in initial.items()};min_available=available_kib()
    while time.monotonic()-begin<seconds:
        time.sleep(.5)
        for r,p in pids.items():peaks[r]=max(peaks[r],proc_sample(p)[1])
        min_available=min(min_available,available_kib())
    elapsed=time.monotonic()-begin;final={r:proc_sample(p) for r,p in pids.items()};hz=os.sysconf('SC_CLK_TCK')
    return {'seconds':elapsed,'guest_processes':{r:{'pid':pids[r],'cpu_seconds':(final[r][0]-initial[r][0])/hz,'cpu_percent_one_core':100*(final[r][0]-initial[r][0])/hz/elapsed,'sampled_peak_rss_mib':peaks[r]/1024} for r in ROLES},'minimum_host_mem_available_mib':min_available/1024,'scope':'two QEMU processes;sampled RSS,not a kernel high-water mark;capture/host/cache costs are separate'}


def capture(state,seconds):
    cfg,user=load(state);proof=isolation(state,cfg)
    if not all(owned_pid(state,r,cfg) for r in ROLES):raise ValueError('both owned VMs must be running')
    out=state/('check-'+time.strftime('%Y%m%dT%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(mode=0o700);os.chown(out,cfg['uid'],cfg['gid'])
    (out/'isolation.json').write_text(json.dumps(proof,indent=2)+'\n')
    manifest={'schema':'sentinel.setup-capture.v1','started_ns':time.time_ns(),'image_sha512':cfg['image_sha512'],'vm_uuids':cfg['uuids'],'configured_memory_mib_each':512,'configured_vcpus_each':1,'capture_point':NS+':'+TAPS['target'],'snaplen':65535,'duration_cap_seconds':seconds,'file_cap_kib':16384,'host_uname':list(os.uname()),'program_sha512':digest(Path(__file__)),'purpose':'harmless_setup_verification','training_eligible':False}
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    before=resource.getrusage(resource.RUSAGE_CHILDREN);begin=time.monotonic();peak=0;timed_out=False
    with (out/'dumpcap.log').open('w') as log:
        announced=False
        worker=subprocess.Popen(['ip','netns','exec',NS,'dumpcap','-i',TAPS['target'],'-P','-s','65535','-a','duration:'+str(seconds),'-a','filesize:16384','-w',str(out/'traffic.pcap')],stdout=log,stderr=log,env={**os.environ,'LC_ALL':'C'})
        try:
            while worker.poll() is None:
                if not announced and 'Capturing on' in (out/'dumpcap.log').read_text(errors='replace'):
                    print('Capture is listening. Run the harmless smoke check in another terminal.',file=sys.stderr,flush=True);announced=True
                try:peak=max(peak,proc_sample(worker.pid)[1])
                except (OSError,StopIteration):pass
                if time.monotonic()-begin>seconds+15:timed_out=True;worker.kill();break
                time.sleep(.1)
        finally:worker.wait()
    elapsed=time.monotonic()-begin;after=resource.getrusage(resource.RUSAGE_CHILDREN);cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    metrics={'wall_seconds':elapsed,'cpu_seconds':cpu,'cpu_percent_one_core':100*cpu/elapsed,'sampled_peak_rss_mib':peak/1024,'returncode':worker.returncode,'timeout':timed_out,'completed_requested_duration':elapsed>=seconds-2 and not timed_out and worker.returncode==0,'scope':'capture child;RSS sampled every100ms,not exact peak;QEMU and other host processes separate','training_eligible':False}
    (out/'capture-metrics.json').write_text(json.dumps(metrics,indent=2)+'\n')
    for p in out.iterdir():os.chown(p,cfg['uid'],cfg['gid']);p.chmod(0o600)
    if not metrics['completed_requested_duration']:raise ValueError('capture failed or ended early;retain log and metrics')
    print(json.dumps({'directory':str(out),'completed_requested_duration':True,'training_eligible':False}))


def smoke(state):
    if os.geteuid()==0:raise ValueError('smoke console control runs as the ordinary owner')
    cfg,user=load(state)
    for role in ROLES:
        if not owned_pid(state,role,cfg):raise ValueError('both owned guests must run')
        log=state/(role+'.console.log')
        if not log.is_file() or log.stat().st_size>4*1024**2 or 'SENTINEL_BOOTSTRAP_FINISHED' not in log.read_text(errors='replace'):
            raise ValueError('guest bootstrap not confirmed;inspect console first')
    run_id=str(uuid.uuid4());complete=('SENTINEL_SMOKE_OK '+run_id).encode();data=b'';begin=time.monotonic();path=state/('smoke-'+run_id+'.log')
    with path.open('xb') as evidence,socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(1);channel.connect(str(state/'client.serial'))
        channel.sendall(('\npython3 /opt/sentinel/smoke.py --run-id '+run_id+'\n').encode())
        while time.monotonic()-begin<45:
            try:chunk=channel.recv(4096)
            except socket.timeout:continue
            if not chunk:break
            evidence.write(chunk);data+=chunk
            if len(data)>65536:raise ValueError('console output bound exceeded;evidence preserved')
            if complete in data:
                print(json.dumps({'smoke':'PASS','run_id':run_id,'console_evidence':str(path),'requests':6,'training_eligible':False}));return
            if b'Traceback (most recent call last)' in data:raise ValueError('guest smoke failed;inspect '+str(path))
    raise ValueError('no fresh completion marker;inspect '+str(path))


def capture_report(path):
    if path.stat().st_size>17*1024**2:raise ValueError('capture exceeds setup-check bound')
    def count(filt):
        r=run(['tshark','-n','-r',path,'-Y',filt,'-T','fields','-e','frame.number'],timeout=30)
        return len(r.stdout.splitlines())
    checks={'packets':count('frame'),'truncated':count('frame.cap_len < frame.len'),'invalid_ipv4_lengths':count('ip.len > frame.len - 14'),'client_to_target':count('ip.src == 10.77.0.20 && ip.dst == 10.77.0.10'),'target_to_client':count('ip.src == 10.77.0.10 && ip.dst == 10.77.0.20'),'other_ip':count('ip && !(ip.addr == 10.77.0.10 && ip.addr == 10.77.0.20)'),'tcp_8080_packets':count('tcp.port == 8080'),'tcp_8443_packets':count('tcp.port == 8443'),'tls_client_hellos':count('tls.handshake.type == 1'),'http_health_requests':count('http.request.uri == "/healthz"'),'ipv6':count('ipv6')}
    checks['packet_checks_pass']=checks['client_to_target']>0 and checks['target_to_client']>0 and checks['tcp_8080_packets']>0 and checks['tcp_8443_packets']>0 and checks['tls_client_hellos']>=3 and checks['http_health_requests']>=3 and not any(checks[k] for k in ['truncated','invalid_ipv4_lengths','other_ip','ipv6'])
    checks['drops']='read original dumpcap.log;not inferred from PCAP';checks['training_eligible']=False
    return checks


def main():
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['plan','preflight','prepare','start','console','isolation','resources','capture','report','smoke','stop']);p.add_argument('--state',required=True);p.add_argument('--role',choices=ROLES,default='client');p.add_argument('--image',type=Path);p.add_argument('--sha512');p.add_argument('--seconds',type=int,default=20);p.add_argument('--pcap',type=Path);a=p.parse_args();state=state_path(a.state)
    if not 5<=a.seconds<=60:raise ValueError('duration must be5..60seconds')
    if a.action=='plan':print(json.dumps({'namespace':NS,'network':'two TAPs and unnumbered bridge,no external link','memory_mib_total':1024,'vcpus_total':2,'target':IPS['target'],'client':IPS['client'],'qemu_example':qemu_args('target',state,{'uuids':{'target':'00000000-0000-0000-0000-000000000001'}})},indent=2));return
    if a.action=='preflight':print(json.dumps(preflight(),indent=2));return
    if a.action in ['start','isolation','resources','capture','stop'] and os.geteuid()!=0:raise ValueError('this action needs explicit local sudo')
    if a.action=='prepare':
        if not a.image or not a.sha512:raise ValueError('image and observed publisher SHA512 required')
        prepare(state,a.image.resolve(),a.sha512)
    elif a.action=='start':start(state)
    elif a.action=='stop':stop(state)
    elif a.action=='isolation':print(json.dumps(isolation(state,load(state)[0]),indent=2))
    elif a.action=='resources':print(json.dumps(resources(state,a.seconds),indent=2))
    elif a.action=='capture':capture(state,a.seconds)
    elif a.action=='smoke':smoke(state)
    elif a.action=='console':
        if os.geteuid()==0:raise ValueError('console runs as ordinary user')
        load(state);os.execvp('socat',['socat','-,rawer,echo=0,escape=0x1d','UNIX-CONNECT:'+str(state/(a.role+'.serial'))])
    elif a.action=='report':
        if not a.pcap:raise ValueError('pcap required')
        print(json.dumps(capture_report(a.pcap),indent=2))

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        print('Lab action refused/failed: '+str(error),file=sys.stderr)
        detail=getattr(error,'stderr',None) or getattr(error,'stdout',None)
        if detail:print(str(detail)[-8192:],file=sys.stderr)
        raise SystemExit(1)
