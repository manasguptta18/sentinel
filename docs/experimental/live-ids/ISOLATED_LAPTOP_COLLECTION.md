# Isolated laptop collection: practical next step

30 November2026. This is a requirements and collection plan after the[AIT pilot](AIT_PILOT.md),not a completed setup or validated dataset. It supersedes the old28-feature restriction for this experimental extension;the college project and engines stay frozen. No packages,VMs,networks or workloads were configured in this task.

## Hardware and software

| Requirement | Chosen practical plan |
| --- | --- |
| Laptop |Omarchy/Arch Linux,x86_64,4+logical CPUs,VT-x/AMD-V enabled,working KVM;no GPU |
| Memory |8GiB minimum,16GiB preferred;at least4GiB free before guests start;measure actual host/capture headroom |
| Disk |35GiB free planning minimum:three bounded6GiB guest disks,base image,immutable captures/logs and processing headroom |
| Administrative access |Needed later for packages/libvirt isolated bridge and guest capture permissions;no host-wide routing,trust-store or physical-interface changes |
| Host software |qemu-desktop,libvirt,virt-install,edk2-ovmf,wireshark-cli,python,git;virt-manager optional. C++ toolchain/libpcap needed only for later separately authorized extractor work |
| Guest image |Official Debian13 amd64 cloud image;pin exact publisher revision/signature/checksum before future setup. Shared image lineage is a declared limitation |

Three guests:target(1vCPU,768MiB RAM,6GiB disk),client-A(same),client-B(same). Target runsnginx/OpenSSL,lab-only DNS and structured UTC access/auth logs;clients usePython3/curl and bounded authorized scan/operation helpers. TShark/dumpcap and ethtool are required inside the target;guest-agent/console handles management. No malware,exploit framework,GPU,IDS daemon,ML runtime,Docker or eBPF is needed.

## Isolation and packet collection

One unnumbered host bridge,not attached to Wi-Fi/Ethernet,with no NAT/forwarding,host IP,external DNS or default guest route. Each guest has exactly one isolated NIC while recording. Example IPv4s10.77.0.10,.20,.30/24;check local route conflicts first. Install/update guest packages before experiments,then remove update/NAT NICs. Use console/guest-agent management,not a second hidden network path. Preserve ordinary laptop networking.

Canonical capture point:target guest's sole Ethernet interface,both directions,full retained packets with explicit snaplen65535. Disable problematic guest offloads only after an authorized configuration step and verify the resulting frame/IP lengths;do not alter the physical laptop interface. Do not merge target/bridge/client copies as extra traffic. A separate observation can corroborate visibility,but is not an independent sample. Record collector drops,original/captured lengths,unsupported traffic,clock state and stop reasons. Unknown upstream loss remains unknown.

Initial5min pilot:maximum256MiB PCAP,combined offered load≤50packets/s,≤10concurrent TCP connections per client,small dummy files1–32KiB,no unbounded bursts. Enforce byte/time caps and a counter watcher;stop on drops,invalid headers,clock jumps,resource distress or unexpected external traffic. A cap-triggered stop is an incomplete recording,not automatically a successful300s run. These are planning limits,not measured feasibility or a traffic benchmark. Retain incomplete evidence and quarantine affected observations.

## Balanced behavior and reliable ground truth

Use TCP8080HTTP,TCP8443HTTPS and lab DNS. Both clients perform normal and controlled malicious operations on **both HTTP and HTTPS**,on the same service ports. Alternate roles and ordering;no attacker-specific IP,certificate,tool prefix,request-ID length or TLS-key availability should determine the label. Export session keys from **both clients** for offline ground truth where supported;keep keys/raw logs outside Git. Keys and decrypted text never become live model inputs.

Normal modes:interactive browsing,small downloads,idle/periodic queries,multiple connections,legitimate brief busy periods,ordinary wrong passwords and refused connections. Controlled attack behaviors:small finite service scan on target ports8100–8115,repeated guessing against a dummy authentication account,and bounded request-rate abuse. A request burst is not labelled successful DoS without measured target impact. Do not claim exploitation or real botnet detection from these simulations. Compare benign busy traffic with malicious rate-abuse controls rather than making traffic volume the class by construction.

Five-minute engineering schedule:60s normal,15s ordinary failures,45s bounded scan,45s controlled guessing,45s bounded rate-abuse plus legitimate busy control,90s normal. Keep some documented normal operations concurrent with each attack. A period/host label is insufficient;only an evidenced operation/connection gets the frozen binary mapping. Encrypted authentication outcome may be inherently indistinguishable from passive headers;retain difficult counterexamples and report that limit.

For every operation,record actual local/remote IP,ports,protocol,start/end UTC and monotonic times,operation ID,role,intent,response/error and retry behavior. Bind/record the ephemeral source port **before** connect so failed connections have a join key. Target logs must include client port,request ID,start/duration and actual auth/response outcome. Use equally formatted IDs across classes. Correlate controller intent,target confirmation and original packet ordinals;unmatched,ambiguous,conflicting,mixed or incomplete observations stay quarantined. Absence of a log never makes packets normal.

Record host↔guest clock offset/uncertainty before and after each run,target≤1ms;measure rather than assume it. Do not widen join tolerances to improve counts. Store immutable PCAP,controller/server/collector logs,VM/image/config hashes,clock evidence and SHA256 manifests. Separate runtime-visible packet information from privileged label evidence.

## Cohorts and acceptance gates

Pilot P00 is development/plumbing evidence only. If it passes,predeclare campaignC01/C02 for development,C03validation andC04untouched testing **before workload generation**. New campaigns use fresh recordings,workload seeds and freshly built guest instances;all rotations,replays,derived rows and observations from the same run remain together. Counterbalance roles,ports/encryption,normal modes and attack ordering in every campaign. Never split random packet/flow rows from one recording across partitions.

These campaigns share one laptop/hypervisor and image family. Fresh VM/IP IDs are not independent physical devices or unseen sites. The defensible eventual claim is held-out campaign/workload detection **within this controlled lab**. If unseen-device/site generalization is required,this plan alone does not satisfy it. Preserve all previously consumed tests;new features do not make old data untouched.

Before any model work require:verified isolation and both-direction visibility;no unexplained length inconsistencies or silent drops;traceable matches for normal and each controlled behavior;normal/attack support on both HTTP/HTTPS;audited selection/quarantine/class/group distributions;and a declared causal label/window/missingness contract. Require at least5individually auditable operations of each planned behavior and20candidate observations per class in the pilot as plumbing floors only. Those counts are not statistical evidence of detection quality. Insufficient support leaves training blocked.

No feature count is imposed. Only after collection/label quality passes should a later task define the practical header/flow/context features and shared offline/live extractor. No model training is authorized by this plan.

## Read-only Omarchy preflight

Run locally;this changes nothing and captures no packets:

```bash
uname -srmo
lscpu | rg 'Architecture|CPU\(s\)|Virtualization|Model name'
free -h
df -h .
ls -l /dev/kvm 2>/dev/null || true
for SENTINEL_TOOL in virsh virt-install qemu-system-x86_64 dumpcap tshark python3; do command -v "$SENTINEL_TOOL" || true; done
pacman -Q qemu-desktop libvirt virt-install edk2-ovmf wireshark-cli python git 2>/dev/null || true
ip -4 route show
```

KVM device presence is not proof of access or a working accelerated guest. Next authorized setup must verify capacity,KVM boot,isolation and the ground-truth/capture plumbing before starting the bounded pilot. Do not blindly enable daemons,change groups or create privileged networks from this document. The current task prepares the plan only.
