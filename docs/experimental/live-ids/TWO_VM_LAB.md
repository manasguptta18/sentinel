# Two lightweight VMs: local setup and harmless verification

1 December2026. Continues`d9ba8fb1093b18b95b7c89286ca99ddfbe7f3ba7` on`experimental/live-detection-research`. This is the executable two-VM alternative to the earlier[three-VM plan](ISOLATED_LAPTOP_COLLECTION.md). The earlier college project,UNSW model,C++ engines,benchmarks and dataset findings remain unchanged. No attack generator,feature extraction or training is included.

## Feasibility and chosen budget

The following laptop figures are **user-reported**,not measured from the cloud:Ryzen7 7435HS,8physical/16logical cores,7.6GiB RAM with3.8GiB available,197GB free,Omarchy x86_64,AMD-V/KVM accessible,Wireshark CLI/dumpcap/TShark installed,QEMU/libvirt absent.

These support a small two-VM pilot in principle. Use **512MiB RAM and1vCPU per guest**:1GiB configured guest memory and2vCPUs combined,plus QEMU,capture,guest startup and host overhead. These are configuration budgets,**not measured RSS/CPU**. The helper refuses startup below2500MiB host`MemAvailable`;retain at least1GiB available during the local test. Close unnecessary applications if needed. Two6GiB sparse disk overlays share one retained base;prepare requires16GiB free. Your reported197GB is ample. No GPU or desktop guests.

Use official Debian13 **genericcloud amd64**,which supplies cloud-init/Python3/systemd. No guest package download or internet NIC is needed. The target runs two tiny Python health servers;the client sends exactly six benign GETs,three HTTP andthree certificate-verified HTTPS. Each server is an ordinary guest user with a64MiB systemd memory cap. No libvirt,virt-manager,dnsmasq daemon or host-wide virtualization service is required. QEMU package dependencies are normal Arch packages;this helper attaches no kernel monitoring programs.

## Isolation and host capture

```mermaid
flowchart LR
  C[Client VM: 10.77.0.20] --- CT[slclient TAP]
  CT --- B[Unnumbered private bridge: slbr0]
  B --- TT[sltarget TAP]
  TT --- T[Target VM: 10.77.0.10]
  TT --- D[Host dumpcap process]
```

The TAPs,bridge and dumpcap run in the host's dedicated Linux **network namespace`sntl-lab`**. This is a host capture process,not a third VM. There is **no veth,NAT,host IP,default route,DHCP,DNS forwarding or physical NIC in that namespace**. QEMU itself enters the namespace before running as the ordinary invoking user. Each VM has exactly one explicit TAP-backed NIC;default QEMU devices/NICs are suppressed. Guest images have static IPv4,no gateway/DNS and no SSH service. IPv6 is disabled **inside these guests and this private namespace only**,not on the laptop.

The helper verifies exact interface inventory/types,bridge membership,absence of non-loopback host IPs/routes,and owned VM process identity/namespace. Guest checks verify one expected MAC,address,MTU and only the local subnet route. This establishes no configured external network path when the configuration is unchanged. Recheck before every capture;do not attach other links or port-forwarding helpers. No external ping,scan or connection is needed to test isolation.

Capture **only`sltarget`**,not both TAPs and the bridge. This supplies both directions at one observation point and avoids counting copies as independent packets. MTU1500,virtio offloads disabled,classic PCAP,snaplen65535. Header/length/truncation checks must pass;never repair bad lengths silently. The capture is capped at16MiB and5–60seconds;an early size-cap stop is incomplete. Report original dumpcap loss counters;absence of PCAP truncation does not establish zero upstream loss.

## 1. Install the small host tool set locally

Run all following steps **on your Omarchy laptop**,from a checkout of this experimental branch. Keep existing worktrees/edits intact. Review the package transaction. Arch partial upgrades are unsupported:use your normal Omarchy update workflow,or the full transaction below rather than an isolated database refresh.

```bash
sudo pacman -Syu --needed qemu-system-x86 qemu-img xorriso socat curl openssl
```

Wireshark CLI is already installed according to your report;if missing,install`wireshark-cli`. The helper also expects base Linux`ip`,`runuser`,`sysctl` andPython3. No service enablement,libvirt installation,new group membership or host network change is part of these steps. BIOS/SeaBIOS is used;the QEMU package resolves its firmware dependencies. Package versions vary;[official package metadata](two-vm/arch-package-check.json) and[QEMU property source check](two-vm/qemu-property-source-current.json) are research evidence,not installed laptop measurements.

```bash
export SENTINEL_LAB_DIR="$HOME/.local/share/sentinel-two-vm"
python3 -m tools.lab.two_vm plan --state "$SENTINEL_LAB_DIR"
python3 -m tools.lab.two_vm preflight --state "$SENTINEL_LAB_DIR"
```

`plan` and`preflight` are read-only. Proceed only with`ready_for_local_start:true`. Preflight reads KVM's API version and QEMU device-property help;it creates no VM. Missing tools,insufficient memory,denied KVM or missing offload properties are blockers. Do not use software emulation as a silent fallback;the launch requires KVM.

## 2. Download and pin one official base image

This download occurs locally;**no VM image was downloaded in the cloud**. Use a fresh external directory and HTTPS publisher checksums. The mutable`latest` URL is a discovery route,not an immutable identity:retain the image and checksum file;its SHA512 is recorded in the private state and rechecked before startup. HTTPS checksum comparison is not a claim that a Debian GPG signature was independently verified.

```bash
umask 077
SENTINEL_IMAGE_DIR=$(mktemp -d "$HOME/.cache/sentinel-image.XXXXXX")
SENTINEL_IMAGE_URL='https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2'
curl --fail --location --proto '=https' --max-time 60 --max-filesize 65536 \
  'https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS' \
  -o "$SENTINEL_IMAGE_DIR/SHA512SUMS"
curl --fail --location --proto '=https' --max-time 300 --max-filesize 805306368 \
  "$SENTINEL_IMAGE_URL" -o "$SENTINEL_IMAGE_DIR/debian-13-genericcloud-amd64.qcow2"
SENTINEL_IMAGE_PIN=$(awk '$2=="debian-13-genericcloud-amd64.qcow2" {print $1}' "$SENTINEL_IMAGE_DIR/SHA512SUMS")
python3 -m tools.lab.two_vm prepare --state "$SENTINEL_LAB_DIR" \
  --image "$SENTINEL_IMAGE_DIR/debian-13-genericcloud-amd64.qcow2" --sha512 "$SENTINEL_IMAGE_PIN"
cp "$SENTINEL_IMAGE_DIR/SHA512SUMS" "$SENTINEL_LAB_DIR/original-SHA512SUMS"
printf '%s\n' "$SENTINEL_IMAGE_URL" > "$SENTINEL_LAB_DIR/image-source-url.txt"
```

A checksum mismatch,missing checksum or changed/oversized image stops preparation. Retain failed downloads for inspection;do not bypass verification. An existing state directory is never overwritten. Preparation runs **without sudo** and writes only private external state:read-only base,two overlays,NoCloud seed inputs/ISOs,UUIDs and a lab-only self-signed certificate/private key. No VM is started. No global trust-store changes. The certificate is valid30days;TLS verification failure after expiry requires a new prepared state/certificate,not`--insecure`.

State must be outside the repository,private to the operator,without commas/newlines and short enough for Unix socket paths. Use the same ordinary Linux user for preparation and later sudo commands. Generated disks,seeds,keys,logs and PCAPs must not enter Git.

## 3. Boot and verify both guest configurations

```bash
sudo python3 -m tools.lab.two_vm start --state "$SENTINEL_LAB_DIR"
python3 -m tools.lab.two_vm console --state "$SENTINEL_LAB_DIR" --role target
```

Wait for`SENTINEL_BOOTSTRAP_FINISHED`. The private serial console automatically logs into the locked-password`sentinel`guest account;there is no network login. Access is through the owner's private Unix socket. Inside the **target** console run:

```bash
cloud-init status --wait
python3 /opt/sentinel/check.py
systemctl is-active sentinel-http.service sentinel-https.service
free -m
```

Require cloud-init completed without errors,the guest network checkPASS and both servicesactive. Disconnect the console with **Ctrl+]**;this leaves the VM running. Then inspect theclient:

```bash
python3 -m tools.lab.two_vm console --state "$SENTINEL_LAB_DIR" --role client
```

Inside theclient:

```bash
cloud-init status --wait
python3 /opt/sentinel/check.py
free -m
```

Disconnect withCtrl+]. Close both consoles before automated smoke control. If boot fails,inspect the private`target.console.log`/`client.console.log`;there is no automatic internet bootstrap or fallback NIC. A512MiB boot has **not** been verified in the cloud. Do not proceed if it fails or the guest shows OOM/service errors;retain logs for a measured sizing adjustment.

Back on thehost:

```bash
sudo python3 -m tools.lab.two_vm isolation --state "$SENTINEL_LAB_DIR"
sudo ip netns exec sntl-lab ip route get 198.51.100.1
```

The second command is a **route lookup only**,not packet transmission. Expected result:`Network is unreachable`. Inspect the first command's inventory:onlylo,slbr0,slclient,sltarget;no non-loopback host IPs or external route. The guests have their two private addresses but no default route. Neither physical laptop interface is moved or reconfigured.

## 4. Measure idle resources

```bash
sudo python3 -m tools.lab.two_vm resources --state "$SENTINEL_LAB_DIR" --seconds 20 \
  > "$SENTINEL_LAB_DIR/resources-idle.json"
```

The helper reports each owned QEMU process's CPU seconds,percentage of one core,sampled peak RSS,and minimum hostMemAvailable. RSS is sampled every500ms,not an exact high-water mark. Shared pages are not deduplicated;do not call summed RSS the total physical lab cost. Other desktop processes affect available memory. These are local measurements to obtain,not cloud benchmark results.

## 5. Host capture and six harmless requests

In **terminalA**,from the same checkout,set the same directory variable if this terminal is new:

```bash
export SENTINEL_LAB_DIR="$HOME/.local/share/sentinel-two-vm"
sudo python3 -m tools.lab.two_vm capture --state "$SENTINEL_LAB_DIR" --seconds 30 \
  > "$SENTINEL_LAB_DIR/last-capture.json"
```

Wait for the stderr message that capture is listening. In **terminalB**,use the same checkout and directory:

```bash
export SENTINEL_LAB_DIR="$HOME/.local/share/sentinel-two-vm"
sudo -v
sudo python3 -m tools.lab.two_vm resources --state "$SENTINEL_LAB_DIR" --seconds 20 \
  > "$SENTINEL_LAB_DIR/resources-smoke.json" &
SENTINEL_MONITOR_PID=$!
python3 -m tools.lab.two_vm smoke --state "$SENTINEL_LAB_DIR" \
  > "$SENTINEL_LAB_DIR/smoke-summary.json"
wait "$SENTINEL_MONITOR_PID"
```

The serial helper sends a fixed six-GET program to the client:three plain8080 requests andthree verified-TLS8443 requests,one second apart. No DNS,scan,credentials guessing,attack payload,external request or model runs. It records local source ports before connect,UUID operation IDs,times and responses. A fresh run nonce prevents an old console success message from passing. A failure/timeout preserves its evidence and is not successful communication. The helper does not run arbitrary host-supplied guest commands.

After terminalA finishes:

```bash
SENTINEL_PCAP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["directory"]+"/traffic.pcap")' "$SENTINEL_LAB_DIR/last-capture.json")
python3 -m tools.lab.two_vm report --state "$SENTINEL_LAB_DIR" --pcap "$SENTINEL_PCAP" \
  > "$SENTINEL_LAB_DIR/packet-report.json"
cat "$SENTINEL_LAB_DIR/packet-report.json"
cat "$(dirname "$SENTINEL_PCAP")/dumpcap.log"
cat "$(dirname "$SENTINEL_PCAP")/capture-metrics.json"
```

Require both directions,at leastthree visible health HTTP requests andthree TLSClientHellos,zero reported truncation/inconsistent IPv4 lengths/foreign IP/IPv6 observations,and the fresh smokePASS. Port8443 alone is **not** TLS proof. Require the original dumpcap report to show no reported drops;unknown upstream loss remains unknown. An early size-cap stop,timeout,missing traffic or nonzero tool exit is not a completed check. No silent repairs or exclusions to forcePASS.

Capture metrics provide CPU/wall time,one-core CPU percentage and RSS sampled every100ms for the capture child. They exclude the QEMU processes;use both resource receipts and host memory headroom. Check at least1GiB hostMemAvailable remains,and no guest OOM or service failures. No target CPU/RAM result is claimed before these local commands run.

## 6. Inspect ground-truth plumbing,then stop cleanly

After the smoke,open thetargetconsole and inspect:

```bash
cat /var/log/sentinel/http.jsonl
cat /var/log/sentinel/https.jsonl
```

Each should containthree new request events for this smoke,with operation IDs matching the client evidence,source IP/port,server port and timestamps. These primary JSONL logs are fsynced,bounded at4MiB each and **fail closed** if full. There is no silent rotation;archive and start a new run before the bound. Journald is capped diagnostic output,not the authoritative event source. Server request-receipt logs are not proof of every later outcome;use the client result and packet evidence together. Guest/host clock uncertainty still needs measurement before dataset labels are constructed.

After capture and resource monitoring have finished,disconnect consoles:

```bash
sudo python3 -m tools.lab.two_vm stop --state "$SENTINEL_LAB_DIR"
```

Stop verifies saved namespace/process identity,refuses unrelated PIDs and active namespace capture processes,requests ACPI power-down and waits up to45s. It removes only the managed namespace after the VMs exit. No forced kill,global service stop or disk/evidence deletion. If power-down fails or an unexpected process/interface exists,it leaves state for inspection;do not delete a live namespace or kill all QEMU processes. A failed partial start also retains its isolated state;the guardedstop can clean a partial topology owned by this lab. Existing foreign namespaces are never adopted.

A later`start`reuses the same disks/VM identities. That is **not** a new independent dataset group. All local images,keys and evidence remain private outside Git.

## Future labelled collection: infrastructure only

This task supplies infrastructure and harmless normal-operation witnesses,not a labelled intrusion dataset. Capture directories contain an isolation snapshot,base-image pin,VM UUIDs,program hash,host metadata,capture limits,collector log and resource metrics. Client and server evidence is available through their private consoles/logs. Keep all artifacts immutable when exporting a future run;do not treat serial console transcripts as a ready label adapter.

Before later collection,define the actual authorized behaviors and freeze event/flow/window label rules. Run normal and controlled malicious operations over **both HTTP and HTTPS**,with identical logging availability and label-neutral IDs;do not recreate AIT's encryption/class shortcut. Unknown,mixed,ambiguous or incomplete observations stay quarantined. Class/attack metadata,address IDs,run IDs and endpoint outcomes are provenance,not model inputs. No fixed feature count is imposed.

Use a new private state/campaign for separately recorded development/validation/test work;keep all rotations/derived material from the same run together. One laptop,two virtual guests and a shared image family support only a controlled-lab claim,not unseen real-device/site generalization. The previous consumed tests remain consumed. No attack tools or authentication service have been provisioned by this health-only setup. Future label adapters,workloads and feature extraction require a later task.

## What is actually verified

| Cloud evidence | Status |
| --- | --- |
| User's laptop hardware |User-reported;not remeasured remotely |
| Python scripts/config rendering and safety guards |Automated tests pass |
| Real CA/hostname checking |In-memory TLS handshake tests pass;no network/VM needed |
| Capture report filters |Actual TShark on synthetic packet files passes;no live capture |
| QEMU offload properties |Source checked for version11.1.3;local preflight checks installedbinary help |
| Debian image identity |Official checksum metadata inspected;actual image not downloaded/booted here |
| ISO creation,guest startup,512MiB sufficiency |Pending laptop execution |
| Linux namespace/TAP isolation and live communication |Pending laptop execution;privileged operations are mocked in cloud tests |
| Actual laptop CPU,RAM,throughput or drops |Pending local receipts;no invented measurements |
| Detection quality/feature extraction/model training |Not attempted |

Run local regression checks with`python3 -m unittest tools.lab.test_two_vm -v`;TShark/OpenSSL integration checks skip if their tools are unavailable. Cloud testing uses the previously retained TShark tool prefix;it installs nothing. [Test and preservation receipts](two-vm/verification.json).
