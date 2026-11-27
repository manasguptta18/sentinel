# Finalized laptop lab setup requirements

28 November 2026. Immediate objective: **IPv4 TCP/UDP binary classification, normal versus malicious**, using the existing28 features. This finalizes the earlier [lab concept](ISOLATED_LAB_PLAN.md) after the [last public-data attempt](FINAL_PUBLIC_DATA_ATTEMPT.md). **Requirements only: no packages, VMs, network, workload or capture were configured/run.** Hardware requirements below are chosen planning thresholds, not measured properties of the user's laptop.

## 1. Required laptop capacity

| Requirement | Minimum for this chosen three-VM plan | Reason |
| --- | --- | --- |
| Host |Omarchy/Arch Linux, x86_64|This plan uses amd64 Linux guest images. ARM needs a revised image/hypervisor plan. |
| CPU |4 logical CPUs; Intel VT-x or AMD-V enabled in firmware; working KVM|Three guests with1 vCPU each, with host/capture headroom. No GPU needed. |
| RAM |8GiB installed, **at least4GiB available before startup**|Guest allocations total2.25GiB; QEMU/host/capture still need headroom. Pause if measured headroom is insufficient. |
| Storage |**25GiB free** in the lab directory|Three sparse6GiB guest disks can grow toward18GiB, plus base image, logs/captures and processing space. Sparse size is not a guaranteed saving. |
| Access |Local administrative permission to install packages/create the isolated virtual network and arrange capture inside the target guest|Needed only for future setup/collection; ordinary C++ replay does not need root. |
| Working tree |Checkout of this development branch, C++20 toolchain, CMake≥3.20, Python3, libpcap development files|Build and run the unchanged engine/tests. No ML packages needed. |

Do not use this cloud environment for the lab: it lacks capture/KVM authorization and does not have the chosen free-disk budget. No claim is made that the laptop passes until its preflight is inspected. Do not silently substitute software CPU emulation if KVM is unavailable; it changes the resource experiment and may overload the host.

## 2. Exact software and guest roles

Host packages required for this selected plan: `qemu-desktop`, `libvirt`, `virt-install`, `edk2-ovmf`, `wireshark-cli`, `base-devel`, `cmake`, `pkgconf`, `libpcap`, `python`, `git`. `virt-manager` is optional GUI convenience. TShark/dumpcap/capinfos come from `wireshark-cli`; the user already used TShark, but record installed versions. No Docker/OpenStack, eBPF, GPU library, IDS service, malware framework or model runtime is required.

Use one official **Debian13 amd64 genericcloud qcow2** base image for the initial laboratory design. During future setup, pin an exact image revision/URL and verify the publisher checksum/signature; record the SHA-256 of the image and each guest's configuration. A mutable `latest` URL alone is not an identity. No image has been downloaded or verified in this task. A common base image is a documented limitation, not three independent operating systems.

| VM | Static lab IPv4 | vCPU / RAM / disk cap | Software and role |
| --- | --- | --- | --- |
| `sentinel-target` |10.77.0.10/24|1 /768MiB /6GiB|`nginx`, `openssl`, `apache2-utils`, `dnsmasq-base`, `python3`, `qemu-guest-agent`, `tshark`, `ethtool`. Serve dummy HTTP/HTTPS files, HTTP Basic authentication and a lab-only DNS zone. |
| `sentinel-client-a` |10.77.0.20/24|1 /768MiB /6GiB|`python3`, `curl`, `ca-certificates`, `qemu-guest-agent`. Generate normal and controlled malicious operations with tuple/time logs. |
| `sentinel-client-b` |10.77.0.30/24|1 /768MiB /6GiB|Same client packages. Alternate normal/attack roles so one client identity is not the label. |

Target service ports: **TCP8080 HTTP, TCP8443 HTTPS, UDP/TCP53 lab DNS**. Use dummy credentials and harmless test files only. Closed TCP ports8100–8115 on the target provide a bounded scan/refusal scenario. DNS resolves `sentinel.test` only within the lab, with no external forwarding or fallback resolver. The TLS certificate is lab-local, never a reason to change the laptop's global trust store.

HTTP Basic authentication guessing is the chosen initial application attack because target401/success logs can corroborate client intent without malware or an SSH automation dependency. It is an **authorized lab guessing scenario**, not credential theft or evidence of real exploitation. SSH testing is deferred; it is not needed for this minimal corpus.

Guest packages and base-image preparation require temporary legitimate update access **before** the experiment. Remove every update/NAT NIC before collection; no internet access remains during recording. Use console/guest-agent channels for management and time checks. Do not expose a host SSH port or management service on the lab bridge.

## 3. Network must be isolated

Create a libvirt network named `sentinel-lab`, bridge `virbr-sentinel`, with **no forwarding/NAT, no physical NIC attachment, no bridge IP, no DHCP and no external DNS**. Configure the three guest addresses statically. Guests have exactly one NIC during collection, attached to this network, and **no default route**. Choose another private prefix before setup if10.77.0.0/24 conflicts with the user's routes/VPN; record the selected prefix once. Do not change a physical interface's configuration.

The host bridge is an unnumbered observation point, not a gateway. Only the three declared addresses and ARP between their NICs belong on it. Keep all IPv4 TCP/UDP packets within that lab observation, both directions; account separately for intentional non-feature traffic such as ARP. Disable IPv6/autoconfiguration **on the lab guests' lab interfaces only** for this IPv4 collection; do not alter host-wide IPv6 or laptop connectivity.

Before workloads, verify NIC inventory, routes, bridge members, resolver settings and absence of external forwarding. The **single canonical capture point is the target guest’s sole Ethernet NIC**, with fixed MAC52:54:00:77:00:10 (clients end in20 and30). Identify its actual interface name from that MAC; do not assume eth0/ens3. All labelled workload connections terminate at this target, including DNS and closed-port scans; no client-to-client workload is included. Capturing at the endpoint avoids relying on ambiguous Linux bridge transit visibility. Confirm both directions appear once using a known short exchange. Never combine guest and bridge PCAP copies into one observation. Record target virtual-NIC offload settings and keep them fixed; virtual-NIC observations are not a claim of physical wire fidelity.

Any unexpected external address/NIC/route, broken normal host connectivity or unavailable isolation check stops collection. The host's ordinary Wi-Fi/Ethernet interfaces are not authorized capture targets in this plan.

## 4. Capture and workload limits

- One declared probe: the target guest lab NIC identified above, passive non-promiscuous Ethernet capture, no kernel program or packet injection by SENTINEL. No host physical-interface, bridge/guest concatenation or any-device capture.
- Output: **classic-PCAP**, Ethernet DLT1, recorded timestamp precision. Request snapshot256B and retain original versus captured lengths. IPv4 TCP/UDP header requirements must fit; required-header truncation/fragments remain explicit rejections. Captured trailing-payload truncation is counted and never hidden.
- Five-minute source-validation pilot first; only after it passes, four30-minute campaigns. At most100 captured packets/s and **5 new connection attempts/s** for this initial lab profile. Limit aggregate application payload rate to64KiB/s initially; measured packet rate takes precedence. These are proposed configured ceilings, not performance results.
- Capture budget128MiB per campaign,512MiB for four; stop rather than truncate an open file. At100 packets/s and256B snapshots, a30-minute classic-PCAP has an upper bound of48,960,024 bytes including16B record headers and24B global header. Allow separate log and export space within the25GiB storage requirement.
- Capture duration/file-size caps alone cannot enforce a packet-per-second limit. The future workload helper and live counter watcher must stop bursts that exceed it. Stop also on collector drops, clock discontinuities or guest/host distress; retain failure evidence.
- No real malware, exploit payload, external scanning or true denial-of-service attempt. A short HTTP request/connection burst is labelled **controlled rate abuse**, not successful DoS unless target impact is independently measured. Include a normal busy-workload control.

A timeout, killed collector or failed header/file read is not a completed planned recording. Preserve the raw result and mark it incomplete. Existing first/last-window and data-quality rules remain active.

## 5. Required ground-truth records

The current dataset builder consumes original Zeek-style source annotations. A lab has different evidence. **Do not fake a Zeek log or invent `missed_bytes=0`, packet counts or durations.** Minimal collection/logging helpers and a transparent lab-evidence adapter remain a future implementation task; the present28 C++ formulas need no changes.

Required artifacts per pilot/campaign:

| Artifact | Required fields/evidence |
| --- | --- |
| `manifest.json` |Campaign/run IDs, intended partition, VM/base-image/config hashes, role assignments, service/software versions, private subnet/probe, limits/snaplen, label semantics, clocks/uncertainty, all source hashes and completion status. |
| `client-operations.jsonl` |Run/op ID, controlled intended behavior and binary mapping, guest identity, actual protocol/local/remote IP and port, operation/connection start/end times, response/error/timeout, retries and monotonic/UTC relation. Bind/record the ephemeral local port before connect so failed attempts have a traceable tuple. |
| Target application/DNS logs |UTC timestamp/precision, remote/local tuple where available, request ID, response/auth outcome and measured effects. Nginx must record remote port and request duration, not just IP and calendar second. Request IDs must have the same format/length across classes to avoid trivial length leakage. |
| Collector log |Start/end/stop reason, interface/linktype/snaplen, captured/original length/truncation counters, local drop statistics, packet counts and unknown-loss fields. |
| Original PCAP and raw logs |Immutable files plus SHA-256; any derived annotation maps back to exact original lines/IDs and packet source ordinal. No raw data in Git. |

Use actual client/server events to corroborate packets, not only planned episode times. During an attack episode, other normal operations remain normal if proven. Single ordinary wrong-password attempts and refused connections are explicit normal counterexamples. If benign and malicious actions cannot be separated within one connection/window, quarantine it rather than label the whole guest or time range malicious.

Use KVM guest clocks plus an isolated management/guest-agent time synchronization/check procedure. Record host↔guest offset/uncertainty before and after the pilot and campaigns; target uncertainty≤1ms. That is a requirement to measure, not an assumed accuracy. Freeze any justified clock correction before joins. If evidence cannot uniquely align an operation to a packet/connection, quarantine it; do not widen tolerance to inflate labels. Do not use local timezone strings without a UTC mapping.

The helper must keep per-operation timing and tuple evidence even for failed connect/authentication attempts. Server authentication failure differs from transport refusal, no observed response or client intention. Preserve each distinction in provenance; only the frozen binary policy determines model labels. It does not create runtime features from server logs.

## 6. Pilot, cohorts and acceptance

Five-minute pilot schedule (300s):60s normal;15s ordinary failures;45s bounded scan;45s authentication guessing;45s bounded request burst with normal control;90s normal. Alternate the two clients' roles. This is plumbing/label validation, **not an accuracy test or an independent evaluation cohort**.

Pilot acceptance:

1. No external traffic path; laptop networking remains normal. Every declared flow's request and response is visible at the single probe or the absence is explained by actual endpoint evidence.
2. Collector/engine counters reconcile. No unexplained duplicates, silent drops, unsupported required framing or unreadable headers. Unknown upstream loss remains recorded, with isolated endpoint/capture counts providing corroboration.
3. At least20 accepted windows of each binary class and5 auditable complete connections per planned malicious behavior, with source witnesses plus failure/boundary review. These are **engineering pilot floors**, not a statistical-power or detection-quality claim. If a behavior fails to produce verified windows, report failure; do not change labels/quality rules.
4. All28 values come from the existing C++ executable for the same raw packets; record executable/plan/input hashes. Native application/operation metadata is never a model input. New lab label-adapter rules need independent fixture tests when implemented.
5. Report total/accepted/quarantined packets/windows, class/behavior/group support and exact-feature overlap. No training occurs at this stage.

If the pilot passes, reserve campaign IDs **C01/C02 development, C03 validation, C04 untouched test** before the campaign workload files are generated. Use fresh workload seeds/timing/configurations and no replayed PCAPs. Do not use the pilot or prior consumed IoT tests as an untouched test. Keep rotations, same VM instances/derivatives and duplicated capture material in one partition; rebuild campaign guest instances and record their lineage.

This remains one laptop/hypervisor and a common guest-image family. New VM IDs/IPs are not new physical environments. The defensible claim is **held-out campaign/workload performance within this controlled lab**, not unseen-device/site or internet-wide performance. If stricter device/image separation is required, this setup does not meet it; keep that acceptance gate blocked rather than rebranding clones as independent devices. A new cohort policy for this limited claim must be frozen explicitly; historical source-group/consumed-test policies remain unchanged.

Before any model work, require at least20 accepted windows of each class in each intended partition and report per-behavior independent campaign support; small counts are not sufficient evidence of robust detection. Attacks confined to one campaign have no independent per-behavior estimate. Check pairwise source/time/context overlap and feature-pattern collisions; do not majority-relabel or remove hard test observations. Readiness stays blocked if the source/evaluation gates fail.

## 7. Read-only Omarchy preflight

Run this from a local checkout. It installs nothing, changes no permissions/networking and captures no packets. Keep its output for the next setup task; missing tools/capacity mean setup is not ready.

```bash
uname -srmo
lscpu | rg 'Architecture|CPU\(s\)|Virtualization|Model name'
free -h
df -h .
if [ -c /dev/kvm ]; then
  ls -l /dev/kvm
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    printf 'Current user has /dev/kvm access\n'
  else
    printf '/dev/kvm exists; current user access needs setup\n'
  fi
else
  printf '/dev/kvm absent; check virtualization support/firmware before setup\n'
fi
for TOOL in virsh virt-install qemu-system-x86_64 dumpcap tshark capinfos cmake c++ python3; do
  command -v "$TOOL" || true
done
pacman -Q qemu-desktop libvirt virt-install edk2-ovmf wireshark-cli base-devel cmake pkgconf libpcap python git 2>/dev/null || true
ip -4 route show
```

`/dev/kvm` presence/access alone is not a successful VM test. During later authorized setup, verify a booted guest actually uses KVM and that the libvirt system connection works. Choose the installed supported libvirt daemon mode; do not blindly enable competing monolithic/modular services.

## Next practical task

First inspect this laptop preflight. With adequate capacity and explicit setup/collection authorization, implement only the isolated network/three guest configurations, bounded client/server ground-truth logging, capture watcher and minimal lab-label adapter needed for the five-minute pilot. Then audit the pilot with the unchanged28 engine. **Do not add behavioral features or train a model until a later task authorizes it.**

No setup here has been experimentally validated on the user's laptop. The finalized requirements make the next task concrete; they do not claim a ready one-command collection pipeline or a successful dataset.
