# Experimental extension concluded

The user officially concluded this extension on 1 December 2026. All reports, lab tooling and results remain archived. No lab or live detection experiments are active. Current development is the separate offline dashboard described in [dashboard/README.md](dashboard/README.md).

---

# SENTINEL experimental live detection research

This separate branch,`experimental/live-detection-research`,starts from GitHub `d9329294e29957d19499383a9cccdb0256ae81df`. The college project,UNSW179-node model,threshold0.6,C++ capture/inference engines and all previous results remain preserved.

Read the [detailed research report](docs/experimental/live-ids/REPORT.md) and [staged research gates](docs/experimental/live-ids/PLAN.md).

The report studies12 attack/abuse cases,32 feature candidates,six papers and eight dataset options. It proposes12 flow plus5 bounded-context candidates,with a conditional18th candidate;this is a hypothesis for later testing,not a final feature set or selected model. The old28 features are not an assumed baseline.

Kitsune offers the most practical new packet-label pilot route found:author-hosted raw/label endpoints are reachable,and the full small Mirai label file contains764137 labels. Only a raw PCAPng prefix was read;full raw/label parity and independent evaluation groups are not verified. Earlier IoT-23 bias,HIKARI alignment and other access limits remain explicit.

No implementation,training,live capture or new accuracy/resource claim occurred. Expected feature state/CPU costs are estimates. This branch contains documentation and research receipts only;the existing README and earlier project documentation describe the preserved college work.

## Complete Kitsune verification pilot

The [bounded pilot report](docs/experimental/live-ids/KITSUNE_PILOT.md) supersedes the prefix-only acquisition status above. Complete75,075,844-byte author-hosted Mirai raw plus cached2,292,409-byte labels:764,137 packets/labels; independent libpcap ordered-stream parity passes. No new feature extractor or ML dataset/training.

**NO-GO as the primary training/validation/test corpus.** Single Mirai episode,attack-period-equivalent labels,86.36% of positive packets ARP,and insufficient independent networks limit credible generic detection claims. Only1,116 IPv6 packets,no IPv6 TCP;positive IPv6 attack semantics unverified. Unknown upstream loss and UCI CC-BY4.0 versus author Kaggle AGPL3.0 license discrepancy remain explicit. Keep as engineering replay evidence;32-candidate feasibility ledger is not a final feature set.

30 new QC tests pass;full independent reader also passes ASan/UBSan. Preserved capture regressions14/14 enabled and14/14 disabled,native inference1/1. Raw files are outside Git. Next public candidate AIT-LDSv2 remains conditional on compact victim/event alignment;otherwise use a fresh isolated lab collection with real independent groups. No new acquisition loop,feature implementation or training is authorized by this recommendation.

## Bounded AIT-LDSv2 pilot

[Complete findings and reproduction](docs/experimental/live-ids/AIT_PILOT.md):one343232723B victim PCAP acquired by exact ZIP ranges,688941 packets independently verified. Supplied TLS keys enable7672/7695 unique attack-log request witnesses,plus208 normal witnesses. These are requests in118 attack/145 normal streams,not independent ML rows.

**NO-GO for the current primary training corpus.** The matched set is almost HTTP-normal versus HTTPS-attack because of asymmetric TLS ground-truth availability(207/1 normal80/443 versus1/7671 attack).55980 frames also have inconsistent IP/frame lengths. No silent repairs,unknown-to-normal labels,training or feature-count selection.49 QC tests and preserved14/14+14/14 capture,1/1 inference checks pass. Main,models,engines,old reports/branches and bundle remain preserved.

Next:[isolated laptop collection plan](docs/experimental/live-ids/ISOLATED_LAPTOP_COLLECTION.md),with both-class HTTP/HTTPS,complete operation/tuple logs and held-out campaigns. No further public-data search or lab execution in this task.

## Two-VM laptop setup prepared

[Local instructions and verification boundaries](docs/experimental/live-ids/TWO_VM_LAB.md). Direct headless QEMU,KVM,Debian13 NoCloud guests,512MiB/1vCPU each;host capture on a private TAP inside an isolated namespace with no external link or route. No libvirt daemon required. Nominal1GiB guest memory is a budget,not measured process RSS.

Saved cloud checkpoint:85 tests pass(36 lab,49 preserved QC),capture14/14 on andoff,native inference1/1. Real VM/namespace/capture/resource checks remain local. A usage-limit interruption paused publication;work was preserved and finalized1December2026. No attacks,training,extractor implementation,image download or privileged network/VM operation occurred in the cloud. Main and prior results remain preserved.
