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
