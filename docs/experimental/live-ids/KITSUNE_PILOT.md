# Kitsune verification pilot: decision and evidence

30 November 2026 (Asia/Kolkata). Continues GitHub `45591635ef1a2ad253a9352e24075a26034d191f` on `experimental/live-detection-research`. Bounded scope: one complete author-hosted raw/label pair, offline quality checks and research. No feature extraction engine, model training, final feature/model selection, live collection or kernel changes.

## Decision: NO-GO as the primary live-IDS training/evaluation corpus

**The complete Mirai pair passes packet-count and structural order verification. It does not pass the independent-group and sufficiently precise attack-ground-truth gates needed for a credible general-purpose live detector.** Keep it as an inspected engineering/replay and attack-exposure anomaly case, not the final evaluation dataset. This decision does not claim Kitsune is fraudulent or unusable for its original anomaly-detection experiment.

The practical blockers are one Mirai recording/episode, only two documented network environments across the collection, a single benign-to-positive transition, mostly ARP positive traffic, unknown upstream loss and insufficient explanation of exactly which Mirai packets were marked malicious. Do not solve these by random row splits, stripping inconvenient protocols, treating all post-transition packets as confirmed malicious actions, or downloading millions more rows from the same setting.

The next public candidate is **AIT-LDSv2**, conditionally: multiple generated enterprise environments and event ground truth offer a better group inventory. It is not already packet-label-ready. Reuse our completed [archive/member investigation](../../revised/FINAL_PUBLIC_DATA_ATTEMPT.md) and stop unless a complete compact victim-side packet/event pair can be obtained and aligned. The smallest previously inspected relevant victim capture was343232723B uncompressed; a188613595B rotation did not establish the required attack overlap. Do not download the7.13GB archive to bypass this gate. If compact event-aligned access is impractical, the next practical dataset is a **new small isolated laptop-lab collection**, using the preserved [setup requirements](../../revised/LAPTOP_LAB_SETUP.md), independent of the old28-feature restriction. That is a future authorized task, not an executed experiment.

## Source, licensing and bounded acquisition

Author distribution: [Yisroel Mirsky's Kaggle release](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune), owner`ymirsky`, version1, created2020-08-23. Original paper: Mirsky et al., *Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection*, NDSS2018, [arXiv1802.09089](https://arxiv.org/abs/1802.09089). Canonical dataset description and DOI: [UCI](https://archive.ics.uci.edu/dataset/516/kitsune+network+attack+dataset), [10.24432/C5D90Q](https://doi.org/10.24432/C5D90Q). The author distribution identifies the same paper and original packet/label/AfterImage collection. The [published code](https://github.com/ymirsky/Kitsune-py) is the original feature/anomaly implementation; it is not an independently verified Mirai annotation generator.

**License discrepancy:** UCI currently says CC BY4.0; author Kaggle API metadata says GNU Affero General Public License3.0. Record both. No byte-equivalence check against UCI's17.7GB ZIP or publisher-signed checksums was performed; UCI's license is not silently transferred to these downloaded bytes. Resolve the release-specific terms before redistribution or building a distributable derivative dataset. Raw packets and original labels remain outside Git; this report publishes code, factual measurements and provenance receipts only. Do not assume privacy truncation anonymizes retained payload or addresses.

| Complete inspected file | Bytes | Observed SHA-256 |
| --- | ---: | --- |
| `Mirai Botnet/Mirai_pcap.pcap` |75075844|`3bebe40dbf24546be36880f89908e315f8f858c8256aa00de0b3bbab8c3c69e6`|
| `Mirai Botnet/mirai_labels.csv` |2292409|`190d5cc70c35e11000f98f5e508d0d5e50eed82c0ea3acd1abefda8d18a95817`|

Raw acquisition used a public single-file query from the author release, no login/credentials. Complete HTTP200 response and exact size, not a Range prefix. Source byte budget128MiB/raw and3MiB/labels;90s acquisition deadline checked between chunks,15s socket timeout. Actual raw download about2.82s,75.08MB decimal. Reused the already-complete cached label file; no repeat label download. No other full recordings or115-feature tables were fetched. All SHA pins are **our observations**, not publisher attestations. See [acquisition](kitsune-pilot/acquisition.json), [source/rights evidence](kitsune-pilot/sources.json) and [recording inventory](kitsune-pilot/recording-inventory.json).

## Exact count, order and alignment

- **764137 original packet blocks =764137 nonempty one-column binary labels**, no label header, no unknown labels, no count mismatch.
- Label0: **121621** observations (15.9161%); label1: **642516** (84.0839%). Exactly one transition, at zero-based original ordinal**121621**. Last normal ordinal121620; first positive ordinal121621.
- We consumed **every original packet before any protocol filtering**. ARP/ICMP/unsupported observations still consume their label ordinal. Never join labels to an already filtered flow/packet sequence.
- An independently compiled libpcap1.10.5 reader consumed the complete PCAPng and exported a separate classic nanosecond-PCAP **outside Git**. Original source unchanged. The Python container reader and independently exported record stream agree on count, every timestamp, original/captured length, link type and every retained byte in original order.
- SHA-256 of that ordered canonical stream: **`6f9649ca8fb601c1084e931a17c907e3377d1bdb8fee99fe81ba11149d6a6b33`**. Per-record digest contract: signed little-endian64-bit timestamp_ns, unsigned little-endian32-bit caplen, wirelen and linktype, then retained bytes. Container section/interface metadata is excluded and separately audited.
- Release and ASan/UBSan builds of the independent utility produced byte-identical reference PCAPs. The shared exported-file SHA is recorded separately, not confused with raw or canonical-stream SHA.

This establishes **structural alignment under the publisher's original-ordinal contract**, corroborated by two readers. It cannot independently prove the author supplied the semantically correct label for every packet or rule out an undocumented original shift. Matching lengths alone would not prove this. Boundary timestamps/length anchors and full receipts are [published](kitsune-pilot/packet-qc.json).

## What the labels mean, and what remains unknown

UCI describes an N-by-1 label vector, one0/1 value per original packet, and says each recording begins benign before attacker connection and attack initiation. For MitM recordings, it explicitly labels **all packets that passed through the MitM**, which need not contain malicious content. The paper also says some malicious traffic does not traverse the probe: changed timing can reveal an attack indirectly.

For this Mirai pair, all first121621 labels are0 and all remaining642516 are1. The transition timestamp encoded in the file is2018-10-25 07:00:41.473288 UTC. The recording begins05:46:22.933899 and ends07:45:19.842464 UTC; span7136.908565s (118.95min). These are encoded capture times, not independently authenticated wall-clock dates. Positive onset is about74.31min after start. The generic source statement that every dataset begins with one million clean packets **cannot apply to this764137-packet recording**. We use observed counts, not that statement or a guessed first-million split.

The observed vector is exactly equivalent to a single attack-period boundary in this recording. It provides **packet-indexed binary labels with an observed attack-period pattern**, not demonstrated packet-by-packet exploit, infection, command or authentication outcomes. Attack exposure is a possible evaluation target, not independently verified host-exposure truth. An author annotation-generation script, source event log and per-packet validation were not recovered from the reviewed release descriptions/code references. We cannot decide from packet counts whether every positive ARP/ICMP/background packet is a malicious action. Do not silently relabel these as clean, and do not certify them as attacker-originated exploit packets.

Any later use must declare the task: attack-exposed host/window anomaly versus individual malicious flow/action. A flow/window containing both labels is ambiguous unless a separately justified target and episode/host evidence exist. In epoch-aligned1s bins, **one bin is mixed**,4459 are normal-only and2678 positive-only. This is a QC measurement, not a generated labelled feature dataset. Context and matured-reply histories also cross the transition and start/end boundaries; warm-up and right-censoring cannot be ignored.

## Capture quality: observed facts

Despite the `.pcap` name, the raw file is **PCAPng**, little-endian, one section/one Ethernet interface,764137 Enhanced Packet Blocks. Writer metadata says`Editcap2.4.1`; this is a processed privacy-truncated distribution, not proof of untouched probe output. Interface snaplen262144; no timestamp-resolution option, so PCAPng defaults to **microseconds**. Converting to integer ns does not add precision.

| Protocol/quality observation | Normal label0 | Positive label1 | Total |
| --- | ---: | ---: | ---: |
| All packets |121621|642516|764137|
| ARP |6060|554848|560908|
| IPv4 |112106|85595|197701|
| IPv6 |695|421|1116|
| Other Ethernet type/length not decoded by this QC tool |2760|1652|4412|
| Complete TCP headers |20669|30483|51152|
| Complete UDP headers |64174|38775|102949|
| ICMP/ICMPv6 header observations |27951|16758|44709|
| Capture-truncated (`caplen<wirelen`) |829|721|1550|
| TCP/UDP payload not fully retained |755|675|1430|
| SYN without ACK observations |20651|20356|41007|
| SYN+ACK observations |0|1558|1558|

All1550 capture-truncated packets end at200 retained bytes; none exceeds200 retained bytes. No malformed container/length, truncated Ethernet/IP/TCP/UDP header or invalid IPv4 header checksum was observed under this auditor's checks. All560908 ARP headers are complete; positive ARP includes553404 requests and1444 replies. No IP fragments were observed; seven IPv4 packets have options. This is not a full transport/payload/checksum or attack-content audit: TCP/UDP checksums, VLAN/deep encapsulation semantics and application validity are not certified.

There are **173 timestamp reversals**, all in the positive phase, maximum adjacent reversal and running-high-water lateness**301microseconds**; none exceeds1ms. Maximum forward gap885991us, no equal adjacent timestamps. A future bounded reorder policy can accommodate this measured lateness, but must preserve original label ordinals and declare tie/boundary/causality rules. Sorting silently and reattaching labels by new row number would corrupt the dataset. No timestamp repair or packet reordering was applied here.

No interface statistics/drop-report blocks/options were found. **Capture/upstream loss is unknown**, not zero. Both-direction completeness is unproven. Notably the normal TCP phase has20651 SYN-without-ACK observations and zero SYN+ACK; no-reply must not automatically mean failed connection or attack. Check observation point, background scans, target behavior and visibility before interpreting it.

**IPv6 is present, not validated as an attack corpus:**1105 ICMPv6 packets and11 UDP packets (normal5,positive6); **no IPv6 TCP packets**. A label1 IPv6 packet may only mark attack exposure. IPv6 TCP/extension/fragment handling gets synthetic QC tests, not empirical coverage from this recording. NAT/inner tunnels/device identity are not reconstructible merely from outer headers.

## Feature feasibility and necessary scope changes

The [32-candidate ledger](kitsune-pilot/feature-feasibility.csv) audits every previous candidate, retains its estimated CPU/state costs and records dataset-specific restrictions. No candidate was implemented, no feature values were generated, no utility/resource benchmark was run, and neither17 nor28 is a compulsory target.

- Header-derived protocol, original IP lengths, observed counts/moments, span/IAT, TCP flags and SEQ-based attempt tracking have the needed headers on admitted traffic. Flow orientation, lifecycle, causal windows, missingness and bounded state remain design/validation requirements. Encrypted payload does not hide these observed outer headers; tunnels hide inner behavior.
- Exact10s distinct destinations/services and rates are technically possible with bounded tables and expiration. Their reliable interpretation depends on coverage, saturation accounting, session boundaries and excluding identifiers from predictors. Statistical estimates from the research report remain estimates, not measured costs.
- The conditional no-reply/refusal/delay features remain **uncertified as failure indicators**. Match observed TCP attempts conservatively, distinguish retransmissions, missing responses, passive partial visibility and true server refusal. This pilot cannot validate that distinction.
- DNS names/entropy/NXDOMAIN, ClientHello and TLS record reconstruction are partial/unverified under200B truncation, encryption and missing reassembly. Port53/443 is not proof of DNS/TLS or complete messages. HTTP exploit contents and authentication success are not generally available from passive encrypted traffic.
- **A TCP/UDP-only flow profile admits154101 packets, including69258 positive labels. It excludes573258/642516 positive observations (89.2208%).** Positive prevalence changes from84.0839% to44.9433%. This is a different population, not a cleaner version of the same task. ARP/ICMP are intentional protocol exclusions for such a profile, not capture loss; report the resulting attack-coverage loss explicitly.
- Before selecting features, reconsider an inexpensive **link/control-traffic observation profile**: ARP request/reply rate and peer-association changes; IP-wide/ICMP counts and protocol mix alongside transport behavior. This is a new research direction, not an instruction to hard-code ARP=malicious or to implement more features now. Peer-conflict evidence needs legitimate address changes/IPv6 Neighbor Discovery controls. A Mirai-only ARP spike is not proof of generic botnet-detection utility.

## Other recordings and independent groups

The author file-list API was completely paginated:27 files (nine raw, nine labels, nine prepared tables). Only Mirai bytes/labels were fully verified; sizes below are **metadata**, not successful pair-alignment results. No additional captures were downloaded.

| Recording | Raw bytes | Label bytes | Group/target caution |
| --- | ---: | ---: | --- |
| Mirai |75075844|2292409|One additional Wi-Fi environment,one infected camera/episode; inspected pilot,not untouched evaluation |
| OS Scan |333076516|20960965|Surveillance environment; scan vs ordinary connection attempts |
| Fuzzing |492960508|28062709|Same surveillance system; encrypted exploit semantics may be invisible |
| Video Injection |568338540|31030115|Same system,MitM/exposure semantics |
| ARP MitM |559743776|31444373|Same system,forwarded traffic labelled1 |
| Active Wiretap |508101460|28511859|Same system,statistical effects not necessarily explicit attack packets |
| SSDP Flood |735859396|51893360|Same system/target and protocol shortcut risk |
| SYN DoS |522367728|34915490|Same system,target/rate shortcut risk |
| SSL Renegotiation |409496620|27587325|Same system,200B retention and encrypted handshakes |

Paper Fig7/SectionV describes the surveillance network with four cameras/DVR and a second Wi-Fi network with nine IoT devices/three PCs for Mirai. It does not establish fresh independently recorded repeat trials for each attack or three disjoint environments. Separate attack filenames are episodes, **not proof of independent devices/networks**; the115-feature CSVs are derivatives of their corresponding raw captures, not extra recordings. Labels for the other files may have different schemas/headers and must be checked before use; do not infer their row counts from file sizes or blindly apply the strict Mirai one-column reader.

An episode-held-out study could later be defensible for a narrower within-testbed question, with conservative shared-device grouping and fresh files reserved before analysis. It is not established here and would not prove new-network generalization. This fully inspected Mirai pilot is development evidence; do not present it as a pristine final test. More Mirai rows/windows do not create independent groups.

## Leakage, imbalance and misleading accuracy risks

1. **Attack chronology:** original ordinal/absolute timestamp/file ID/phase boundary perfectly identifies the published label transition. They are provenance only,never model inputs. Random rows/windows from the same episode leak phase and neighboring behavior.
2. **Device/network shortcuts:**21 observed source-IP pseudonyms occur under both labels;24 source keys before and22 after are not independent devices or split groups. TTL,ports,MAC/OUI,address ranges and ARP frequency can identify the collection setup. Do not include raw identity keys as predictors; test across real independent normal modes/episodes later.
3. **Imbalance:** an always-positive rule would be84.0839% accurate by arithmetic alone. No such model was trained. Aggregate packet accuracy would be especially misleading when ARP dominates positive support. Report per-protocol,per-episode,normal false alerts and excluded-family support.
4. **Repeated observations:**592761 later observations repeat a retained frame `(original length,retained bytes)` already seen;17249 repeat such a frame first seen with the opposite label. This is not equality of extracted features or proof of duplicate events/bad labels. ARP/retransmissions/periodic control packets can legitimately repeat; truncation hides differences. Do not majority-relabel them or indiscriminately deduplicate. Detect capture copies by full hashes/provenance and keep copies/derived windows together.
5. **Window contamination:** one mixed1s bin plus causal look-back/response horizons around transition and file boundaries. Future labels need explicit exposure/action targets and quarantine rules; an any-positive policy can label normal background flows malicious. Do not let later packets, future host membership or full-recording normalizers leak into earlier decisions.
6. **Selection effects:** filtering out ARP changes malicious support drastically; training/testing across attack-specific files can confound attack family,protocol,device and network. An apparent improvement from an ARP feature may be a source shortcut. Comparing to original AfterImage results would also change feature/window/label scope.
7. **Quality unknowns:** lack of drop blocks is not proof of lossless capture; zero normal SYN+ACK can invalidate strong failure-ratio interpretations. Encrypted payload and200B retention prevent semantic verification of some attacks. Unknowns remain unknown.

## Verification, preservation and reproducibility

New tools are **offline dataset-QC tools only** under`tools/verification/`: bounded source acquisition with observed size/hash pins and cache protection; PCAPng/label/header auditor; independent libpcap order exporter; synthetic tests. They do not create ML rows, run models, use the frozen runtime or change CMake/capture/inference engines. Python auditor caps input/raw128MiB,labels3MiB,records1000000,block16MiB,header depth and identity tables; CPU150s,AS768MiB,inner audit120s plus outer160s timeout. It is a single-pilot inspector,not an unrestricted production packet parser. Order export also caps input128MiB/records1000000 and runs under30s. Printed resource limits are guardrails,not feature-engine benchmarks. Check nonzero exits; do not accept partial artifacts.

Actual checks: **30/30 new QC tests pass** (malformed/bounded container cases, both endiannesses, timestamp resolution/reversals, count mismatch/nonbinary labels, boundary ordinal preservation, IPv4/IPv6 headers, truncation, fragments, independent-stream mismatch including linktype, deterministic fixtures and safe pinned acquisition). Full libpcap Release and ASan/UBSan reads pass; zero sanitizer diagnostics. All three reference exports are byte-identical. libpcap is a separately installed pre-existing binary library; it was not rebuilt with sanitizers. Existing capture CTests pass**14/14 enabled and14/14 disabled**; native inference suite**1/1**. These preserved-build regression runs do not establish new extraction/detection capability. No consumed ML test was accessed. [Raw test receipts](kitsune-pilot/verification.json).

Development compile initially failed`-Werror=misleading-indentation` in the standalone QC utility; formatting was corrected and the exact warning-clean Release/sanitizer builds were rerun successfully. No changes to frozen C++ were involved.

For a Linux laptop with Python3,C++20 compiler,pkg-config and libpcap development headers already installed, run from this branch. Downloads stay in a newly created external temp directory; allow roughly300MB free. Review the release-specific license discrepancy above before any redistribution. This command performs no live capture or training:

```bash
set -euo pipefail
python3 -m unittest tools.verification.test_kitsune_audit -v
SENTINEL_KITSUNE_PILOT=$(mktemp -d /tmp/sentinel-kitsune.XXXXXX)
timeout 220s python3 tools/verification/download_kitsune_pilot.py --directory "$SENTINEL_KITSUNE_PILOT"
g++ -std=c++20 -O2 -Wall -Wextra -Werror tools/verification/pcap_order_check.cpp $(pkg-config --cflags --libs libpcap) -o "$SENTINEL_KITSUNE_PILOT/order-check"
timeout 30s "$SENTINEL_KITSUNE_PILOT/order-check" "$SENTINEL_KITSUNE_PILOT/Mirai_pcap.pcap" "$SENTINEL_KITSUNE_PILOT/reference.pcap"
timeout 160s python3 tools/verification/kitsune_audit.py --pcap "$SENTINEL_KITSUNE_PILOT/Mirai_pcap.pcap" --labels "$SENTINEL_KITSUNE_PILOT/mirai_labels.csv" --independent-pcap "$SENTINEL_KITSUNE_PILOT/reference.pcap" --output "$SENTINEL_KITSUNE_PILOT/packet-qc.json"
```

Observed cloud hashes/counts are the portable expected results; timings are not laptop measurements. Reuse existing files with`--directory` only when their fixed names/hashes match; mismatched caches and existing partials are preserved rather than overwritten. Reference output must not already exist. The reproduction downloader was tested with mocked network responses/cache cases; this session used the earlier bounded acquisition helper and cached labels,not a second network download through the published helper.

## Next practical step

Do not begin feature-engine implementation or training on the strength of this pilot. First secure a dataset with an explicit packet/event/host target and at least three genuinely separate both-class group components,or declare a narrower threat/generalization target in advance. Reuse the AIT feasibility evidence for a single scoped event-alignment gate; no more broad public-data searching or repeated large acquisition. If that gate cannot be met compactly, use the isolated lab: distinct recording runs/devices or VM instances,diverse normal activity,authorized bounded scan/refusal/rate-abuse scenarios,controller event logs and target-side confirmation,external passive observation,negative controls and fresh held-out runs. Attack periods alone are not packet-action labels; preserve uncertain background as uncertain. Real malware is unnecessary for the initial lab. No setup,attack generation or collection was performed now.

Only after data/group/target gates pass should a separately authorized task define and validate the smallest useful feature contract. The earlier17/18 candidates remain hypotheses;ARP/ICMP coverage and legitimate no-reply behavior must influence that choice. Existing college model,capture engine,native inference,benchmarks,raw caches,bundle and branches remain preserved.
