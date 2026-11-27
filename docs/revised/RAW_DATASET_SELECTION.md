# Raw capture dataset selection

Reviewed 28 November 2026 (Asia/Kolkata). Current task: select reliably labelled recorded packets for SENTINEL's **own 28 C++ features**, before any model training. Earlier experiments, consumed tests, source caches and branches are preserved. This report supersedes the earlier conditional native-CSV recommendation for the present task; native DIAD compatibility remains unproven.

## Decision in simple English

**Use IoT-23 v1 as the first dataset-construction source.** It offers original packets, original connection labels, documented expert labelling and compact individual downloads from the university publisher. We successfully joined a newly acquired Muhstik capture to its labels and generated all28 features using the existing engine. We reused the already downloaded Philips Hue benign capture.

**This two-capture pilot is not sufficient for training or an accuracy claim.** Almost all accepted rows are malicious, only one malicious recording is represented, the Raspberry Pi's physical identity across other recordings is unverified, and the Hue recording was already used in historical experiments. More independent normal recordings and diverse attack recordings are needed. Previous poor generalization in [the preserved ML report](../ML_FEASIBILITY.md) remains relevant; more rows do not resolve it.

**CTU-13 is unsuitable as the primary two-class raw-packet source:** the publisher withholds complete mixed normal/background PCAPs for privacy and distributes botnet-only raw captures. Its three-way flow labels do not restore missing packets. Background must not be relabelled normal. Native N-BaIoT/NF-ToN-IoT feature tables also do not supply the required paired raw-packet evidence by themselves.

The best broader follow-up to audit is **CICIDS2017 with the corrected research annotations**, provided a corresponding raw capture and exact annotation revision can be pinned. It offers wider attack behavior, but download cost and documented label defects make it less convenient for this first small pilot. This is an engineering/provenance recommendation, not a measured ranking of detection accuracy.

## Comparison

Sizes below are advertised source/archive sizes unless explicitly marked measured. They are not interchangeable compressed/expanded sizes. Labels, recording independence and IPv6 coverage require verification for each actual selected file.

| Source | Label evidence and normal/malicious balance | Attacks and independent recording evidence | Raw format, availability and size | Engine compatibility and IPv6 evidence | Decision |
| --- | --- | --- | --- | --- | --- |
| **IoT-23 v1** [S1–S3] | Original labelled Zeek connections, rule-based expert annotation, timestamps, tuple, UID, duration and source counters.20 malicious scenarios and3 benign-device scenarios; severe class/capture imbalance possible. Labels are evidence, not infallible ground truth. | Botnet scanning, C&C, attacks/DDoS; source-specific detailed labels. Separate scenario READMEs exist, but Raspberry Pi hardware may recur. | Original classic-PCAP and original logs at university IndividualScenarios; full Zenodo archive about21.5GB. **New complete pilot artifacts measured82,306,972B**. | Own TCP/UDP/Ethernet extraction and conservative interval join verified below. All506,488 decoded pilot packets are IPv4; labelled IPv6 unverified. | **Best immediate construction pilot.** Not approved as sufficient sole training corpus. |
| **IoT-23 v2** [S4] | Revised labelling/configuration published as work in progress; derives from v1 traffic. Must audit repaired/split files and label version together. | Additional files are not automatically independent sessions/devices; three benign captures split into eight files are still three source captures. | University raw/log distribution; some PCAPs repaired using pcapfix. No bulk download made. | Possible future audited pairing, not a drop-in replacement for pinned v1 bytes. IPv6 class support unverified. | Avoid mixing versions or counting rotations as new test groups. |
| **CICIDS2017 + corrected annotations** [S5–S7] | Original schedules and flow labels have documented extraction/annotation problems; corrected researchers provide revised semantics, including attempted/actual attacks. Needs versioned tuple/time mapping. | Five recording days, benign workload and brute force, DoS/DDoS, scanning, web attacks, botnet and infiltration. Day independence alone does not prove device/attack-family independence. | Five PCAPs listed7.8–13GB/day, about51.1GB total. Corrected annotations available separately. No raw download here. | Raw packets can use own features; old CICFlowMeter values need not match ours. Audit flow termination, direction, duplicated packets, clocks and IPv6 before acceptance. | Best broader **follow-up investigation**, after exact corrected-label/raw pairing. |
| **UNSW-NB15** [S8] | Original ground-truth CSV and LIST_EVENTS advertised; sufficient mixed traffic in controlled generation. Native train/test feature CSVs are not an approved grouped split for us. | Nine attack families, two generation periods; repeated infrastructure and event timing require grouping audit. | Publisher advertises100GB raw PCAP and2,540,044 feature records. Official linked SharePoint timed out in this investigation. No smallest paired size verified. | Own extraction plausible; exact GT columns, capture joins and labelled IPv6 remain unverified. | Valuable breadth, expensive acquisition/alignment; defer. |
| **HIKARI-2021 v1.4.0** [S9–S11] | Paper describes background/benign, probes, brute force/XML brute force and XMRIG labels. Actual CSV header has tuple and UID but **no explicit start timestamp or protocol**. UID is not carried in PCAP bytes. | Multiple dated files; same lab devices recur. Background is deliberately generated without attacks under the documented environment, which does not establish benign internet background generally. | Official Zenodo CC-BY-4.0; release about27.4GB.2021 raw example271,079,071B.97,345,155B ground-truth.zip lists six anonymized PCAPs, not a timestamped annotation table. Only tiny range/header reads made. | Ethernet classic-PCAP header verified for one file. Recovering row identity would require a documented reproducible producer/sidecar mapping; not yet established. Labelled IPv6 unverified. | Good provenance/paper, **not yet suitable for our exact packet join**; stop before large downloads. |
| **CTU-13** [S12] | Manually analysed bidirectional Argus labels distinguish botnet/normal/background, but full mixed raw captures withheld. |13 botnet scenarios; not all packet classes publicly paired. | Public botnet-only PCAP; archive advertised1.9GB compressed. No new download. | Can extract attack packets, cannot reconstruct absent normal raw traffic or treat background as normal. IPv6 evidence unverified. | **Unsuitable primary two-class source** for this task; optional positive-only study later. |
| **MQTT-IoT-IDS2020** [S13] | Author dataset record advertises raw PCAP and packet/unidirectional/bidirectional features; exact packet labels not inspected. | Five scenarios: normal, aggressive/UDP scans and SSH/MQTT brute force. Specialized simulated MQTT setting; repeated independent class support unverified. | IEEE DataPort DOI10.21227/bhxy-ep04; authoritative university record accessible, download endpoint not retrievable here. Smallest paired size unverified. | Raw own-feature path plausible; exact labels/clock/IPv6 coverage need a sample. | Possible compact niche fallback; insufficient verified evidence to select now. |
| **CICIoT2023 / CIC IoT-DIAD2024** [S14–S15] | Scenario/attack labels and supplied feature tables require packet-level interval/host evidence; malicious scenario does not mean every packet is malicious. DIAD raw/CSV pairing and producer remain unresolved. | IoT2023 advertises105 devices,33 attacks in7 families; repeated testbed devices require grouping. DIAD separates AD flow and ID device tracks. | Large raw distributions/registration gates; no newly authenticated small corresponding pair obtained. | Own-schema regeneration removes native feature-formula dependence, **not label/provenance requirements**. Labelled IPv6 unverified. | Preserve earlier investigation; do not select based on CSV names or field presence. |

## Licensing and provenance

The [canonical IoT-23 v1 Zenodo record](https://zenodo.org/records/4743746) identifies version1.0.0, DOI10.5281/zenodo.4743746 and CC-BY-4.0. The [university dataset-root README](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md) separately carries CC-BY-2.0; the project page explicitly offers the IndividualScenarios distribution. The new scenario README permits use with attribution. We retain both notices and attribute **Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga, IoT-23, Stratosphere Laboratory, Czech Technical University**. This is publisher-authorized individual-file acquisition, not an unofficial mirror.

Our SHA-256 values pin the bytes received; no publisher-signed per-file SHA-256 was available and no archive-member byte equivalence is claimed. HTTP ETags/Last-Modified values are recorded as provenance, not cryptographic attestations. The existing acquirer reverified canonical metadata and university license notice, checked every cached artifact, and produced the new pinned manifest without redownloading raw data. See [lock](../../datasets/revised-iot23-raw-pilot.lock.json), [HTTP/source evidence](dataset-selection/sample-acquisition.json) and [recipe validation](dataset-selection/acquisition-validation.json).

The exploratory manifest used in the measured pilot is preserved, including its earlier inherited lock reference. The subsequently pinned acquisition manifest has different paths/metadata/lock digest. We explicitly compared their source digests, session/group identities and zero-offset/tolerance policies: all match. No measured artifact was edited to pretend it originated from the newer lock.

## Authentic small sample and actual results

New input: [CTU-IoT-Malware-Capture-3-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/), Muhstik. Downloaded the complete **2018-05-21_capture.pcap**, its original **bro/conn.log.labeled** and README, not the unpaired test.pcap or malware executable. The README records infection beginning May19; the filename's May21 is not a justified start timestamp. Exact packet/log anchors support zero offset near both ends and both classes; no extra tolerance was introduced.

| New artifact | Measured bytes | SHA-256 |
| --- | ---: | --- |
| Raw PCAP |57,919,772|c674dc0c8d584fa66e6f00c60df973c5fbacad551c850a76d75ec9952641d00b|
| Original labelled Zeek log |24,383,537|9851009bbca03e15089fa1a356dd4b5eee4a98161a51703626058a0b507f50d0|
| Scenario README |3,663|426f8ce8680c2593815f6d8bdc4f1f9cf183210a26d9459f135d4d100e91558f|

New complete source artifacts total **82,306,972 bytes (78.49MiB)**. Reused Hue PCAP is4,594,492 expanded bytes plus its original labels/README; it was not downloaded again. A clean download using the new lock transfers82,748,286 source-artifact bytes, because Hue is compressed at source. License metadata is additional small overhead. Both captures are classic-PCAP2.4, Ethernet DLT1, microsecond timestamps, snaplen65535. Full streaming reads completed.

| Actual measurement | Hue4-1, reused normal device | Muhstik3-1, newly acquired |
| --- | ---: | ---: |
| PCAP records |21,664|496,959|
| Decoded/aggregated TCP or UDP packets |16,921|489,567|
| Decoded IPv4 / IPv6 |16,921 /0|489,567 /0|
| Unsupported EtherType / transport exclusions |4,743 /0|5,658 /1,734|
| Rejected / late / reorder-drop / flow-drop / overflow |0 /0 /0 /0 /0|0 /0 /0 /0 /0|
| Matched packets |16,679 (98.57%)|482,902 (98.64%)|
| Unmatched packets |142|6,660|
| Source-incomplete / coverage-incomplete packets |94 /6|0 /5|
| Candidate windows |5,028|326,673|
| Accepted normal / malicious rows |4,886 /0|6,292 /314,372|
| Quarantined windows |142 (2.82%)|6,009 (1.84%)|

Packet matching denominators are decoded packets, not all frames. Row quarantine is measured against candidate windows, a different denominator. Hue quarantine:1 incomplete,1 source-incomplete,140 unmatched. Muhstik:3 incomplete,2 mixed-label,6,004 unmatched. Combined:331,701 windows,325,550 accepted,6,151 quarantined (1.85%). Intentional ARP/unsupported transport exclusions are not decoder failures or proof of collection loss. Unknown upstream loss remains unknown; both source_packet_loss and source_event_loss are null. No capture truncation, processing overflow or capture degradation was observed for these offline inputs.

Muhstik source annotations contain3,329 benign connections,5,962 Attack,8 C&C and145,597 PartOfAHorizontalPortScan connections;1,207 non-TCP/UDP connections are outside our profile. These are original connection counts, not generated feature-window counts. Matching uses the existing conservative single-packet point rule for missing duration only when original counters prove exactly one packet;72,967 such Muhstik intervals are recorded. Unknown multi-packet durations remain ambiguous.

## How labels reach the 28 features

There are **no new feature formulas in Python**. First, the preserved dataset builder consumes the C++ default ten features and packet-event sidecar, joins source labels and records decisions in disk-backed SQLite. Then the small [pilot bridge](../../tools/dataset/bridge_v2_pilot.py) replays the identical PCAP with `--features all` using the exact same executable. It requires identical packet sequence/timestamp/tuple/window membership, complete flags, all ten legacy values, configuration, coverage corrections and summary counters. Only then can an accepted audited label accompany the additional C++ values. TCP flag presence, fixed feature names/order, plan/schema IDs, finite values and source hashes are checked. The trusted ten-feature labelled CSV is independently cross-checked row by row. Any mismatch fails and removes partial output.

Joins use **session + canonical bidirectional tuple + exact nanosecond timestamp + source connection interval**, with no IP-only or filename-only attack labels. Whole windows are supervised only if all admitted packets have unique compatible known labels, no incomplete coverage and consistent counts. Unmatched, overlapping, conflicting, source-incomplete and mixed windows are quarantined, not guessed. Ninety accepted windows were also rechecked by the existing deterministic audit (30 per available session/class). That audit is a software consistency check, not an independent human validation of the publisher's labels.

Output contains six provenance/label columns followed by28 inputs; identifiers/session/device/capture/digest/label columns are **not model inputs**. One-second event-time windows,100ms allowed lateness,4096 flow/reorder slots, IP-byte lengths, milliseconds, canonical A/B direction and float32 serialization are unchanged. See [exact feature contract](SELECTIVE_FEATURE_IMPLEMENTATION.md). Native dataset feature units/windows are not imported or treated as equivalent.

All source bytes were fixed. Two full28 pilot replays produced identical dataset SHA-256:

`c697d1da0cb4398236827fcc35d8353b2c9d844a2b01e7547bf3e564976194e1`

The audited ten-feature dataset SHA-256 is `b7256d3c37cbcd28cf4a0e04f20983077897254ac5289fa16862eca52d23191a`; executable SHA-256 is `d752d5d468984cb1b9f42a61ead78bc1018ad3b6a9a9b12579d903318068a626`. Full aggregate evidence: [label quality](dataset-selection/pilot-label-quality.json), [v2 report](dataset-selection/pilot-v2-report.json). Raw packets, logs, SQLite audit and generated datasets remain outside Git.

The bridge is bounded to four sessions,256MiB total PCAP,64MiB labels,16MiB SQLite cache,60s per engine invocation and a1–300s bridge deadline; it streams rows/events. It is a **construction pilot adapter**, not an arbitrary feature-plan training pipeline. Source exports and SQLite use disk space (about1.2GiB for the retained exploratory audit and two full28 runs here); output disk space is not a hard quota. Outer timeout handles process stalls. A future complete builder should integrate a versioned feature whitelist directly after this pilot gate, without maintaining two formula implementations.

## What remains insufficient

- **Class and behavior diversity:**314,372/325,550 accepted rows (96.57%) are malicious and all malicious rows come from one Muhstik capture.292,846 malicious windows (93.15%) contain just one packet, versus232/4,886 Hue benign windows and3,236/6,292 Muhstik benign windows. This is an observed shortcut risk, not measured predictive quality. Duplicating/rebalancing these rows cannot establish independent generalization.
- **Groups:**two source captures are not a credible independent train/validation/test design. Preserve original physical-device identity where known; conservatively group unverified recurring Raspberry Pis. Keep rotations, overlapping time ranges, exact capture duplicates and v1/v2 derivatives together. Do not call the already consumed Hue recording a new untouched test. No splits are assigned here.
- **IPv6:**the C++ engine and selective features already have synthetic IPv4/IPv6 adapter coverage; the laptop TShark capture observed mostly IPv6. This pilot has zero decoded IPv6, so it does not demonstrate real labelled IPv6 compatibility or attack support. A labelled IPv6 recording is an explicit remaining acquisition gate.
- **Label scope:**source expert/rule labels are useful evidence, not proof that every behaviour is malicious or representative of current encrypted laptop traffic. No all-scenario-malicious shortcut, silent unknown-to-benign mapping or test-driven feature selection is permitted.
- **Compression:**nothing here establishes detection accuracy, model size or compression savings. Keep the28 catalogue as candidates. No model was trained, no test-set tuning occurred, and no new feature was added.

Next acquire only compact paired candidates with **new normal device/session diversity and different malicious behaviors**, auditing source instructions, group identities and class support before downloading. Use corrected CICIDS annotations as a broader fallback if IoT-23 cannot supply that support; stop on uncertain pairing instead of reverse engineering indefinitely. Freeze the grouped evaluation protocol only once sufficient support exists, and keep the model-compression objective separate from extraction plumbing.

## Reproduce the small pilot locally

Run from this branch on Linux, with CMake, C++20, Python3 and libpcap development files installed. No capture privileges, live interface or ML packages are needed. This downloads only the pinned small pair; existing verified files in the same acquisition directory are reused. Generated outputs must use new directories; failed/incomplete runs must not be renamed as successful results.

```bash
set -euo pipefail
cmake -S . -B build-pilot -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON -DSENTINEL_ENABLE_LEGACY_DATASET_TESTS=OFF
cmake --build build-pilot --parallel 2
timeout 90s ctest --test-dir build-pilot --output-on-failure
mkdir -p artifacts
DATA_ROOT="$PWD/artifacts/raw-pilot"
timeout 360s python3 tools/dataset/acquire.py --lock datasets/revised-iot23-raw-pilot.lock.json --output "$DATA_ROOT" --max-download-mib 96
RUN_DIR=$(mktemp -d "$PWD/artifacts/pilot-check-XXXXXX")
timeout 300s python3 tools/dataset/build.py --manifest "$DATA_ROOT/manifest.json" --engine "$PWD/build-pilot/sentinel" --output "$RUN_DIR/labels-v1" --session-timeout 120
timeout 240s python3 tools/dataset/bridge_v2_pilot.py --manifest "$DATA_ROOT/manifest.json" --legacy-run "$RUN_DIR/labels-v1" --engine "$PWD/build-pilot/sentinel" --output "$RUN_DIR/all28" --seconds 180
python3 - "$RUN_DIR/all28/report.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print('Normal/malicious rows:', r['accepted_classes'])
print('Dataset SHA-256:', r['dataset_sha256'])
print('Training readiness:', r['training_readiness'])
PY
printf 'Local outputs: %s\n' "$RUN_DIR"
```

A timeout or upstream changed byte/license pin is a failure, not permission to relax the checks. Executable hashes differ across builds; two stages require the same local executable. Dataset output should match for the same feature serialization and input bytes, and its hash is printed rather than silently assumed.

## Tests

Release and Debug ASan+UBSan builds with libpcap ON and OFF each passed **13/13 CTest cases** locally. New stdlib-only pilot suite:5 tests, all pass with PCAP ON;4 PCAP-dependent tests explicitly skip with PCAP OFF and the catalogue contract still runs. They test two-class label transfer, unknown-label quarantine, exact ten-to28 projection, repeat hashes, no overwrite, corrupt trusted dataset, changed packet membership, changed manifest, deadline/session bounds and cleanup. Existing decoder/selective/adapter/CLI regressions remain active. No archived model-fitting test was run. [Machine-readable local matrix](dataset-selection/test-matrix.json). CI adds this branch to the existing four-configuration workflow; remote results must be checked separately.

## Authoritative references

- **S1** [IoT-23 publisher methods, scenarios and labels](https://www.stratosphereips.org/datasets-iot23), Garcia, Parmisano and Erquiaga,2020. Expert rules applied to Zeek connection records;20 malicious and3 benign scenarios.
- **S2** [Canonical Zenodo release, DOI10.5281/zenodo.4743746](https://zenodo.org/records/4743746), version1.0.0, CC-BY-4.0.
- **S3** [University distribution and license](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md), [new Muhstik scenario](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/README.md).
- **S4** [University IoT-23 v2 README](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/README.html), work-in-progress/repair/splitting disclosures.
- **S5** [CICIDS2017 official description and PCAP inventory](https://www.unb.ca/cic/datasets/ids-2017.html), Sharafaldin, Lashkari and Ghorbani,2018 dataset paper.
- **S6** [Engelen, Rimmer and Joosen, Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study, WTMC2021](https://intrusion-detection.distrinet-research.be/WTMC2021/index.html), [corrected data/tools](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html). Reported reconstruction/relabeling affects over20% of original traces/records under their methodology; not a measured rate for our pilot.
- **S7** [Improved and extended CICIDS2017/CSE-CIC-IDS2018 labelling, CNS2022 research distribution](https://intrusion-detection.distrinet-research.be/CNS2022/index.html).
- **S8** [UNSW-NB15 official data, GT and events description](https://research.unsw.edu.au/projects/unsw-nb15-dataset), Moustafa and Slay,2015. Official linked SharePoint returned timeout here; this does not prove permanently unavailable data.
- **S9** [HIKARI-2021 official Zenodo1.4.0](https://zenodo.org/records/6463389), CC-BY-4.0; inspect actual file/version associations.
- **S10** [Ferriyan et al., Generating Network Intrusion Detection Dataset Based on Real and Encrypted Synthetic Attack Traffic, Applied Sciences11(17),7868,2021](https://www.mdpi.com/2076-3417/11/17/7868), section4.7 describes labelling. Native row counts/windows are not our one-second windows.
- **S11** [HIKARI author generation repository](https://github.com/andreysfc/generating-encrypted-network). [Actual inspected CSV header](dataset-selection/hikari-csv-header.txt), [HTTP range evidence](dataset-selection/hikari-range-check.json), [ground-truth ZIP directory](dataset-selection/hikari-zip-members.json). Only headers/ZIP directory inspected; no claim of complete raw-to-CSV equivalence.
- **S12** [CTU-13 official labels and raw-PCAP privacy limitation](https://www.stratosphereips.org/datasets-ctu13), Garcia et al., An empirical comparison of botnet detection methods,2014.
- **S13** [MQTT-IoT-IDS2020 authoritative university data record](https://pureportal.strath.ac.uk/en/datasets/mqtt-iot-ids2020-mqtt-internet-of-things-intrusion-detection-data/), Vaccari et al.; raw/three extraction levels, DOI10.21227/bhxy-ep04.
- **S14** [CICIoT2023 official dataset description](https://www.unb.ca/cic/datasets/iotdataset-2023.html).
- **S15** [CIC IoT-DIAD2024 official dataset description](https://www.unb.ca/cic/datasets/iot-diad-2024.html); see preserved [paired-native validation decision](DIAD_VALIDATION_DECISION.md) for exact blockers.
