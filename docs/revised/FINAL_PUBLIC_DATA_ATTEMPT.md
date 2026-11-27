# Final focused public-data attempt

28 November 2026 (Asia/Kolkata). Continuation of `95828db2bea5bf5d895dc4337af0a02df0f74237`, on `revised/phase-2-dataset-selection`. Immediate scope: **IPv4 TCP/UDP, normal versus malicious**, using the unchanged28-feature C++ engine.

## Decision

The final attempt did **not** obtain a suitable, validated raw-PCAP/packet-label pair. Stop the public acquisition loop and use the finalized [laptop lab setup requirements](LAPTOP_LAB_SETUP.md) as the next practical route. No lab was configured or run, no feature was implemented and no model was trained.

This does **not** mean AIT data is unavailable. Its official files are reachable, and this attempt established a way to inspect individual ZIP members without a multi-gigabyte download. The remaining issues are capture format, suitable observation period/probe, source size and verified label alignment. We did not relax those requirements or download a large file merely to claim acquisition success.

Previous datasets, counts, quarantine rules, consumed tests, code, branches and Git bundle remain unchanged. Current data readiness is still blocked. This task adds access evidence and a concrete local setup specification, not more training rows.

## Exact attempt and results

No broad searches, alternative dataset surveys, unofficial mirrors, new IoT-23 downloads or registration submissions were made. The attempt was confined to the exact corrected CICIDS2017 endpoints and the smallest already identified AIT-LDSv2 archive, with bounded request sizes/timeouts.

### Corrected CICIDS2017

- `https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/` returned **HTTP503 Service Unavailable**.
- The official raw download at `https://cicresearch.ca/CICDataset/CIC-IDS-2017/` returned HTTP200 with the registration form, not a raw-file listing. Retained10,535 bytes; body SHA-256 matches the preceding access observation.
- No complete raw/annotation pair was obtained. No identity was invented, no form submitted and no messages sent. Existing correction-code/provenance findings were reused without re-investigating the dataset.

[Bounded response evidence](final-data-attempt/cic-access.json).

### AIT-LDSv2: a new bounded archive-member check

Used the official `russellmitchell.zip` from [Zenodo record5789064](https://zenodo.org/records/5789064), total **7,132,670,599 bytes**. HTTP206 responses honored exact byte ranges. Reading the65,557-byte tail,56-byte ZIP64 record and2,298,832-byte central directory transferred **2,364,445 bytes**, without fetching the archive body. Its14,911 members include13 original PCAP files under `gather/`.

Small complete metadata members were extracted and checked against their ZIP CRC32 and declared uncompressed size: `dataset.yaml` (97B), original attacker `attacks.log` (2,576B), and `processing/config/servers.yaml` (14,835B). Their observed SHA-256 values are retained in [member evidence](final-data-attempt/ait-member-probes.json). Raw extracted metadata stays outside Git. Range/member checks establish internal consistency, **not validation of the full archive's published MD5**.

Only bounded compressed prefixes were inspected for three candidate PCAPs; **none is a complete capture or training input**:

| Candidate ZIP member | Complete compressed / uncompressed size | Verified header/time finding | Why not admitted |
| --- | ---: | --- | --- |
| `gather/webserver/logs/suricata/log.pcap.1643023053` |168,108,641 /188,613,595B|Classic-PCAP2.4, Ethernet link type1; first packet2022-01-24 **11:17:33.614194 UTC**.|The original main web-exploit/reverse-shell activity is around03:01–04:38 UTC. This smaller rotation is not a verified normal-plus-malicious pair. The original log also has `dnsteal_stop` at13:50 UTC, so a later start does not prove everything is benign. |
| `gather/attacker_0/logs/ait.aecid.attacker.wpdiscuz/traffic.pcap` |188,454,585 /324,142,517B|Classic-PCAP header reports **link type113, Linux cooked/SLL**; first packet2022-01-20 13:47:50 UTC.|Today's normalizer/decoder supports Ethernet link type1; SLL packets are rejected as unsupported link. No fake Ethernet conversion, new link decoder or capture-profile change was introduced. |
| `gather/intranet_server/logs/suricata/log.pcap.1642684613` |291,883,232 /343,232,723B|Ethernet link type1; first packet2022-01-20 13:16:53 UTC.|More relevant victim-side observation, but exceeds the previous256MiB pilot-pair target and still needs exact per-packet label/observation-point correspondence. The current attempt did not escalate into a new multi-source labelling implementation. |

The other PCAP members are larger than the smallest rotation; [exact member sizes/provenance](final-data-attempt/ait-pcap-members.json). No complete PCAP was downloaded, no source bytes transformed and no prefix was passed off as a valid dataset. [Additional header probes](final-data-attempt/ait-additional-pcap-probes.json).

The ZIP's labelled files are host/DNS/application-log annotations, not a direct `labels/...traffic.pcap` packet-label companion. The previous inspection already established that the separate AIT-NDS flow labeller uses Tstat/time/role/port heuristics. That derivative can help a future annotation audit but cannot be substituted for our own28 features or taken as automatic ground truth for every packet in these captures. No missing label became normal merely because its timestamp was outside a listed attack step.

## Why stop here

Public data remains a possible later path, particularly a deliberately approved AIT victim-probe/annotation audit or corrected CIC access once available. It is not a validated ready-to-train pair now. Continuing would require source-specific compatibility/label engineering or a larger acquisition, rather than one final focused check. This report does not claim that such work is impossible.

The practical recommendation is to collect a **small controlled IPv4 lab corpus with independently recorded operation/server evidence**, first validating one short pilot. The lab specification fixes required hardware/software, guest resources, addresses, isolation, capture limits, label records, cohort boundaries and stop conditions. There is no need to add behavioral features or train a model before that ground-truth gate.

## Next action

Run the **read-only Omarchy preflight** in [LAPTOP_LAB_SETUP.md](LAPTOP_LAB_SETUP.md). If the laptop meets the requirements, the next authorized implementation task should be: create the isolated three-VM lab and minimal capture/ground-truth helpers, then record and audit a five-minute pilot using the existing28 features. The current task finalizes requirements only; it does not install packages, change networking or start attack traffic.

A successful pilot must show both normal and malicious operation labels tied to actual packets, both directions, complete headers, reconciled counters and explicit quarantine. Only then collect the four planned campaigns. Until sufficient grouped support exists, independent training/validation/test readiness remains blocked. An IPv4 lab baseline is a limited controlled experiment, not evidence of real-world or IPv6 intrusion detection.

[Machine-readable decision](final-data-attempt/decision.json). Existing regression validation for this documentation/metadata-only change is recorded in [validation](final-data-attempt/validation.json). No new performance or accuracy results are asserted.
