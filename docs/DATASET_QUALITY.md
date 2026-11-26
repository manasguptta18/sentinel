# IoT-23 pilot quality and feasibility

This is the preserved initial checkpoint. The [later real-data experiment](ML_FEASIBILITY.md) resolves the authorized distribution path, corrects singleton matching and reports actual held-out results. Counts and blocked status below describe the earlier implementation.

The pilot contains four complete paired captures and original labelled Zeek logs. Unique acquired artifacts total 12,945,882 bytes including compressed/raw PCAP, labels and scenario notes. Raw captures, logs, generated feature data and SQLite evidence are retained outside Git. Source URLs, byte counts, downloaded and expanded SHA-256 pins are in [the acquisition lock](../datasets/iot23-pilot.lock.json).

## Provenance and licensing

The canonical Zenodo version 1.0.0 record declares CC-BY-4.0. Identity, version, DOI and license are checked against pinned canonical metadata during acquisition. The individual mirror READMEs retain an older notice requesting Stratosphere authorization. The full archive's member checksums are unavailable, so local pins provide reproducible mirror content integrity and do not independently prove member equivalence to that archive. This discrepancy is retained as a provenance limitation. Raw data is not redistributed here. [Canonical release](https://zenodo.org/records/4743746) [Publisher documentation](https://www.stratosphereips.org/datasets-iot23)

All four inputs are Ethernet classic PCAP 2.4. The C++ reader validates every original record envelope, timestamp fraction and header before extraction. All 4 expanded capture hashes are distinct. Zero clock offset and zero label tolerance were used. Exact packet/Zeek connection-start anchors near the beginning and end of each represented class are recorded in the quality JSON. These use original epoch timestamps, independently of log processing dates and README timezone text.

## Measured construction results

| Session | Capture records | Intentional exclusions | Usable packet-label match rate | Accepted windows | Benign | Malicious |
| --- | --- | --- | --- | --- | --- | --- |
| CTU-Honeypot-Capture-4-1 | 21664 | 4743 | 98.60% | 4885 | 4885 | 0 |
| CTU-IoT-Malware-Capture-20-1 | 50156 | 8949 | 9.52% | 2159 | 2144 | 15 |
| CTU-IoT-Malware-Capture-21-1 | 50277 | 9214 | 9.86% | 2617 | 2602 | 15 |
| CTU-IoT-Malware-Capture-8-1 | 23623 | 6946 | 55.57% | 7717 | 1549 | 6168 |

Accepted windows total **17,378**, comprising **11,180 benign** and **6,198 malicious**. The C++ engine emitted 61,883 candidate windows. The remaining 44,505 (71.92%) are quarantined. C++ reported no parser rejection, late arrival or flow/reorder loss for these inputs. Unknown upstream capture loss remains unknown.

The pipeline rechecked original label evidence for 180 accepted windows using a deterministic SHA-ordered sample of up to 30 windows per class per session. Every reviewed packet retained a unique compatible source UID and line. This audits transfer consistency and does not independently establish that a malware action succeeded.

### Causes of exclusion

Most Torii traffic belongs to a few long Zeek connections with nonzero missed_bytes. Those source records are incomplete and account for 35,184 and 35,154 quarantined packet observations in sessions 20 and 21, respectively. Each session retains only 15 eligible malicious windows after this check.

Hakai and some DNS traffic have missing durations or overlapping candidate intervals. Missing-duration intervals remain conservatively unbounded, which can also create overlaps with later reused tuples. Those observations stay ambiguous. Benign capture unmatched observations include packets outside the original connection intervals. Tolerances were not widened to improve match rates, and no additional features were proposed.

Original labels and detailed C&C/C&C-Torii categories, source row hashes, unresolved observations, timing anchors, per-session rates and quarantine reasons are retained in the [machine-readable quality report](reports/iot23-pilot-quality.json) and the external SQLite audit store.

## Grouped evaluation outcome

The Philips Hue capture is one device group. All infected Raspberry Pi scenarios are conservatively connected because session 8 lacks verified hardware identity. The RPi-01 and RPi-05 notes for sessions 20 and 21 are preserved, and network addresses or malware names are not taken as proof of independent devices.

The resulting independent class support is **two groups for benign and one for malicious**. Three groups per class are necessary to populate disjoint training, validation and test partitions. The configurable default also requires 20 accepted windows per class per partition. The [split report](reports/iot23-pilot-splits.json) and [feasibility outcome](reports/iot23-pilot-feasibility.json) therefore record **blocked**. Valid three-way assignments and real classification metrics are unavailable.

Dummy, Logistic Regression, Decision Tree and Random Forest implementations support Eco's four features and Precision's ten features. Their execution and metric contracts are exercised with explicitly synthetic software tests. Those tests provide no evidence of real detection capability. The real-data checkpoint remains closed pending sufficient independent and usable support.

## Reproducibility

The final labelled CSV SHA-256 is a6589ff053362197933607d59beb7a3be0e245c909f5f8f4b159390fd224b204. Reprocessing the cached pilot after source-completeness checks produced identical dataset bytes. Synthetic end-to-end regressions also compare feature, packet, diagnostic, labelled CSV and quality outputs across repeated builds. Only C++ produces feature values and assigns packet windows.

The [README](../README.md) provides bounded acquisition, processing, grouping and feasibility commands. The committed reports contain the actual observed result, including the blocked evaluation state.
