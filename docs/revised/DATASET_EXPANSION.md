# Labelled raw-data expansion and readiness audit

28 November 2026 (Asia/Kolkata). Continuation of GitHub commit `fca0566a0ad7077f5a7b3623011844a0fc0a9c50`, on `revised/phase-2-dataset-selection`. The28-feature C++ catalogue, formulas and engine executable are unchanged. No model was trained. Earlier data, branches, reports, consumed tests and Git bundle are preserved.

## Result and decision

The verified own-schema collection now contains **344,852 labelled windows:21,841 normal and323,011 malicious**, from six original raw captures. The CSV is99,030,318 bytes and its SHA-256 is `b3e2dfa4ab49d74a8430290e5e83e28d6653e24045fb6074ff6ad4ba73dcab9f`. Two independent streaming collection audits produced identical CSV and report contents.

This adds19,302 accepted all28 rows to the previous two-capture pilot, using four already downloaded and previously documented recordings. It increases normal-device diversity from Hue alone to Hue and Somfy, plus normal connections in infected-device recordings. It adds Mirai and Torii C&C observations to the Muhstik-dominated pilot. **It does not establish sufficient attack diversity or independent training readiness.** None of the Mirai DDoS windows survives the unchanged coverage policy.

Two additional dated normal PCAPs were newly downloaded and inspected, but their advertised labelled logs contain **no label fields**. All21,409 generated windows from those sources remain outside supervised data. We did not convert a filename, experiment description or README “benign” assertion into invented per-connection labels. The new source investigation therefore did not yield fresh accepted independently labelled normal groups.

**Independent train/validation/untouched-test splits are blocked.** Source identities, historical consumption and the unverified Muhstik physical device prevent a new credible holdout. The split readiness artifact deliberately has `assignments: null`; no random row split or imaginary untouched test was created. This is a partial data expansion with concrete source blockers, not completion of the training-data acceptance gate.

## Original raw captures admitted to the collection

All six use original paired v1 labels. The university-authorized distribution and canonical attribution evidence remain as documented in [the preceding selection report](RAW_DATASET_SELECTION.md). The [expanded acquisition lock](../../datasets/revised-iot23-expanded.lock.json) pins223,086,033 source-artifact bytes for a clean reproduction; the current task reused all those bytes from cache. Canonical metadata, publisher notice, digests and classic-PCAP profile were rechecked through the existing acquirer. No old lock or raw file was overwritten.

| Recording | Normal windows | Malicious windows | Source evidence and current role |
| --- | ---: | ---: | --- |
| Hue4-1 |4,886|0|Original benign device; historically consumed test. Previous pilot retained. |
| Muhstik3-1 |6,292|314,372|Previous pilot retained; physical Raspberry Pi identity unverified. |
| Somfy7-1/Somfy-01 |1,167|0|Different normal device/workload; historically consumed validation. Newly regenerated all28 from cache. |
| Torii20-1 |3,632|23|Original RPi01 declaration; historically consumed validation. Newly regenerated all28. |
| Torii21-1 |4,108|21|Original RPi05 declaration; historically consumed test. Newly regenerated all28. |
| Mirai34-1 |1,756|8,595|Original RPi02 declaration; historical training/experiment data. Newly regenerated all28. |
| **Total** |**21,841**|**323,011**|Six distinct PCAP digests, not six independent environments. |

The four additional labelled captures produce63,117 candidate windows and19,302 accepted windows;43,815 remain quarantined. Including the prior pilot,394,818 candidates yield344,852 accepted and49,966 quarantined windows (12.66%). Do not combine these denominators with separately unlabelled candidate inspections. Source rejections, fragments, missed bytes, unknown durations, label conflicts and incomplete windows remain unchanged. In particular, Mirai has57,489 fragment rejections; no trusted prefix or repaired capture was substituted. Previously rejected truncated Echo and capture42 remain excluded; they were not downloaded or repaired again.

All values come from the same C++ executable, SHA-256 `d752d5d468984cb1b9f42a61ead78bc1018ad3b6a9a9b12579d903318068a626`. The existing [pilot bridge](../../tools/dataset/bridge_v2_pilot.py) verifies exact packet membership, timestamps, windows, legacy feature projection, source counters and trusted labels before carrying decisions to all28 outputs. Each batch is bounded to four sessions and fixed source byte/time limits. The new collection audit does not duplicate any feature formula or revise any label. See [additional quality](dataset-expansion/additional-label-quality.json), [all28 bridge evidence](dataset-expansion/additional-v2-report.json) and [complete collection audit](dataset-expansion/collection-audit.json).

## New normal recordings: acquired but quarantined

The official [IoT-23v2 root README](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/README.md) calls the release work in progress and explains that its eight benign files derive from the original three benign captures. We selected two complete dated Somfy captures rather than more same-attack malware packets. These are new to this workspace, not new physical devices or independent dataset environments. Their common device/capture family stays `somfy-gateway`, including the already consumed Somfy-01.

| Official source | PCAP bytes / SHA-256 | Decoded packets / generated windows | Label validation |
| --- | --- | ---: | --- |
| [Somfy7-2,3 July2019](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-7-2/) |33,104,424 / `2a32158374fce6635272ff8fc0ff39b88e1e759100a6384b9a2c8b14ad5dc7b6`|110,624 /14,077|Advertised `...-zeek-conn-log.labeled` lacks `label` and detailed-label columns.0 supervised rows. |
| [Somfy7-3,4 July2019](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-7-3/) |17,182,474 / `a31800a81b634bf834027ccd11c7d0e0f55d06abce3176c5238b703620d12860`|58,006 /7,332|Same missing-label defect.0 supervised rows. |

Complete PCAP/log/README downloads total **50,302,111 bytes (47.97MiB)**. Tiny directory/document/annotation inspections are additional overhead; an investigated1,008,889-byte Hide-and-Seek annotation file did not justify acquiring another predominantly scanning capture. No malware program was downloaded or executed.

Both new PCAPs are Ethernet classic-PCAP2.4 and read completely. Both produced only IPv4 TCP/UDP features. No packet rejection, late/flow/reorder drop, overflow or capture degradation was observed; intentional EtherType exclusions were9,014 and4,844 respectively.7-2 has two incomplete windows,7-3 has none. Their absence of supervision is a label defect, not a C++ decoder failure. Snapshot completeness is not label completeness. Unknown upstream collection loss remains unknown.

The source `#fields` headers have21 Zeek fields and no binary/detailed label. The existing importer rejects them with **`missing required original Zeek label fields`**. The v2 README's host address also differs from observed packet/log addresses, and the root describes repaired captures without a per-file repair manifest. Original files are retained byte-for-byte; no packet repair, guessed offset or inferred benign assignment was applied. v2-specific licensing/derivative provenance remains a source-specific prerequisite before admission; the canonical v1 license is not asserted as proof of every changed v2 annotation.

[Acquisition URLs, sizes and observed hashes](dataset-expansion/new-source-acquisition.json), [header/counter evidence](dataset-expansion/new-normal-inspection.json) and [candidate pins](../../datasets/revised-normal-candidates.json) preserve this finding. Raw PCAPs/logs and inspection exports remain outside Git. The candidate pins are **not** a supervised acquisition lock and do not imply training approval.

## Attack diversity actually retained

Accepted window details were traced through the audited SQLite event-to-original-connection evidence; source-line identities and original labels remain unchanged. A window with multiple original detailed labels would be reported as a combined category, not arbitrarily assigned one attack.

| Accepted original detail | Muhstik | Torii20/21 | Mirai | Total |
| --- | ---: | ---: | ---: | ---: |
| PartOfAHorizontalPortScan |290,334|0|146|290,480|
| C&C |4,268|0|8,449|12,717|
| C&C-Torii |0|44|0|44|
| Attack, unspecified by source |19,770|0|0|19,770|
| DDoS |0|0|0|**0**|

Three malware families are represented, but that is not three independent attack types. There are two named behavior groups (scanning and C&C, including Torii) plus the source's unspecified Attack category. No usable DDoS, brute-force, exploitation or malicious IPv6 coverage is established. Original Mirai annotations include14,394 DDoS connections; **none** becomes an accepted window after the existing coverage checks. The newly included malicious rows are therefore mostly C&C, rather than falsely counted DDoS. [Measured detailed-label counts](dataset-expansion/accepted-attack-details.json).

## IPv6 investigation

A positive finding: the original, already cached **Somfy-01** PCAP and original labelled log support **353 decoded IPv6 packets and159 accepted normal IPv6 windows**. All353 contributing IPv6 packets are in those accepted windows. This is authentic IPv6 normal-traffic label alignment with all28 features, beyond the earlier two-capture pilot's all-IPv4 result.

The current labelled collection contains:

| IP version | Normal windows | Malicious windows |
| --- | ---: | ---: |
| IPv4 |21,682|323,011|
| IPv6 |159|**0**|

This does not validate IPv6 attack detection. The new Somfy7-2/7-3 observations are decoded IPv4 only, and are unlabelled. Keep software IPv6 regression coverage separate from actual labelled IPv6 class support. [Measured IP-version evidence](dataset-expansion/ipv6-evidence.json).

Bounded public-source investigation found these limits:

- [IPv6-CyberBench, DOI10.5281/zenodo.19503446](https://zenodo.org/records/19503446) explicitly describes synthetic translated flow tables derived from IPv4 datasets, including generated IPv6 features. It is not native IPv6 raw-packet evidence and cannot supply our own28 packet calculations. No table was downloaded or used. This is a scope mismatch, not a claim that the authors presented it as native traffic.
- [Wireshark sample captures](https://wiki.wireshark.org/samplecaptures) include native IPv6 protocol examples but do not provide the required normal/malicious ground truth. They are software examples, not admitted training traffic.
- [CICIoT2022's official description](https://www.unb.ca/cic/datasets/iotdataset-2022.html) offers power, interactions, daily active/idle and attack recordings and is a useful broader normal-device lead. Its [official download](https://cicresearch.ca/IOTDataset/CIC_IOT_Dataset2022/) returned a registration form. No identity was fabricated or submitted; smallest paired binary-labelled files, license and native malicious IPv6 support remain unverified.
- Earlier CICIDS/UNSW/HIKARI candidates retain their [recorded access, pairing and size caveats](RAW_DATASET_SELECTION.md). Broad IPv6/IoT keyword matches are not proof of labelled TCP/UDP packets. No suitable native malicious IPv6 pair was verified in this pass; this is not an exhaustive claim that none exists.

[Source-investigation record](dataset-expansion/source-investigation.json).

## Class imbalance, exact patterns and shortcuts

The accepted data is **93.67% malicious**, down from96.57% in the preceding pilot, but still seriously imbalanced. Muhstik supplies314,372/323,011 malicious rows (97.33%). Raw dataset size is therefore a poor measure of useful attack diversity.

The [streaming audit](../../tools/dataset/audit_collection.py) compares the actual28 float32 input values, excluding all identifiers/labels. It normalizes signed zero and stores the full112-byte value vector as a SQLite key, avoiding hash-collision assumptions. It does not round features, fit preprocessing or remove examples.

| Actual pattern measurement | Count |
| --- | ---: |
| Accepted rows |344,852|
| Distinct exact28-value vectors |32,851|
| Duplicate rows beyond first occurrence of each vector |312,001 (90.47%)|
| Vectors shared between capture sessions |286|
| Vectors occurring with both labels |28|
| Rows in those conflicting vectors |300,982:2,394 normal and298,588 malicious|

Exact feature equality is **not** proof of duplicated packets. Single-packet flows commonly have identical counts, lengths and flags even with different peers/timestamps. All six source PCAP digests differ; that does not by itself rule out every shared packet or capture derivative. Source/capture/device grouping is still mandatory.

The largest conflicting pattern is a single60-byte IPv4 TCP SYN without ACK in canonical direction B, with all gaps/spread/bidirectionality zero. It appears197,309 times:1,029 normal and196,280 malicious, across four infected-device recordings. The original context distinguishes routine connection attempts from scanning; these28 window features cannot distinguish those identical observations. We did not erase normal examples, change labels or call conflicts publisher errors to improve a future score. [Detailed pattern investigation](dataset-expansion/pattern-investigation.json).

Other shortcut risks remain: IPv6 occurs only in the normal class; malware-family/device/workload are confounded; canonical A/B is endpoint ordering rather than ingress/egress role; and one-second singleton windows dominate scanning. No accuracy, feature sufficiency or model-compression claim follows from these audits. Keep the28 catalogue unchanged. Future supervised work must use grouped validation and investigate these limits before interpreting scores; do not tune the feature schema using consumed historical tests.

## Split preparation and training readiness

[Committed grouping policy](../../datasets/revised-expansion-groups.json) names every labelled session and records historical consumption. Hue and Somfy are distinct normal-device components. Somfy versions/rotations stay together. Because Muhstik's physical Pi identity may overlap any documented earlier Pi, the current full collection conservatively groups all Raspberry Pi sources into one component. This deliberately sacrifices potentially usable independence rather than inferring it from different IPs or capture names. The documented older RPi01/02/05 identities are preserved in provenance; the conservative union is an evaluation policy, not a rewritten hardware claim.

This gives three source/device components with normal observations, but **only one with malicious observations**. All three components include historically used experimental data; there is **no fresh independent test component with either class** under this union policy. Even separating the documented older Pis cannot make their consumed tests untouched again. New Somfy files remain the same device component and have no accepted labels.

The [machine-readable readiness report](dataset-expansion/split-readiness.json) is blocked and assigns no rows. No train/validation/test files are written. The complete `dataset.csv` is a **labelled construction collection**, not an approved training matrix. Metadata columns (row/session/device/capture/hash/label) remain outside the28-feature whitelist.

Before creating splits, obtain new independent normal devices/sessions and malicious recordings of different behaviors with documented hardware/session identity and original labels. Pin a genuinely untouched test cohort before any model selection, keeping rotations/derivatives and duplicate source captures together. Audit exact input-pattern overlap after the proposed assignment; if removing training duplicates is warranted, predeclare and apply the rule using training only without rewriting test labels/distributions. Common feature collisions alone are not a reason to merge every otherwise independent device. Freeze class-support requirements, selection rules and a test-use ledger before training.

**Training readiness: blocked.** Remaining gates are fresh independently labelled normal groups, usable new attack behaviors beyond scanning/C&C, fresh malicious holdout identity, sufficient grouped class support, and native malicious IPv6 evidence if IPv6 attack generalization is claimed. No random-row fallback, balancing by duplicated rows, synthetic IPv6 substitution or inherited untouched-test claim is permitted.

## Validation and reproducibility

Release and Debug ASan+UBSan with libpcap ON/OFF each passed **14/14 CTest cases**, with leak/error halting enabled for local sanitizer runs. New collection suite has five stdlib-only tests: exact-pattern conflicts/determinism, blocked split honesty, corrupted dataset digest, duplicate source/session/shared-device rejection, missing-label refusal and partial-output cleanup. Existing pilot/decoder/adapter/CLI/selective regressions remain enabled; archived estimator tests remain disabled. [Local matrix](dataset-expansion/test-matrix.json), [repeated-output evidence](dataset-expansion/verification.json).

The acquirer reuses pinned source files; the audit streams at most four batches,256MiB of labelled CSV,16 sessions and2million rows, with a1–300s deadline and16MiB SQLite cache. SQLite sorting is disk-backed. Disk output has no hard quota; allow at least2GiB for raw files, source exports and audit intermediates, and more if preserving repeated runs. The cloud still has no authorized live interface; all processing was offline. No C++ source or features changed, and no model-fitting module is imported by the new audit/test.

The first attempted `build.py --progress` command failed because that flag is not exposed by the CLI. It wrote no output. The existing Python `build(..., progress=True)` API was then used with a bounded session timeout and completed successfully; neither downloads nor completed batches were restarted. Source artifacts and successful checkpoints remain intact.

For a clean local reproduction of the **six admitted labelled sources**, run this block from the repository with CMake/C++20, Python3 and libpcap installed. It does not fetch the unlabelled normal candidates or require capture privileges:

```bash
set -euo pipefail
cmake -S . -B build-data -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON -DSENTINEL_ENABLE_LEGACY_DATASET_TESTS=OFF
cmake --build build-data --parallel 2
timeout 90s ctest --test-dir build-data --output-on-failure
mkdir -p artifacts
RAW="$PWD/artifacts/expanded-raw"
timeout 600s python3 tools/dataset/acquire.py --lock datasets/revised-iot23-expanded.lock.json --output "$RAW" --max-download-mib 224
RUN=$(mktemp -d "$PWD/artifacts/expanded-check-XXXXXX")
python3 - "$RAW/manifest.json" "$RUN" <<'PY'
import json, pathlib, sys
source=pathlib.Path(sys.argv[1]).resolve(); manifest=json.load(source.open())
for session in manifest['sessions']:
    for kind in ('pcap','labels','readme'):
        session[kind]['path']=str((source.parent/session[kind]['path']).resolve())
for name, sessions in [('pilot',manifest['sessions'][:2]),('additional',manifest['sessions'][2:])]:
    pathlib.Path(sys.argv[2],name+'.manifest.json').write_text(json.dumps({**manifest,'sessions':sessions},indent=2)+'\n')
PY
for BATCH in pilot additional; do
  timeout 480s python3 tools/dataset/build.py --manifest "$RUN/$BATCH.manifest.json" --engine "$PWD/build-data/sentinel" --output "$RUN/$BATCH-v1" --session-timeout 180
  timeout 240s python3 tools/dataset/bridge_v2_pilot.py --manifest "$RUN/$BATCH.manifest.json" --legacy-run "$RUN/$BATCH-v1" --engine "$PWD/build-data/sentinel" --output "$RUN/$BATCH-28" --seconds 180
done
timeout 240s python3 tools/dataset/audit_collection.py --run "$RUN/pilot-28" --manifest "$RUN/pilot.manifest.json" --run "$RUN/additional-28" --manifest "$RUN/additional.manifest.json" --policy datasets/revised-expansion-groups.json --output "$RUN/collection" --seconds 180
printf 'Results and blocked split report: %s/collection\n' "$RUN"
```

New builds have different executable hashes; both extraction stages must use the same local executable. Manifest/report hashes include acquisition paths/metadata and need not equal exploratory hashes; input bytes, feature serialization, row order and labels determine the CSV hash. A timeout, changed source digest/license or missing label is a failed gate; retain the evidence rather than relaxing validation.

The next task is to resolve the specific source-access/annotation gaps and obtain fresh independent cohorts, **not to train on the current collection**. CICIoT2022 access requires a legitimate operator registration; Somfy v2 needs corrected source annotations and repair/license provenance; native malicious IPv6 needs a verified downloadable paired source. Broader corrected CICIDS material remains an alternative if a bounded corresponding sample can be obtained.
