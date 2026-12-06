> Historical checkpoint: the one-second source-history guard was subsequently found insufficient. Counts below are preserved evidence, not a recertified training cohort. See [the decisive context audit](../decisive/REPORT.md) and source-admission-v2. Reproduce the historical sampler at commit65e9557.

# Three-phase checkpoint

Phase 1 does not meet the frozen training-readiness gate. Phase 2 fitting and Phase 3 model optimization/export remain pending. There are no new detection scores, trained weights or test-performance results.

## Completed work

The local engine checkout was clean and matched the published 14bd3b9 tree. Existing packet samples, prior cohort witnesses, the UNSW model, dashboard and prior results were retained. A protocol was committed before fitting or reserved-test performance access. Tuesday is the proposed training source, Wednesday validation and Thursday the reserved evaluation source. Metadata/class-support inspection during preparation does not evaluate a classifier.

New bounded range acquisition read 139,313,861 response-body bytes across 71 requests from the existing pinned bencorn mirror. Wednesday and Thursday table members were individually inflated and CRC-verified. Three 16 MiB packet ranges scout Tuesday SSH, Wednesday DoS and Thursday web activity. Successful chunks and raw data remain in /workspace/work/cic-cohort. The earlier Tuesday table and 125 pilot observations were reused. The acquisition script, source ranges and table-member receipts are retained.

Packet candidates require an interior initial SYN, complete first-FIN segment, unique directed tuple/minute annotation match and acceptance by the existing sentinel-cic engine. The collector converts only candidate source records into a temporary classic-PCAP envelope. Every feature value comes from the native executable. The adapter compares all nine binary64 values against the source base measurements before admitting the annotation. Invalid identities, empty rows, unknown labels, ambiguous joins and mismatches have explicit exclusions.

A source-time issue was resolved by checking both interpretations of the source's 12-hour timestamp against actual packet time. This changes annotation matching, without changing model inputs or searching by feature similarity. The Thursday member has 288,602 entirely empty worksheet rows. They are counted and excluded.

## Verified cohort

| Proposed partition | Normal | Malicious | Families |
|---|---:|---:|---|
| Tuesday training |265|30|FTP-Patator10, SSH-Patator20|
| Wednesday validation |8|0|No malicious observations admitted|
| Thursday reserved evaluation |3|20|Web Attack Brute Force20|
| Total |276|50|Three malicious families|

The total326 includes the prior125 observations and201 newly admitted segments. There are326 distinct exact nine-feature vectors,zero duplicate extra vectors,zero conflicting binary-label vector groups and zero equal-vector groups spanning these proposed partitions. These counts describe this small admitted cohort. They do not resolve the broader dataset's recurrence, annotation or testbed biases.

The new ranges yielded613 eligible candidates. There were250 ambiguous/unmatched annotation joins and162 unresolved feature/membership mismatches. The remaining201 were admitted. Native output and counts were checked per candidate. Open, malformed, unsupported and range-edge source records remain in the source diagnostics. The acquisition scout filename wednesday-slowloris describes its initial schedule target. Actual disputed annotations include DoS Hulk. That filename is never a model input or an attack label.

Ten additional rows show a fully reconciled difference between declared IP payload and extra captured bytes beyond the IP datagram. Adding those bytes outside IP to each packet reproduces all nine CSV-derived values exactly. The admitted dataset keeps the engine's clean IP-declared transport payload measurements and records this source-accounting difference. Eight such rows are Wednesday benign traffic and two are Thursday benign traffic. No global subtraction or unverified correction was applied to other rows.

## Unresolved blocker

The Wednesday DoS witness is inconsistent with the tested source segmentation. For example, annotation row177188 says85.402848 seconds and10 packets, while the complete observed first-FIN segment and native engine give0.002633 seconds and9 packets. The maximum payload differs as well,11584 versus5803 bytes. This is substantially larger than decimal serialization error or Ethernet padding. A unique tuple and minute cannot settle whether this is another connection within that minute, a capture/export difference, or a different producer boundary. The disputed rows remain quarantined. Repairing them through feature scaling or relabelling would fabricate compatibility.

Consequently the intended validation partition has no admitted malicious support. Training has30 malicious observations against the frozen minimum500, and the reserved partition has only3 normal observations against100. The gates remain unchanged. These failures prevent technically valid automatic progression to fitting and optimization. No final-test predictions have been computed.

The next required evidence is broader complete packet context around at least one disputed Wednesday annotation, including its entire possible120-second producer interval and tuple reuse. The annotation producer and observation point must be resolved before that episode can supply validation labels. Additional verified training episodes and benign reserved observations are also needed. Arbitrary row splitting, treating mirrors as independent recordings, or selecting a favourable threshold cannot fix these problems.

## Reproduction and checks

Run the committed build.py with --cache /workspace/work/cic-cohort and --binary build-cic-release/sentinel-cic from the repository root. The source cache also requires the preserved Tuesday table at /workspace/work/hf-cic-parity/Tuesday-labels.csv. Range metadata pins source revision811c007f08d693a8a8b4226c197c138391806ce6. Raw captures and full tables stay outside Git. The preserved source receipts support a resumable continuation.

The existing pilot replay still matches125 segment identities and1125 values. The Release CTest suite passed16/16 after the cohort work. Six new audit tests cover class-support failure, conflicting vectors, cross-day equality, repeated source packets, invalid features and inconsistent labels. No C++ code changed in this checkpoint; the prior sanitizer evidence is preserved, not claimed as a new sanitizer run. The expanded cohort contains only native-engine measurements, with independent annotation comparisons and recorded exclusions. Frozen protocol and preparation-audit commits are published as separate milestones. Model metrics and native-model optimization benchmarks are unavailable because the readiness gate failed.

```bash
# From the repository root; use the preserved source cache, not a new download.
python3 docs/research/cicids-live/cohort/build.py \
  --cache /workspace/work/cic-cohort \
  --pilot-cache /workspace/work/hf-cic-parity \
  --binary build-cic-release/sentinel-cic
python3 docs/research/cicids-live/cohort/audit.py --cache /workspace/work/cic-cohort
python3 -m unittest discover -s docs/research/cicids-live/cohort -p 'test_*.py' -v
python3 tests/cic_pilot.py build-cic-release/sentinel-cic \
  /workspace/work/hf-cic-parity/verified-125-segments.pcap
ctest --test-dir build-cic-release --output-on-failure
```

`acquire.py --cache PATH` can resume the pinned acquisition with strict HTTP ranges and a 256 MiB response-body ledger limit. Existing table members are SHA-checked before reuse; cached ranges are verified by the preserved range helper. It imports the committed prior pilot helpers and ZIP directory. It does not fetch the reused Tuesday table or earlier pilot packets. Download receipts and full-table CRCs establish byte provenance, not that every original annotation is correct or that independent collection from another testbed occurred. Different days still share lab devices and scenarios. A day-group split tests temporal separation, not unseen-device deployment generalization. This small, deliberately selected cohort cannot estimate natural attack prevalence.
