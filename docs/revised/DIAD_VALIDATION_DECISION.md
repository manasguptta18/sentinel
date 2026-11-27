# DIAD compatibility gate and practical implementation decision

Implementation follow-up,28 November2026: [the28-feature engine is implemented](SELECTIVE_FEATURE_IMPLEMENTATION.md); [actual validation and measurements](SELECTIVE_FEATURE_RESULTS.md). The dated design/decision below is preserved as historical context. Native DIAD compatibility and training-data adequacy remain unverified.

27 November2026. Continues the tree published at `9b5e1204d343369fb0d99aa5b7b43cc85d9658a5`. This document updates, rather than replaces, the [earlier comparison](DATASET_FEATURE_COMPARISON.md). No model was trained and no production feature calculation was added.

## Decision

**Keep CIC IoT-DIAD2024 AD flow as the preferred dataset to investigate, but do not adopt its native CSV for the live C++ model pipeline yet.** The public evidence does not establish the original generating revision/configuration or a small corresponding PCAP/labelled-CSV pair. Native feature compatibility is therefore **unverified**, not disproved. A dataset can be useful for a CSV-only study while failing our current capture-to-model reproducibility gate.

**Feature implementation can begin for our own clearly versioned, selective C++ contract.** Finalize an initial practical catalogue of **28 features**, drawn from the earlier48 candidates; keep20 deferred. This is an engineering scope decision, not a claim that28 maximizes accuracy. A particular future model uses only its requested subset. The existing ten-feature default remains unchanged. Implementing28 inputs is not a prerequisite for training a smaller model, and no training begins now.

Use reliably labelled raw captures to generate consistent own-schema features if DIAD's pair/extractor cannot be obtained. We demonstrated that route on two **cached** IoT-23 captures with the unchanged engine, preserving its strict label quarantine. That demonstration is not a recommendation to train on the tiny smoke sample or reuse its historically consumed test groups. The earlier negative IoT-23 generalization result remains valid and unchanged.

## Acquisition and the bounded stopping point

The [machine-readable access record](diad-validation/access-evidence.json) records URLs, HTTP statuses, retained byte counts and hashes. Retrieved official documentation:

- [DIAD publisher page](https://www.unb.ca/cic/datasets/iot-diad-2024.html), HTTP200: confirms CICFlowMeter for the AD flow track, its84-column table including Label, and a README.txt within each distribution directory.
- [CIC dataset FAQ](https://www.unb.ca/cic/datasets/), HTTP200: provides citation-based reuse/mirroring permission generally, and says CIC does not have file-level CSV/PCAP mapping information generally. This does not prove that every individual dataset lacks such mapping. It does mean we cannot assume a filename establishes correspondence.
- The publisher's [DIAD download link](https://cicresearch.ca/IOTDataset/CIC-IoT-IDAD-Dataset-2024/) returns HTTP200 with a **registration form**, not a file index. It requests first/last name, email, institution, role and country. No form was submitted, no identity was invented and no gated endpoint was accessed. An official paired sample was **not obtained**.
- The original [IEEE paper](https://doi.org/10.1109/JIOT.2024.3522863) remains referenced; the accessible fetch returned HTTP418. No inaccessible methodology is presented as reviewed.
- The [CICFlowMeter author project](https://github.com/UNBCIC/CICFlowMeter/tree/acaf8bea8611fb4b996b4d33964dfd9155d9efdf) is available. Reused the five already cached Java source files from that pinned revision, with hashes in the earlier [source manifest](dataset-comparison/sources.json); additionally retrieved its ReadMe.txt and LICENSE.txt. This is original **project reference code**, not evidence that this revision generated DIAD's release. No Java program/native library was installed or executed.

The reference README also illustrates why descriptions are insufficient: its Flow Byte/s and Flow Packets/s prose is swapped relative to the arithmetic in BasicFlow. It describes configurable expiry and first-packet direction, not the actual DIAD command line. The cached reader has different IPv4/IPv6 time units and incomplete IPv6 flag/window handling. These remain reference-source risks, not experimentally confirmed defects in DIAD's published rows.

Official page/paper/project and targeted paired-sample/source searches did not locate an authenticated native writer/configuration and small matching pair. Searches of third-party ML uses were not accepted as provenance. We stopped there rather than reverse-engineering cryptic fields, guessing raw mappings, trying arbitrary release versions or acquiring a large archive.

To reopen the DIAD gate, obtain through its official registration/distribution: one complete compact benign and malicious capture, associated labelled flow CSV/README, the producing binary/source commit and configuration (including packet reader/dependency versions, enabled IPv6 mode, idle/active/FIN expiry, direction, timestamp precision, cleanup and label rules), and a documented PCAP↔CSV/session mapping. Check access terms and hashes. Merely obtaining a CSV or downloading a PCAP prefix will not satisfy the gate; a prefix can cut flow membership and invalidate parity.

## Exact feature verification status

| Question | Result |
| --- | --- |
| Official non-label flow columns |83, of which6 are identifiers/ports/absolute time to exclude, leaving77 potential predictors |
| Published feature values compared with their generating recorded packets |**Not performed: paired native artifacts unavailable** |
| Native DIAD feature columns empirically certified |**0 of77 candidate predictors**; not a finding that77 are impossible |
| Static primitive match in current C++ |1: protocol6/17, not a complete native-vector validation |
| Existing own-schema features independently checked on synthetic packets |10 of10, across six IPv4/IPv6 cases |
| Own-schema real-data regeneration |8,541 accepted windows; two runs byte-identical; all rows equal to the corresponding preserved historical dataset subset |
| Newly proposed28-feature contract implemented/tested |No; only its existing ten are implemented.18 additions await implementation and independent tests. |

The former catalogue's D/C classifications count available ingredients and bounded algorithms. They do **not** certify native features. Different whole-flow/1s membership, first-packet/lexical direction, payload/IP byte accounting, microsecond/millisecond units, sample/population variance and missing-value policy prevent automatic compatibility. Matching one equation does not resolve those differences.

If authentic DIAD artifacts become available later, compare every selected field on exactly the same packets/flow boundaries before counting it compatible. Require exact integer equality, a declared float conversion/tolerance, singleton/zero/one-sided cases and both IP versions. Keep any mismatch unresolved rather than patching the live side to guessed values.

## IPv4 and IPv6 evidence

[The reproducible probe](../../tools/inspection/verify_ip_contract.py) builds synthetic Ethernet classic PCAPs and invokes the existing C++ executable; it does not implement training features in Python. Expected values are independent software-test oracles. It checks the existing ten-feature contract on IPv4 UDP, IPv4 TCP, IPv6 UDP, IPv6 TCP, IPv6 UDP with a destination extension and IPv6 TCP with that extension. Every case contains six packets, a complete interior3-packet window, unequal payload sizes and reverse-direction packets. Two executions per case must have identical feature/diagnostic bytes. All **six cases passed**. [Actual expected vectors and export hashes](diad-validation/ip-contract-results.json).

The IPv4/IPv6 outputs intentionally have different IP-byte totals because the IP headers differ. Example TCP interior means are50 bytes (IPv4),70 (IPv6),78 (IPv6 plus8-byte extension), with identical packet counts,200ms span,100ms mean gap and1/3 minor-direction fraction. Treating those lengths as equivalent payload features would be wrong.

This validates the existing parser/aggregator profile on those fixtures. It does not validate new TCP flag exports, every extension combination, IPv6 jumbograms, fragmented traffic or real NIC/offload behavior. Existing malformed/fragment/late/resource tests remain part of the full suite. Both cached real captures used here contain **only IPv4 among decoded packets**; there is no new labelled-real-IPv6 result. DIAD IPv4 and IPv6 native-row parity are both unverified. The user-reported IPv6-heavy laptop observation remains field availability evidence only.

## Fallback regeneration using cached labelled raw captures

[IoT-23's publisher](https://www.stratosphereips.org/datasets-iot23) supplies raw traffic and original labelled Zeek logs. Its [university distribution README](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md) supplies a CC-BY2.0 notice; the preserved canonical record declares CC-BY4.0. These differences and older per-scenario notices remain documented in [historical provenance](../ML_FEASIBILITY.md). No new capture download was needed. Attribution: Garcia, Parmisano and Erquiaga, *IoT-23*,1.0.0 (2020), DOI10.5281/zenodo.4743746.

Reused complete captures Hue4-1 and Torii20-1, about8.65MB of expanded PCAP plus0.48MB of original label logs. Each input was checked against existing SHA-256 pins. Used the existing C++ exporter and packet-level interval matcher; zero time offset/tolerance, source missed_bytes rejection, unique tuple/session/time evidence and window completeness rules remain unchanged. No labels were inferred from capture filename and no quarantine rule was relaxed.

| Session | PCAP records | Decoded TCP/UDP | Accepted benign | Accepted malicious | Accepted/candidate windows |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hue4-1 |21,664|16,921|4,886|0|4,886/5,028|
| Torii20-1 |50,156|41,207|3,632|23|3,655/20,946|
| Total |71,820|58,128|8,518|23|8,541/25,974|

The remaining17,433 candidate windows are quarantined; Torii has17,288 source-incomplete windows. Source-incomplete evidence was not made acceptable to increase rows. Intentional ARP/unsupported exclusions and unknown upstream loss remain explicit. See [actual reconciliation, source pins, class counts, label-match rates and export digests](diad-validation/regeneration-results.json).

Two bounded runs produced identical labelled CSV SHA-256 `6ba20a4c5d639ee0c56a4d1e0918c41f4514070dbff22abb7ab2f4995df9eb40`. Every accepted row also equals the same-session subset of the previously preserved real-data dataset. This is a **regeneration/reproducibility proof**, not comparison to native DIAD values.23 malicious windows and two devices are insufficient evidence for a new independent model evaluation. These historical groups remain consumed and cannot become a new untouched test. No raw captures, packet rows or original label rows are committed by this task; only aggregate evidence/hashes are published.

## Alternatives decision

CICIoT2023 native CSV remains unsuitable for direct parity because of label-dependent packet grouping and the unverified released writer. Its raw PCAP could support a new C++ schema only after sufficiently granular labels are verified; lab scenario labels alone are insufficient. NF-ToN-IoT-v2 still lacks authenticated nProbe settings/native packet-row correspondence and includes DPI/retransmission/application fields, so changing to it would not resolve the current problem. N-BaIoT's native115 stateful schema lacks verified raw/extractor parity and remains the weakest fit. We did not spend further effort reconstructing any of those undocumented contracts.

The simplest viable route is **shared own-schema extraction from trusted raw PCAP and independently reliable labels**. The cached IoT-23 smoke run proves that the implementation route works; it does not select IoT-23 as sufficient training data or erase its earlier generalization failure. DIAD stays preferred only if its evidence gate can be met without disproportionate effort. Otherwise choose a source on label/provenance/group quality rather than published feature count or advertised accuracy.

## Final practical feature catalogue:28, not48

The [48-row decision ledger](diad-validation/feature-decisions.csv) preserves each earlier candidate's formula, unit and stable ID and records retain/defer reasons. The [28-feature design manifest](diad-validation/feature-plan-design.json) fixes the initial engineering scope; it is not a trained-model manifest or an option accepted by today's CLI.

| Retained group | Features | Count | New implementation needed |
| --- | --- | ---: | --- |
| Existing contract | protocol, packets, ip_bytes, min_ip_bytes, max_ip_bytes, mean_ip_bytes, span_ms, mean_gap_ms, minor_direction_fraction, is_bidirectional |10|None; retain behavior/order |
| IP version | ip_version |1|Expose validated metadata as an optional output |
| Directional totals | packets_a, packets_b, ip_bytes_a, ip_bytes_b |4|Counts reuse existing direction state; bytes require bounded counters |
| Overall size dispersion | ip_bytes_stddev |1|Population moments of validated IP length |
| Overall gap statistics | gap_stddev_ms, gap_min_ms, gap_max_ms |3|Population moments/extrema of adjacent event-sorted per-window gaps |
| TCP flags | syn_count, ack_count, fin_count, rst_count, psh_count, urg_count, ece_count, cwr_count, syn_without_ack_count |9|Retain validated TCP flags; selected-bit counters;0 on UDP |

The proposed additions use the identical1s epoch-aligned half-open windows,100ms lateness, lexical A/B endpoints, accepted packet set and float32 conversion as the current contract. Dispersion is population variance (M2/N or M2/gap_count), zero when insufficient observations; equal timestamps produce zero gaps. Flags count **packets with a bit**, not disjoint categories (SYN+ACK increments both). SYN-without-ACK requires both predicates. Counters use checked integer arithmetic; nonfinite moments and unsupported packets retain explicit quality failure behavior. No cross-window or class-dependent histories.

Deferred20: four directional length moments, eight directional gap statistics, three TTL/hop-limit statistics, three raw TCP-window statistics and two transport-payload statistics. Directional distributions add state and redundant outputs; TTL/window are endpoint/path fingerprints needing independent benefit; payload adds another byte-layer/extension policy. Deferring does not mean expensive in every implementation or intrinsically useless. No consumed-test metric was used to choose28. Protocol/IP version/flags can also encode shortcuts; later independent validation may remove them.

The maximum initial **available** catalogue is28; a model may require4,10 or another validated subset. There is no evidence that28 is the optimum detection set. Compression must compare the same frozen input matrix before/after shrinking the model; feature selection and its extraction savings are separate measurements.

## Selective C++ design

Detailed interface, dependency/state layout and acceptance gates are in [SELECTIVE_FEATURE_ENGINE.md](SELECTIVE_FEATURE_ENGINE.md). In brief: load one ordered feature list, validate it before capture, build a dependency plan once, allocate only needed bounded statistic blocks, update only requested statistics/dependencies, and emit the exact requested order. Keep parsing, flow membership and quality counters active regardless of model features. Do not compute48 values and discard most of them. No runtime model cascade, plugin framework or new networking infrastructure is needed.

Current executables still calculate the original ten. The design does not claim selection already works.18 new outputs plus selective execution need implementation, tests and same-laptop overhead measurements before use. File-size reduction alone does not establish reduced RSS/CPU, and selecting fewer inputs can lower extraction cost independently of model compression.

## Validation and reproducible commands

The cached CMake/CTest package was found by absolute path despite not being on PATH; the previous report's failed PATH-based attempt is preserved. On this task, all four existing Release/ASan+UBSan × libpcap ON/OFF CTest configurations passed10/10. The new independent probe passed six cases using both Release and sanitizer libpcap-enabled executables. The PCAP-disabled configurations correctly cannot run offline PCAP input; their tests verify the disabled path. Archived ML tests were excluded. [Validation record](diad-validation/validation.json).

From a normal laptop checkout with CMake, a C++20 compiler, Python3 and libpcap development headers:

```bash
set -euo pipefail
cmake -S . -B build-validation -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON -DSENTINEL_ENABLE_LEGACY_DATASET_TESTS=OFF
cmake --build build-validation --parallel 2
timeout 90s ctest --test-dir build-validation --output-on-failure
mkdir -p artifacts
RUN_DIR=$(mktemp -d artifacts/diad-check-XXXXXX)
timeout 45s python tools/inspection/verify_ip_contract.py --engine ./build-validation/sentinel --output "$RUN_DIR/ip-contract.json"
```

No capture interface is opened by that block. The independent fixtures are synthetic and temporary. For the cached real smoke rerun, use the existing `tools/dataset/build.py` with a pinned two-session subset manifest; exact commands/source hashes are recorded in regeneration-results.json. Source paths are workspace-specific, so this is not advertised as a download-free laptop command when the laptop has no cached captures. Keep output directories new; the pipeline refuses overwriting previous evidence.

**Next implementation task:** implement the approved28-feature own-schema registry/dependency plan and its18 additions behind an explicit new version, preserving the existing default and label pipeline gates. Verify selected/full projection equality, IPv4/IPv6 adapter parity, bounded state and reduced-work instrumentation before measuring overhead. Native DIAD ingestion/training stays blocked until the paired-evidence gate is met; no model training or compression was performed here.
