# SENTINEL revised project specification

SENTINEL will compress one intrusion-detection ML model to reduce its file size and resource use while keeping quality close to a validated uncompressed baseline. Development and validation start on a Linux laptop, specifically the user's Omarchy installation. This replaces the earlier resource-adaptive IDS objective. Previous code, branches and experiments remain preserved as historical work.

## Completed Phase 1: Network Traffic Analysis

Review reusable C++20 packet decoding, bounded bidirectional aggregation and the deterministic one-second feature finalizer. Identify what Linux libpcap supplies, distinguish direct fields from statistics and expensive analysis, and inspect traffic passively on an explicitly authorized interface. Measure CPU, process peak RSS and elapsed processing time with reproducible bounded commands. Cloud measurements and laptop measurements must remain separate.

The separate sentinel-inspect executable uses the existing decoder, engine and feature schema. It supports a synthetic parser/feature benchmark, the existing strict offline PCAP path and a minimal bounded Linux libpcap adapter. The original sentinel CLI and feature formulas remain unchanged. This is a traffic-analysis tool, not a trained detector or deployment service.

At the user’s subsequent request, Phase1 now includes a documentation-only dataset/feature suitability comparison and a conditional recommendation. At that earlier checkpoint no dataset body or new feature was acquired/implemented. Later authorized checkpoints below implement the28 engine and verify a small own-schema raw pilot. No project model is trained or compression experiment run. eBPF, dual-model inference, confidence cascades, adaptive controllers, sharding and deployment infrastructure are outside this revised scope.

## Engineering requirements

- Use C++20, RAII, bounds checks and bounded flow/reorder stores. Preserve explicit rejection, exclusion, loss and incomplete-window reporting.
- Capture is passive, non-promiscuous and limited by time and packet count. No injection, interface changes, monitor-mode requests or kernel attachments. Require the operator to name one authorized interface.
- Keep input fields, feature order, formulas, units, windows and numeric conversions consistent for any future baseline/compressed comparison.
- Record hardware, compiler/build, input/workload, warm-ups, repetitions and raw measurements. Synthetic throughput is not a live-capture or laptop benchmark.
- Preserve prior consumed tests and results. They are not a dataset choice or an untouched evaluation set for the revised project.
- Future comparisons use one frozen baseline and separately evaluated compressed variants. A future deployed application loads one selected model, not a runtime model cascade.

## Future success criteria

Compare the same model before and after compression on fixed independently grouped data and the same laptop. Measure artifact bytes, process RSS, CPU and inference latency alongside precision, recall, macro-F1, PR-AUC and false positives. Set permissible quality degradation before compression experiments. File size alone does not establish reduced RAM or CPU use, and plain accuracy alone is insufficient under class imbalance. No numeric compression/quality claims are made in Phase 1.

See [roadmap](IMPLEMENTATION_PLAN.md), [traffic analysis](revised/NETWORK_TRAFFIC_ANALYSIS.md) and [measurements](revised/MEASUREMENTS.md). The previous specification is preserved in [the legacy document](LEGACY_PROJECT_SPEC.md) and its original branches.

See the [dataset compatibility audit](revised/DATASET_FEATURE_COMPARISON.md) for the researched recommendation, all419 non-label definitions and unresolved original-extractor/parity gates.

## DIAD compatibility checkpoint

The latest user authorization permits obtaining official small paired data/code and validating native formulas, with fallback own-schema regeneration. [The decision](revised/DIAD_VALIDATION_DECISION.md) leaves native DIAD CSV on hold because its paired PCAP/CSV and producing revision/configuration are not established. The practical own-schema catalogue is28 inputs (10 preserved,18 subsequently implemented), available selectively to a future single model. [The selective-engine design](revised/SELECTIVE_FEATURE_ENGINE.md) records the approved design; subsequent implementation evidence is linked below. No model is trained and no original source capture/experimental result is changed.

## Selective28-feature extraction implementation

The latest authorized task implements18 additions and ordered selective calculation over a28-feature own-schema catalogue. The old10-feature default/serialized contract stays compatible; explicit selections use a new v2 schema with recorded plan/order/units. Recorded PCAP and passive live traffic share decoder/window/finalizer logic. Bounded optional storage, independent tests and same-input resource benchmarks are required and documented in [implementation](revised/SELECTIVE_FEATURE_IMPLEMENTATION.md) and [results](revised/SELECTIVE_FEATURE_RESULTS.md).

No model is trained. The next task is sufficient independently grouped, reliably labelled raw captures, including an honest assessment of IPv6 support, before explicit v2 dataset-pipeline adaptation and any training. Historical consumed tests/results and the blocked native DIAD compatibility gate remain preserved.

## Current Phase 2: Raw dataset selection

The user authorizes compact authentic raw PCAP plus original labels, processed using our own28 C++ features. [Source comparison and measured pilot](revised/RAW_DATASET_SELECTION.md) recommends IoT-23 v1 for construction, not as an adequate final training corpus. A new Muhstik pair and reused Hue capture yield reproducible all28 exports through a strictly verified label bridge. Preserve native DIAD blockers and historical negative/consumed ML results. Require independent session/device/duplicate groups, normal and attack diversity, reliable interval matching and explicit IPv6 evidence before freezing future evaluation. Do not train yet.

[Laptop evidence](revised/LAPTOP_LIVE_RESULTS.md) records the user-confirmed all28 run and reconciled exclusions; supplied CPU/RAM/drop counters are not an independently inspected raw artifact or a detection-quality result.

## Expanded data quality checkpoint

The latest authorized expansion preserves the28-feature C++ schema and generates344,852 labelled construction windows across six captures. New raw normal sources with missing label fields are retained only for inspection. Feature-pattern conflicts, class/source imbalance, physical-device uncertainty, historical test consumption and lack of malicious IPv6 remain explicit gates. No model is trained; no independent untouched split is claimed. See revised/DATASET_EXPANSION.md.

## Acquisition strategy and IPv4-first scope

Current strategy prioritizes corrected CICIDS2017 and AIT enterprise raw captures with original source-specific label witnesses. Do not keep expanding one IoT botnet by row count. A credible baseline may target IPv4 TCP/UDP first, with frozen fresh grouped evaluation and explicit exclusion/coverage of out-of-scope IPv6. This does not certify the current dataset or claim IPv6 detection. Proposed lightweight host context and an isolated lab fallback remain unimplemented/unmeasured. No feature catalogue, source data or labels change in this strategy task. See revised/ACQUISITION_STRATEGY.md, BEHAVIORAL_FEATURE_PROPOSAL.md and ISOLATED_LAB_PLAN.md.

## Finalized local fallback requirements

The immediate target remains IPv4 TCP/UDP normal-versus-malicious classification for a later model-compression comparison. The final focused public-source attempt did not yield a validated pair. Exact local capacity, software, isolation, capture, label-evidence and pilot requirements are now in revised/LAPTOP_LAB_SETUP.md. This is a controlled-lab plan with explicit campaign/hardware limits, not real-world detection evidence. No current dataset is newly approved, no feature changes and no training.
