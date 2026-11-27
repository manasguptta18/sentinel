# Revised implementation roadmap

The current objective is model compression with minimal detection-quality loss, developed on a Linux laptop first. Phase numbers below belong to the revised project. The [previous roadmap](LEGACY_IMPLEMENTATION_PLAN.md) and earlier branches/results remain historical evidence.

| Phase | Work | Acceptance evidence |
| --- | --- | --- |
| 1. Network Traffic Analysis, implemented | Review/reuse the C++ engine, catalogue libpcap fields, classify feature costs, add minimal passive inspection and measure extraction | Original CLI and offline tests pass. Synthetic inspection has known counts, bounded state and reproducible raw resource observations. Simulated live control tests cover idle stop, loss and failures. A real authorized laptop test records live metrics and capture limitations. Cloud-only evidence leaves this laptop item pending. |
| 2. Evaluation and data design, current | Choose appropriate labelled data and an independent grouped evaluation protocol | Provenance, label reliability, coverage and session/device/duplicate separation audited before training. Do not reuse a consumed historical test for new selection. Use own28 C++ features with audited raw-packet labels; pilot success is not adequate independent evaluation support. |
| 3. Single uncompressed baseline, future | Train and validate one credible baseline with live-reproducible inputs | Training-only preprocessing, frozen validation selection and an untouched final test. Record size, CPU, RAM, inference time and quality on the laptop. Investigate shortcuts and weak generalization before compressing. |
| 4. Compression experiments, future | Compare suitable compression methods against the frozen baseline | Predeclared allowable quality loss, measured model bytes/RSS/CPU/latency, repeated same-laptop measurements and per-class quality. Evaluate candidate variants separately; no dual-model runtime. |
| 5. Final laptop validation and report, future | Package the chosen variant and reproduce the comparison | One documented command sequence, fixed inputs/configuration, measured resource savings and quality degradation with failures/limits disclosed. No unsupported claim of general detection capability. |

Phase1 engine implementation and offline checks are complete. The user subsequently supplied a successful all28 laptop run; [record and limits](revised/LAPTOP_LIVE_RESULTS.md). Revised Phase2 has now begun under explicit authorization. Earlier checkpoint text below preserves the sequence of decisions; the latest checkpoint governs current work.

## Phase1 research extension,27 November2026

At the user’s request, compare CICIoT2023, N-BaIoT, NF-ToN-IoT-v2 and CIC IoT-DIAD2024 without implementing features or training. [The audit](revised/DATASET_FEATURE_COMPARISON.md) enumerates419 non-label columns and proposes48 bounded candidates. Next gate: recover the original DIAD AD flow producer/configuration and small paired raw/row/label evidence, or explicitly adopt a new shared C++ schema on adequately labelled raw data. Then approve/version the feature contract and independently validate it before acquisition/ML. Do not treat the recommendation as completed parity validation.

The user reported successful TShark field inspection (537 packets, predominantly IPv6). This establishes field observation only. Actual SENTINEL laptop live parity, CPU/RAM and sparse/busy behavior remain pending.

## DIAD checkpoint outcome and next implementation

[Compatibility decision](revised/DIAD_VALIDATION_DECISION.md): native DIAD paired verification remains blocked; bounded searches stop rather than reconstruct an undocumented writer. Official documentation/reference source were inspected, but no corresponding DIAD raw/labelled CSV sample was obtained. Cached IoT-23 regeneration is byte-identical across two runs and equals preserved historical rows; it is plumbing evidence, not a new training/evaluation partition.

Next implement the [selective28-feature own-schema contract](revised/SELECTIVE_FEATURE_ENGINE.md): preserve the current default; add18 bounded outputs behind an explicit version; validate requested-order/projection equality, disabled-work instrumentation, block allocation, losses and IPv4/IPv6 parity. Defer20 other candidates. Then measure extraction on the laptop and audit adequate independent raw-labelled data before any model training. The current task supplies design/evidence only, with no production feature implementation or later-phase networking.

## Selective engine implementation checkpoint,28 November2026

Implemented the28-feature own-schema catalogue, ordered selection and dependency gating while preserving the legacy10 default. Optional storage is bounded and allocated at initialization; tests compare full/subset values, invalid plans, disabled work, slot reuse, numeric/resource failures and identical offline/simulated-live adapters. Shared finalization avoids duplicated formulas. [Actual tests/benchmarks](revised/SELECTIVE_FEATURE_RESULTS.md) distinguish cloud synthetic replay from pending laptop capture.

Next task: find sufficient independent, reliably labelled raw captures; verify licensing, hashes, packet/time/session labels, class support, duplicate/device/capture groups and usable IPv6 coverage. Explicitly adapt the dataset builder to the chosen v2 plan and preserve all current quarantine rules before any later training. Do not repurpose the consumed historical test or assume DIAD native CSV equivalence. No model training, eBPF or new architecture was introduced.

## Current raw selection checkpoint,28 November2026

[Research and acceptance evidence](revised/RAW_DATASET_SELECTION.md): original raw/log pairing, licensing, checksums, format, exact packet/window projection and all28 labelled pilot are verified for new Muhstik3-1 and cached Hue4-1. Full current four-configuration tests pass. No feature formulas or source labels were changed; no models were trained.

Next acceptance gates: adequate independent normal and malicious groups with reliable original labels; explicit real labelled IPv6 assessment; no source/session/device/duplicate leakage; audit unmatched/incomplete/mixed rows and shortcut risks; retain a genuinely untouched final test. The current two-capture,96.57% malicious pilot does **not** satisfy these gates. Integrate a direct versioned selective-plan builder only after source/group design is approved; the existing conservative pilot bridge suffices for this bounded suitability check. Then freeze training-only preprocessing/selection and allowable compression degradation before any future training.

## Expansion gate: not ready for baseline training

The six-source labelled expansion and two wholly quarantined new normal candidates are documented in revised/DATASET_EXPANSION.md. Freeze no new training/test assignment yet: conservative malicious independence has one component, previous test groups are consumed, fresh normal/attack holdouts are unavailable, and labelled IPv6 is normal-only. Resolve original label columns/access/provenance and obtain independently documented new normal and different attack behavior groups. Do not move to revised Phase3 or compression based on row count or synthetic/translated IPv6 data. Current readiness artifacts explicitly block rather than fabricate valid splits.

## Strategy checkpoint: bounded public pair, then controlled fallback

Next investigate one complete corrected CIC2017 raw/label pair with transformation lineage and observable-label semantics; AIT raw testbeds are a secondary group-diversity option. Stop on specific source access/size/lineage failures instead of repeating IoT-23 searches. No full multi-GB archive is required for this documentation task. If no bounded trustworthy pair is available, seek authorization for the small isolated lab plan. Validate independent IPv4 cohorts before any model training; malicious IPv6 becomes a separately disclosed extension. Future behavioral implementation needs explicit authorization, independent tests and measured costs; start with at most three context candidates, not a compulsory expanded catalogue. Preserve all current source-quality and consumed-test gates. Full rationale: revised/ACQUISITION_STRATEGY.md.

## Final source gate and next concrete task

Final focused source result: revised/FINAL_PUBLIC_DATA_ATTEMPT.md. No validated new public pair admitted. Stop further surveys by default. Next run the read-only Omarchy preflight from revised/LAPTOP_LAB_SETUP.md. If hardware/access is sufficient and setup is authorized, implement isolated guest/network configuration plus minimal bounded capture/ground-truth helpers and a lab-evidence adapter, then audit one five-minute pilot with the unchanged28 engine. No fake Zeek logs or unknown-to-benign mapping. Collect planned campaigns only after pilot source gates pass; do not train or add behavioral features in this task.
