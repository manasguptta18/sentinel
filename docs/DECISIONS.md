# Decisions

The following Phase 1 choices are provisional until validated against captures and the target device.

| Decision | Rationale and consequence |
| --- | --- |
| Start with a dependency-free CMake CLI and add libpcap at the offline milestone. | The foundation builds in the current environment. A short sequence from parser fixtures to feature export will establish the shared data contract before live collection. |
| Use IoT-23 for a small paired pilot and an audited CICIDS2017 variant for broader evaluation. | IoT-23 has public per-session raw artifacts and traceable connection labels. CICIDS2017 adds coverage while requiring more storage and scrutiny. |
| Transfer labels at packet granularity using session, tuple and time, then propagate agreement to windows. | Provider connection boundaries and SENTINEL analysis windows differ. Preserve uncertain outcomes and per-packet evidence. |
| Use one normalized observation interface and one C++ feature finalizer. | Shared geometry, units and conversion make offline/live equivalence testable. Profile capture points for offload and timing differences. |
| Start with one-second tumbling windows and TCP/UDP header metadata. | A fixed interval gives a clear alert-delay budget and bounded active state. A versioned schema allows later experiments while preserving comparisons. |
| Use libpcap as the baseline and XDP ingress plus a verified TC or TCX egress path as an optional backend. | A single active backend per observation domain avoids duplication. Coverage and fallback are visible, and passive verdicts preserve forwarding. |
| Use per-shard ownership and capped storage. | Workers can aggregate without shared flow updates. Full queues and tables have explicit, observable admission outcomes. |
| Adapt detailed-model admission first and retain fixed feature geometry. | The controller reduces inference work while preserving the model input contract and reporting missed escalations. |

## Phase 2 decisions

- Extend the pre-existing remote capture foundation on phase-2/packet-capture. Keep the original Phase 1 checkout and Git bundle as preserved artifacts.
- Use ordered flow-window keys and a preallocated reorder heap. This bounds active state and streams canonical output without collecting an entire capture in memory.
- Stream retrospective coverage corrections alongside rows. A loss or exclusion conservatively degrades subsequent rows until EOF, and unknown-time errors invalidate the capture. Consumers must apply corrections before accepting complete rows.
- Treat the first and last observed windows as incomplete until external coverage bounds are available. Continue counting duplicate observations because identical bytes and timestamps can represent genuine traffic.
- Require classic PCAP 2.4, plain Ethernet link metadata, and a bounded snaplen. Use the same validated descriptor for libpcap ownership. Support extension header structure with an eight-header limit and exclude fragments. Leave checksum and stream validation outside this header-derived feature profile.
- Keep the original CLI regression outputs and introduce offline invocation through --offline, documented in the README. Build the core without libpcap, and give an explicit dependency error when the optional reader is requested.

## Phase 2 acceptance audit

- Separate definitive model-profile exclusions from failures that could lose supported packet evidence. Count ARP/ICMP and other resolved out-of-profile traffic without degrading TCP/UDP windows. Preserve conservative corrections for malformed/ambiguous supported input, fragments and decoder limits.
- Check original record envelopes before libpcap normalizes them. A small header peek and restore adds bounded work per record and prevents silent snaplen normalization from concealing malformed metadata. Throughput impact remains unmeasured.
- Encode literal VLAN stacks into the existing observation-domain field. This isolates equal tuples across VLANs while preserving the canonical five-tuple representation and feature dimensions.
- Expose a synchronous packet observer before aggregation admission. Keep capture identity external and preserve raw sequence, timestamp and tuple orientation. Future label matching can consume this interface without a second decoder.
- Publish read and output completion separately and canonicalize both streams. Keep independent acceptance fixtures and a four-job Release/sanitizer CI matrix as regression evidence.

## Phase 3 decisions

- Merge the audited Phase 2 PR using its verified head and successful CI, then branch Phase 3 from the verified merge tree.
- Acquire four complete small IoT-23 scenarios through a pinned lock, using 12,945,882 bytes of unique compressed/raw source artifacts including labels and notes. Preserve the canonical CC-BY-4.0 evidence and the mirror's older authorization notice as separate facts. Local SHA-256 pins establish reproducible bytes, while per-member equivalence to the full Zenodo archive remains unverified.
- Quarantine Zeek connections with missed_bytes and unknown durations. The former removes most Torii windows from supervised eligibility. Resolve matching evidence and independent data support before considering new features.
- Use an optional C++ metadata sidecar and a disk-backed Python label join. Keep all feature calculations and window assignment inside the existing C++ core.
- Conservatively combine infected Raspberry Pi sessions into one device component because the Hakai scenario lacks verified hardware identity. Known RPi-01 and RPi-05 notes remain preserved. This avoids assuming independence from addresses, filenames or malware names.
- Freeze splits from metadata and class support before model fitting. The pilot supports two benign components and one malicious component, so independent three-way evaluation is blocked.
- Test estimator/metric execution on synthetic fixtures as software contracts. Scientific results require real independent groups. Use fixed baseline settings without test-set tuning, feature search or advanced optimization.


## Phase 3 real-data checkpoint decisions

Use the explicitly linked university publisher distribution under its dataset-level CC-BY2.0 notice while preserving Zenodo CC-BY4.0 attribution and original scenario notices. Do not describe it as an unauthenticated third-party mirror or claim an individual permission email. Keep local integrity pins and exact screening failures.

Treat explicit one-packet Zeek connections as point intervals instead of unbounded missing-duration intervals. Require zero gaps, unique source evidence and a single observed claimant. Keep all other ambiguous intervals and source gaps quarantined. Support only the observed det_label alias. Skip supervised joins for already incomplete windows and coalesce duplicate correction intervals without changing eligibility. Cached-pilot dataset bytes verify optimization parity.

Exclude unknown-device Hakai and entire truncated42/Echo sources. Use documented RPi02 for training, RPi01 plus Somfy for validation, RPi05 plus Hue for final test. This replacement was fixed after framing/label-quality checks and before fitting. Select by equal-group validation macro-F1, with declared simplicity ties; persist selection before test access. Do not select the best test comparator. All eight comparators were predeclared.

Retain the200,000 training cap with deterministic group/class quotas rather than random row truncation. Keep unsampled evaluation and explicit memory failure limits. The selected model's poor Hue FPR shows that the present schema has not demonstrated adequate generalization. Preserve this consumed test, prioritize independently documented benign TCP diversity and new held-out groups, and evaluate any later feature changes under a new frozen protocol. Do not begin Phase4.


## 2026-11-27: Revised laptop-first objective

The user replaced the adaptive IDS objective with compression of a single validated ML model. Revised Phase1 reviews traffic and feature cost only. The new revised/phase-1-traffic-analysis branch forks the published Phase3 tree without changing main, the previous branch or PR#2. Original specification, roadmap and matrix are preserved under LEGACY_ filenames and Git history.

Reuse the original decoder, normalizer, reader, bounded engine and feature formulas. Add a separate sentinel-inspect executable instead of changing the old CLI. Restrict live collection to an explicitly named authorized Ethernet interface, non-promiscuous mode, bounded duration/packets and a small snapshot. No persistent privileges or live cloud capture are attempted. Treat unavailable statistics or known loss conservatively and mark every inspection as ineligible for training.

Benchmark identical synthetic header generation/decoding with and without the shared feature pipeline, using warm-ups, repeated raw observations and current-process RSS high-water marks. Do not interpret this as live or laptop performance or per-feature isolation. Preserve old ML code/tests but disable its optional test suite by default in this revised phase; CI runs the four capture/inspection configurations without ML packages.

## 2026-11-27: Research recommendations require producer parity

At the user’s request, extend revised Phase1 with dataset/feature research only. Prefer CIC IoT-DIAD2024 AD flow as a conditional header-statistics design target; reject native N-BaIoT115 as the primary live-pipeline choice under current evidence. This is not an empirical accuracy ranking. Native writer/configuration, paired labels/rows, independent groups and IPv6 parity remain acceptance gates. Do not equate public reference code with a released dataset generator.

Record0 certified native-vector parity; protocol6/17 alone is a statically equivalent primitive in NF/DIAD flow. Keep the current10 schema unchanged. A proposed48-feature ceiling uses bounded moments/counters and excludes identifiers/DPI; it is neither implemented nor measured optimal. Future baseline/compression comparisons must freeze the same input contract and report extraction costs separately. Full reasons and versioned evidence: revised/DATASET_FEATURE_COMPARISON.md.

## 2026-11-27: Stop native-DIAD reverse engineering; use a selective own contract

Keep DIAD AD flow preferred for investigation but put native CSV deployment on hold. Official registration returns a form; exact release writer/settings and paired raw/CSV mapping were not recovered. The public CICFlowMeter revision is reference code only. Native parity count remains0; do not promote ingredient/name matches into verified compatibility. No invented registration identity or large download.

Approve an initial28-feature own-schema implementation scope from48 candidates on bounded engineering cost grounds, not consumed-test performance. Keep20 deferred and all existing v1 behavior intact. Compute only one future model’s requested subset and required dependencies; parsing/quality/loss accounting stay mandatory. Do not claim selection or18 new outputs already implemented. Cached IoT-23 regeneration demonstrates a consistent fallback only; historical groups/tests stay consumed, prior poor generalization stands and no model is trained. Full reasoning: revised/DIAD_VALIDATION_DECISION.md and revised/SELECTIVE_FEATURE_ENGINE.md.

## 2026-11-28: One shared finalizer and optional statistic columns

Implement the approved28 own-schema features with one registry/plan API, no new dependencies or model loader. Explicit --features requests v2; omission preserves the v1 default and serialized packet events. Share one value function, decoder and event-time engine between default/selective and offline/live. Cache plan identity once. Retain mandatory checked counts/byte sum/timestamps and loss validation regardless of selected outputs; gate optional statistics and flag parsing.

Allocate optional statistic columns only for enabled groups and a bounded slot pool only when any such column exists. Retain the existing bounded map/reorder queue; the common aggregate remains fixed size, so do not claim it shrinks with every subset. Keep feature-state capacity separate from measured process RSS and acknowledge CSV-formatting costs in throughput. Do not weaken coverage rules or auto-accept v2 in the archived dataset builder. No trained model, native DIAD equivalence or laptop deployment result is asserted.

## 2026-11-28: Prefer original raw labels over native feature tables

Select IoT-23v1 for a bounded construction pilot, not as an adequate independent training corpus. Obtain complete small university-distributed PCAP/log/README pairs with canonical and publisher license evidence; retain observed SHA pins without claiming signed provenance. New Muhstik and cached Hue demonstrate all28 extraction and unchanged conservative label joins; no feature formulas or labels are duplicated/redefined in Python.

Keep the frozen v1 builder unchanged. Use a pilot-only bridge that verifies exact packet membership, windows, shared values, coverage diagnostics and trusted row labels before carrying decisions to full28 outputs. Bound sessions/source bytes/time/cache, fail closed and remove partial outputs. This avoids silently accepting a new schema in archived model code. Do not count IoT-23v2 rotations as independent data, reuse consumed tests, infer benign labels for unknowns or call software IPv6 support labelled-data coverage. CTU-13 lacks the required mixed raw class coverage; HIKARI lacks a verified packet-to-label bridge. Next broaden independently documented normal/attack groups; no model training now. See revised/RAW_DATASET_SELECTION.md.

## 2026-11-28: Block unsupported split and attack-diversity claims

Reuse original labelled raw captures and the unchanged exact-projection bridge for expanded all28 data. Keep new Somfy v2 PCAPs unlabelled because advertised logs contain no label fields; do not derive connection labels from a benign README or ignore source defects to grow the dataset. Count only source details in accepted windows: original Mirai DDoS annotations are all lost to unchanged coverage gates and are not usable attack diversity. Record genuine benign IPv6 from Somfy-01 while leaving malicious IPv6 unverified. Audit actual float32 vectors without deduplicating/relabeling; conflicts are observational ambiguity, not automatically publisher mistakes. Conservatively merge unverified Muhstik Pi identity with prior Pi sources for the current full-collection split audit, preserve documented identities, and retain historical test consumption. Emit blocked readiness with null assignments; no row splitting or model training. See revised/DATASET_EXPANSION.md and datasets/revised-expansion-groups.json.

## 2026-11-28: Change data strategy and separate scope from missing evidence

Prefer a corrected CIC2017 IPv4 pilot and AIT raw enterprise provenance over additional IoT-23 slices. Code inspection found flow-start/statistic-derived correction rules and preprocessing lineage requirements; no native long-flow CSV is directly compatible with one-second labels. AIT host/log/flow heuristics also require packet witnesses. Trace evidence confirms a benign SYN/RST across a window boundary and malicious SYN retries across three windows can produce identical local28 vectors. Do not relabel those observations to improve separability. Propose bounded ten-second context and optional mature TCP response ratios, with exact units/quality/memory bounds and no CPU/accuracy claims; implement nothing now. Allow an explicitly IPv4-only future baseline with valid fresh grouped data, without implying IPv6 or production coverage. If public pairs remain inaccessible, propose a small authorized isolated lab with independent ground-truth logs and limited campaign claims. See revised/ACQUISITION_STRATEGY.md and companion designs.

## 2026-11-28: Stop public-data loop; finalize a bounded local pilot

Do not call reachable AIT archives unavailable, but do not call a partial PCAP header a usable dataset. Exact range access and ZIP metadata are verified; attacker SLL113 is unsupported by the unchanged Ethernet decoder, a later Ethernet rotation does not establish both classes, and victim-probe labels remain unverified. No silent framing conversion, large download, approximate label join or quality-rule change. Finalize an isolated three-VM IPv4 lab plan with one target-guest NIC probe, both-client role rotation, actual tuple/time/application evidence and a five-minute validation pilot before campaigns. This is requirements-only; setup/collection requires later explicit authorization. No new features or training.

## 2026-11-28: Separate ML compression research from packet-engine deployment

The user changes strategy to ML first/C++ later. Freeze engine source/build/tests/workflow at a53714c and preserve every previous branch/result. Use prepared native features without intersecting C++28 or requiring raw-PCAP/IPv6 attack/lab acquisition first. Recommend the official UNSW prepared pair as a manageable9-family binary benchmark; explicitly audit duplicate/group/preprocessing leakage and separate fixed-benchmark compression from independent-network detection claims. N-BaIoT's earlier C++-compatibility rejection does not apply to its new prepared neural/device role. Propose compact baselines and bounded teachers with pruning/distillation/quantization where supported; actual storage/runtime/quality must be measured later. No model fitting, source table acquisition, extra architecture or C++ changes in the present task. Details: ml-research/DATASET_RECOMMENDATION.md, BASELINES_AND_COMPRESSION.md and EVALUATION_PLAN.md.

## 2026-11-28 · Prepared UNSW audit protocol

- Use corroborated alternative prepared CSVs after publisher SharePoint403; pin original bytes/URLs and separately match each against another distribution. Do not call local hashes publisher authentication. Academic-use/citation terms remain those of UNSW.
- Source filename roles disagree with publisher-stated sizes, and1,302 identical input patterns span files. Use a newly declared pooled input-pattern-group benchmark instead of implying an uncontaminated official split. Freeze salt20261128 before any model results; no seed search.
- Keep all257,673 rows and original labels.414 conflicting binary-input groups stay intact within a partition, with ambiguity reported. Do not majority-relabel or delete difficult examples.
- Whitelist42 inputs; exclude id,attack_cat,label and source/split/group metadata. Fit only preprocessing on training. Native39 numeric/3 nominal inputs become196 float64 sparse columns; no silent dimension reduction.
- Exact raw/encoded group disjointness is verified, but session/device/temporal independence is not reconstructible from these tables. ct_* context, lab TTL/sequence/service shortcuts and26 unexplained nonbinary FTP-login values remain limitations.
- Preserve the C++ freeze and prior evidence. Keep a separate small ml/ module and tests; no workflow/source changes or classifier training. Four requested example rows are the sole new raw-record documentation exception. See [measured audit](ml-research/UNSW_DATA_AUDIT.md).

## 2026-11-28 · Bounded baseline reference and measurements

- Freeze four configurations, seed20261128, threshold>=.5 and selection envelope before fitting. Reuse original train-only preprocessing and all training rows; do not retune thresholds or inspect final-test performance.
- Select64-tree RF as prepared-table reference by the frozen rule. Tree is a serious naturally small alternative but recall loss1.76 points exceeds one-point allowance. Neither9.38% RF nor7.38% Tree FPR is a deployment-quality guarantee. No artificial teacher enlargement or compression.
- Publish per-family/source and inverse-pattern-frequency validation sensitivity, not aggregate accuracy alone. Explicitly retain ambiguous rows; group separation cannot establish session independence.
- Measure identical fixed workloads, one thread/CPU affinity, separate inference processes; report full preprocessing/model pipeline and model-only costs. Fix batch-one coverage to span the whole workload, not a source/scenario prefix. Preserve original timings rather than cherry-pick the fastest round.
- Use Linux VmHWM for current-executable peak inference RSS. ru_maxrss can carry fork-parent history across exec; retain original fit values only as labelled upper bounds and mark executable-only training peak unavailable. No quality refits were done for measurement corrections.
- Full reproducible code/evidence: [baseline report](ml-research/BASELINE_RESULTS.md). Final-test performance stays reserved; no automatic move to compression.

## 2026-11-28 · Small-model optimization before RF compression

- Freeze six LR and seven explicit Tree configurations, eight thresholds and a resource/quality rule before fitting; reuse three existing models. No adaptive follow-up fits or final-test inspection. Evaluate identical thresholds on the unchanged RF for fairness, preserving its historical0.5 reference.
- The new recall>=90%/FPR<=5% research gate is intentionally stricter on false alarms than the earlier baseline policy. It is not an operational guarantee. Select the smallest model inside the full near-anchor envelope:179-node ccp_alpha1e-4 Tree@0.6.
- Preserve/disclose Tree@0.5 as an already evaluated high-recall alternative. It is not the formal low-FPR selection or a pass of previous RF-equivalence criteria. Threshold choice must include per-family/source harms, not aggregate accuracy alone.
- LR optimization improves macro-F1 modestly but fails the new gate; deeper trees are not automatically better. Requested native Tree pruning is model regularization, not a claim that the existing RF was compressed.
- Measure representatives afresh using same cached raw/encoded validation workload, preprocessor, single CPU/thread and separate processes. State model/preprocessor bytes, Python RAM floor and selected thresholds explicitly. No whole-IDS or laptop savings claim.
- Full results and limitations: [tuning report](ml-research/TUNING_RESULTS.md). Existing protocols, baseline artifacts, source caches and consumed-test history remain preserved; no RF/C++/test changes.

## 2026-11-28 · Bounded direct vs distilled MLP

- Use one196→32→1 native sklearn MLP architecture,6337 active parameters, same seed and maximum budget. Direct hard targets and50/50 training-only teacher probabilities differ only in target objective; same balanced weights and paired weighted-BCE training implementation. Synthetic loss/gradient/native-update tests verify soft targets, not rounded pseudo-labels.
- External validation BCE selects checkpoints; no internal random row split. Common stopping rule yields different actual epochs, so no pure causal attribution or optimization-convergence claim. Keep both full training and inference copies outside Git; strip optimizer/history only, verify probability parity, disclose native backup-array/storage overhead.
- Predeclare90% recall/5% FPR plus near-leading-tree quality/Fuzzers/source/resource promotion safeguards. Neither neural model passes; retain pruned Tree@0.6 as final research recommendation and preserve its0.5 alternative. No adaptive threshold refinement or larger network after negative results.
- Distillation improves aggregate validation slightly but not Fuzzers recall; shared misses, score overlap and exact ambiguous patterns are described without relabelling or unsupported missing-feature/causal claims. Teacher fidelity is not ground-truth detection.
- Measure all selected/reference points afresh under same workload/thread/process policy. Compact models have similar Python pipeline/RSS cost; smaller than RF is not enough to justify a worse-quality neural replacement. [Measured report](ml-research/NEURAL_RESULTS.md). All prior results, splits/preprocessing/test-use history and C++ freeze preserved.

## 2026-11-28 · Final freeze and test-use closure

- Conclude selection before predictive test access:179-node Tree at>=0.6. Publish9 artifacts/11 thresholds/criteria/runner in e21b54b,verify remote tree,then mark consumed before opening arrays. No model, threshold or criterion may change because of final outcomes.
- Final numeric gate passes (91.81% recall,4.73% FPR), but per-attack/source/generalization limitations remain. Higher comparator scores are diagnostic,not a new contest. Do not conceal failures or label this test untouched again.
- Pin/read test matrix and independently align all labels/raw features with original checksummed source rows/196-column transform. Labels-file checksum was observed after freeze,not misrepresented as pre-attested. Preserve all observations, including ambiguity/multiplicity.
- Publish one bounded trusted artifact kit as requested delivery exception:9 saved models,preprocessor,2048 validation-only feature rows;no test or full dataset/raw captures. Check archive and each member before joblib loading;checksums are not independent signatures.
- Laptop resource driver uses same frozen worker,workloads/model hashes/thresholds/threads;optional root-cgroup metadata is portable and introduces no test access or changes to frozen evaluator. Distinguish model bytes from Python process RSS and noisy shared-host timings.
- Final model/source/counters in [FINAL_RESULTS.md](ml-research/FINAL_RESULTS.md). Model remains frozen;any future changes require fresh independent evidence and separate authorization. C++ remains unchanged.

## 2026-11-28 · Preserve model, replace inference pipeline

- Laptop-reported approximately160MiB Python RAM despite15.29KiB model motivates pipeline optimization. Export the exact frozen179-node tree, both class probabilities and its used preprocessing; do not retrain, prune again, quantize or change threshold0.6.
- Separate inference/ CMake project; keep all25 capture source/build/test/workflow blobs unchanged. Prepared UNSW fields are not silently replaced by live28-feature values.
- Tree uses24 scaled numeric fields and8 exact categorical indicators from27 raw fields. Remove unused preprocessing/framework/CSR overhead, preserve median/mean/scale subtraction+division in double followed by the existing float cast and original double split thresholds. No algebraic threshold folding.
- Stream bounded CSV with fixed feature/node storage; fail explicitly, discard partial outputs after errors. Bound invalid-input behavior rather than claiming equivalence for unbounded/malformed records.
- Verify training/validation only, all90 leaves and all89 split boundaries; preserve consumed test, original artifacts, evaluator and historical results. Resource comparisons use the same2048 validation rows, one CPU/native thread and separate processes; distinguish kernel latency from parsing/startup and report clock/shared-host limitations.
- [Measured native report](ml-research/NATIVE_INFERENCE_RESULTS.md). Next:laptop repetition, no automatic capture integration or model changes.

## 2026-11-29 · Live IDS priority and compatibility audit

- Preserve the frozen179-node Tree@0.6, learned preprocessing, inference code,28-feature engine and all previous experimental evidence. Current work is documentation only.
- Audit27 raw inputs individually:8 reusable mechanisms,9 header/timing/state fields,4 application semantics and6 cross-record histories.0 certified full-domain drop-in fields; protocol string mapping is straightforward only for current TCP/UDP subset.
- Recovered canonical author thesis explains ct_state_ttl six-rule code0..6, Bro HTTP joins and100-record context pseudocode. Exact versions/config/lifecycle/order/rounding and paired source-to-prepared-row parity remain unresolved. Do not implement guessed formulas or call zero/median padding live compatibility.
- Passive HTTPS cannot supply original HTTP transaction depth, method counts or uncompressed body lengths. Header visibility, two-direction capture and native prediction parity do not establish model input or live detection validity.
- Recommend one maintained passive IDS for the shortest functional-alert path if external detection is acceptable; attribute its outputs. Own lightweight ML should use a separately authorized native-schema data/training/fresh-evaluation task. Do not expand the28-feature catalogue by default or revisit consumed-test selection. Frozen-tree deployment gets only a time-limited reference parity gate if indispensable.
- Commit with explicit manasguptta18 author/committer for this change, leaving inherited defaults/history/other credentials untouched. Publish through that account’s plugin and verify tree/identity/ref. [Detailed report](ml-research/LIVE_COMPATIBILITY_AUDIT.md).

## 2026-11-30 · Kitsune structural pass does not establish training readiness

- Keep complete author Mirai pair as inspected replay/QC evidence,not the primary live-IDS evaluation corpus. Count/order parity does not prove individual packet-action labels or independent groups.
- Preserve original packet ordinals across all protocol exclusions;no sorting/relabeling/majority-label repair.1550 truncated payloads and173 small timestamp reversals remain reported;upstream loss unknown.
- Do not impose17 or28 features.ARP dominates positive support;TCP/UDP exclusions change the target population.Conditional no-reply cannot be certified as true connection failure from these observations.
- Preserve UCI CC-BY4.0 and author Kaggle AGPL3.0 discrepancy without asserting release equivalence;no raw/label redistribution.
- Reuse existing AIT-LDSv2 member/event evidence for a compact alignment gate,or collect a new isolated independently grouped lab corpus in a later authorized task.No broad acquisition loop or training now.
- Verification tools remain separate from frozen capture/inference engines.[Full decision/evidence](experimental/live-ids/KITSUNE_PILOT.md).

## 2026-11-30 · Stop AIT pilot at demonstrated label-availability bias

- One full manageable victim PCAP and original source labels/TLS keys establish strong request-level correspondence,not universal packet labels. Record the positive99.70% attack-event witness result without claiming dataset readiness.
- Current matched normal/attack request labels almost separate by HTTP/HTTPS;keys available for attacker traffic bias admission. No rebalance,port removal,unmatched-to-normal mapping or speculative interval widening to conceal this.
- Reject/report55980 inconsistent IP/frame-length observations;offload/export is an unproven explanation,not permission to synthesize lengths. Quality taint must remain attached to affected observations/contexts.
- NO-GO for present primary training corpus. Stop acquisition and use the documented isolated laptop plan as next practical step;it balances class/encryption/logging and limits future claims to held-out lab campaigns. No lab setup/collection now.
- No fixed feature count,new engine,model training or consumed-test reuse. Keep all earlier source/models/results/branches/bundle and publish only this experimental branch as manasguptta18.[Report](experimental/live-ids/AIT_PILOT.md).

## 2026-12-01 · Prefer two headless QEMU guests for the reported laptop

- Use512MiB/1vCPU per guest initially;1GiB configured total plus overhead,not an actual RAM measurement. Require2500MiB MemAvailable before startup and measure at least1GiB remaining during the pilot.
- Avoid a libvirt daemon;put QEMU,TAPs,unnumbered bridge and host dumpcap in a dedicated namespace with no external link. Keep physical interfaces,host routes and global sysctls unchanged.
- Pin/retain one official Debian13 base by SHA512;build private NoCloud seeds/overlays outside Git. No guest internet/bootstrap NIC or package download.
- Verify harmless normal HTTP and verified HTTPS equally. Use durable bounded event logs,unique operation/run IDs and no port-only TLS acceptance. No attack generation.
- Require explicit local execution for VM/isolation/live capture/resource proof. Cloud mocks/source checks are not substituted for those results. Preserve college engines/models and all earlier outcomes.[Full procedure](experimental/live-ids/TWO_VM_LAB.md).


## 1 December 2026 — offline dashboard

Use a loopback-only Python standard-library HTTP server, vanilla frontend and thin timed C++ adapter including the unchanged original headers. Keep threshold 0.6 and both probabilities intact. Start one bounded process per request for simplicity; disclose startup overhead separately. Bundle only two curated validation examples, pin historical aggregate sources and reject nonfinite/missing inputs. Close the live-IDS extension; preserve all original evidence. No Flask, JS framework, Python ML model, database or live capture. See dashboard/REPORT.md.


## 1 December 2026 — CICIDS2017 live compatibility audit

Reprioritize live ML research while preserving completed UNSW/dashboard work. Do not adopt FlowGuard11 or SENTINEL28 by name. Prefer passive libpcap, checked decoder, bounded bidirectional completed-flow profile and one small classifier after compatibility proof. Six provisional direction-independent measurements; no final feature/model selection. Do not replicate XDP lifetime packet dropping or train on legacy flag columns as real counts. Original/corrected CSV producer and flow segmentation must match; no epsilon/rate/single-window substitutions. Next gate is bounded existing-CIC CSV/producers/paired-row verification, not model training or renewed dataset hunting. See research/cicids-live/REPORT.md.


## 1 December 2026 — bounded packet/CSV attempt

Stop bounded acquisition after seven targeted source requests and143655 body bytes;do not treatHTML206 asPCAP,disableTLSverification,submit personalregistration or substitute unrelatedsamples. Preserve all prior data/model evidence. No-GO because originalcorrespondingpackets andidentity-richlabelledrows plusproducerbuildremainmissing. CSV arithmeticcorrections are not extractionparity. Publish actualnumbers/exclusions and reproducible64KiB audit;requirepaired complete-flow witnessesbefore training or engine changes.


## 2 December 2026 — Hugging Face packet/CSV pilot

Use originalstyle tuple-richCSV asprimarywitness;Parquetconversion/UTCclaim notassumedidentical. Freeze newninefeaturederivations fromexactcorestats;excludeconstantpayloadminimum andlegacybuggy/roundednativecolumns. SharedC++finalizer proposedforpreparedCSV andpacketpaths. PreservefirstFIN legacysegmentationexplicitly;changingTCPclosure needs regeneratedrows. Qualifytrainingadmissionwithpacketbackedevidence;do notrepairshuffledflagsusingPSHselection. GOonlyforseparatelyauthorizedboundedcompatibilityimplementation;no modeltrained. Retainallambiguous/open/unsupportedcounts andsourcepacketrecurrences. Mirrorsarecopies,notindependentgroups. Preserve UNSW/dashboard/history. See research/cicids-live/HF_PACKET_VERIFICATION.md.
# 2026-12-06 — retain cohort readiness gates

The packet-backed CIC cohort protocol is frozen before fitting/test-performance access. Day-separated training/validation/reserved groups require minimum per-class support and verified correspondence. The expanded326-row cohort fails those gates, with162 unresolved Wednesday mismatches and no admitted malicious validation segments. Quarantine persists; do not substitute CSV-only rows, random splits, feature-based joins or relabelling to progress. Training, optimization and one-time final evaluation remain pending. See research/cicids-live/cohort/REPORT.md.

## 6 December 2026 — decisive CIC context audit

Stop further original-CSV matching acquisitions after the decisive expanded Wednesday audit. ACK-started appendices absorb reused TCP connections; source-admission-v2 fixes missing history without changing the9feature arithmetic or relaxing frozen gates. Mixed/ambiguous segments remain quarantined, validation malicious support0. Corrected CNS2022 requires a separate declared regeneration/label policy, not row substitution. Recommend the existing isolated lab for own event-backed labels and shared extractor; no lab was executed. See research/cicids-live/decisive/REPORT.md.

## 6 December 2026 — CSV-first prototype is software-complete, statistically unsuccessful

Under a separately authorized protocol, use original-style CICIDS2017 CSV measurements directly for nine-feature training admission. Preserve the packet-backed NO-GO as a distinct stricter protocol. Day-separated train/validation/test and thresholds were frozen before the one-time Friday evaluation. No candidate met both 90% malicious recall and 5% false-positive rate. Retain the preregistered compact LR@0.7 as a research fallback, not a validated detector or best-quality model; do not tune against consumed Friday results. Native export optimizes runtime memory and throughput without compressing learned parameters. Passive shadow integration reports incomplete/unsupported/loss-affected traffic as unknown. See [final report](research/cicids-csv-first/REPORT.md) and [model comparison](research/cicids-csv-first/MODEL_COMPARISON.md).

## 7 December 2026 — final roadmap v2 and compact known-family scorer

The user authorized a practical CSV-first known-family development study without reopening the consumed Friday test. Freeze [roadmap v2](research/cicids-csv-first/FINAL_ROADMAP_V2.md) before data preparation: cached Tue/Wed/Thu-morning source CSVs, whole canonical-tuple groups, explicit family support, one 500-tree nine-versus-fifteen comparison and one optimization comparison. Only FTP, SSH and Hulk met support after mixed-label tuple quarantine. Both 500-tree views passed the narrow development aggregate goal; choose nine inputs per frozen macro-family rule. Select the smallest passing optimized candidate, a 105-node pruned tree at 0.7, reducing compressed joblib bytes 99.94% with aggregate recall losses <2 points. Explicitly retain SSH recall degradation and same-episode dependence. Native parity/integration and separate dashboard are complete in shadow mode. No fresh independent or real live detection score exists; do not deploy for security decisions or claim the earlier cross-family failure is repaired. Preserve v1/UNSW histories and the consumed Friday ledger. [Measured report](research/cicids-csv-first/v2/FINAL_REPORT_V2.md).
# Final system decision

Complete SENTINEL as a passive, bounded, local v2 demonstration with one frozen 105-node tree. Keep the C++ sensor and inference native; use Python standard library only for the loopback controller and SQLite history. Install only the root-owned sensor with `CAP_NET_RAW`, never run the dashboard as root, and select the interface before server launch. Alerts are provisional until a complete loss-free summary; failed captures invalidate them. Preserve the manual classifier and older UNSW dashboard. Do not claim independent live detection accuracy or change the frozen model. See [FINAL_SYSTEM.md](FINAL_SYSTEM.md).
