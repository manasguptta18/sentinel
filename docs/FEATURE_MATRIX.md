# SENTINEL status matrix

| Requirement | Current status |
| --- | --- |
| Primary objective |Functional passive live IDS; preserve compact-model/resource research |
| Prediction task |Binary normal/malicious; per-attack metadata retained for evaluation |
| Separate research branch |research/ml-first-compression from frozen a53714c checkpoint |
| C++20 engine/catalogue/build/tests |Frozen unchanged;28 features retained, not a dataset-selection restriction |
| Prepared-dataset comparison |UNSW official subsets recommended; NF-v2, corrected CIC, CICIoT2023 and N-BaIoT compared with provenance/imbalance/leakage limits |
| Actual prepared-file audit |Complete:257,673 rows,93,000 normal/164,673 malicious; publisher403, corroborated alternatives and pinned hashes |
| Actual baselines |Four fixed single-seed fits: Dummy, Logistic Regression, Decision Tree, bounded 64-tree RF; validation only |
| Original fixed-threshold reference |RF by prior rule; macro-F1 .93311, recall .95656, FPR .09376; preserved historical result |
| Latest compact tuning |11 new fits,3 reused models,112 fixed operating points; no preprocessing/split changes |
| Low-FPR research recommendation |179-node pruned Tree@0.6:15,657 bytes,macro-F1 .92837,recall .91905,FPR .04511; not a deployment guarantee |
| High-recall alternative |Same Tree@0.5:recall .95450,FPR .09984; not inside prior complete RF-equivalence envelope |
| Compact comparator |Tree 222,217 bytes vs RF 9,365,321 bytes; recall .93899 fails one-point-loss envelope |
| Compression proposal |Pruning, ensemble reduction, distillation, supported INT8; no method run |
| Evaluation/data integrity |New pooled input-group split156,357/50,623/50,693; raw/encoded overlap0; no session/device independence claim;414 conflicting-label groups retained |
| Preprocessing |42 inputs→196 float64 CSR columns; train-only fitted numeric scaler/imputer and nominal encoder; two reproducible runs |
| Verification |47 current ML metric/preprocessing/protocol/neural/final-artifact tests;25 frozen blobs unchanged. Prior audit had56 CTest passes |
| Actual resource evidence |Separate-process single-thread cloud storage, CPU, RSS, batch1/batch256 latency; full pipeline and model-only scopes |
| Bounded neural experiment |Direct and RF-distilled MLP196→32→1,6337 active parameters each; one fixed objective pair/seed/budget; no promotion |
| Knowledge distillation |Training-only RF targets,T1,50/50 hard/soft loss; standalone student inference, no runtime teacher |
| Final research recommendation |Pruned Tree@0.6 retained; both MLPs fail fixed90%-recall/5%-FPR gate; all inference/pipeline costs measured |
| Other optimization |No RF weight pruning, quantization or custom neural runtime; native Tree pruning evidence preserved |
| Final held-out evaluation |Complete after immutable pre-test freeze:50693 rows,9 unique models/11 frozen points; selected Tree recall .91810,FPR .04732; PASS |
| Test-use status |Permanently consumed; no future selection/tuning on this cohort, no post-test model changes |
| Trusted laptop delivery |1.67MB frozen kit,9 pretrained models,preprocessor,validation-only workload; hashes/path/link/size checks before pickle load |
| C++ status |All25 frozen source/build/test/workflow blobs unchanged; no integration begun |
| Raw-PCAP/lab work |Paused; preserved historical evidence, not current prerequisites |
| C++/live inference integration |Deferred until ML results and separate feature/runtime parity gate |

[Exact freeze inventory](ml-research/CPP_FREEZE.json) · [research](ml-research/DATASET_RECOMMENDATION.md). Earlier matrices/results remain preserved on previous branches and in docs/LEGACY_FEATURE_MATRIX.md.

[Measured report and local commands](ml-research/UNSW_DATA_AUDIT.md) · [All input meanings](ml-research/UNSW_FEATURE_GUIDE.md).

[Actual baseline report](ml-research/BASELINE_RESULTS.md).

[Latest tuning and all operating-point trade-offs](ml-research/TUNING_RESULTS.md).

[Bounded neural results and Fuzzers diagnosis](ml-research/NEURAL_RESULTS.md).

[Final results, limitations and resources](ml-research/FINAL_RESULTS.md).

| Standalone C++ inference |Separate inference/ project, same179-node Tree@0.6;27 raw/32 encoded required inputs; no Python/ML runtime at inference |
| Native parity |206980 train/validation rows,90 leaves; both probabilities/prediction/leaf exact; numerical boundaries included; no consumed-test reuse |
| Capture integration |Unchanged/deferred: UNSW table fields are not interchangeable with the existing28 network features |

[Native runtime measurements, bounds and commands](ml-research/NATIVE_INFERENCE_RESULTS.md).

## Live compatibility audit,29 November2026

| Requirement | Audited status |
| --- | --- |
| Frozen UNSW27 inputs from current capture engine |0 certified full-domain drop-in fields; no numerical paired original-PCAP/prepared-row test |
| Reuse potential |8 arithmetic/protocol building blocks; record/orientation/byte/precision differences remain |
| Missing extractor categories |9 header/timing/state inputs,4 application-semantic inputs,6 cross-record history counts |
| Encrypted traffic |Outer metadata observable; HTTP depth/method/uncompressed body not reliably recoverable from passive HTTPS |
| ct_state_ttl |Original thesis defines six-rule code0..6, requiring dttl and state; not a rolling counter |
| Practical route |Maintained passive alert sensor if immediate functional IDS is primary; own28-feature ML requires separate data/training authorization |
| Current implementation |All capture and inference/model code unchanged; documentation only |

[Complete field-by-field audit, estimates, sources and proposed gates](ml-research/LIVE_COMPATIBILITY_AUDIT.md).

## Experimental Kitsune QC checkpoint (30 November2026)

| Item | Evidence/status |
| --- | --- |
| Complete raw/label alignment |764137/764137;two-reader ordered bytes,lengths,linktype,timestamps match |
| Attack labels |Single0→1 boundary;packet-indexed positive phase,individual malicious action/exposure not independently certified |
| Protocol coverage |TCP/UDP-only profile excludes89.22% positive packets;ARP/control scope needs review |
| New research candidates |All32 audited for header/context/semantic limits;none implemented or finalized |
| IPv6 |1116 observed packets,only11UDP+1105ICMPv6;no IPv6 TCP or independently proven attack labels |
| Training readiness |NO-GO for primary independent training/validation/test;no models or feature vectors generated |

[Detailed pilot and feasibility ledger](experimental/live-ids/KITSUNE_PILOT.md).Preserved college capabilities/results above are unchanged.

## AIT-LDSv2 bounded pilot (30 November2026)

| Gate | Actual evidence |
| --- | --- |
| Manageable complete raw source |343232723B PCAP via291883232B member,688941 packets;independent digest matches |
| Event/packet correspondence |Supplied TLS keys yield7672 unique attack request witnesses,208 normal;not complete packet/flow labels |
| Quality |No PCAP truncation/reversals,but55980 IP totals exceed stored frame lengths;unknown loss |
| Selection bias |Normal80/443=207/1;attack=1/7671. Current matched set not suitable for detection evidence |
| Independent groups |Eight simulated testbeds documented;one inspected,three-way both-class support unverified |
| New features/models |None implemented/selected/trained;catalogue size remains open |
| Practical next route |Isolated laptop plan with equivalent both-class logging and HTTP/HTTPS controls;not set up |

[Detailed evidence](experimental/live-ids/AIT_PILOT.md).Preserved college project behavior/results are unchanged.

## Two-VM laboratory preparation,1 December2026

| Capability | Status |
| --- | --- |
| Lightweight two guests |Configured512MiB/1vCPU each,headless Debian13;actual laptop boot/resource use pending |
| Isolation |Private host namespace,unnumbered bridge,two TAPs,no external links/routes;guard tests pass,real topology pending local verification |
| Host-side passive capture |Single target TAP,classic PCAP,16MiB/time caps;local execution pending |
| Harmless communication |Six GETs across HTTP/CA-verified HTTPS;unit/in-memory TLS tests pass,VM communication pending |
| Evidence/resources |Bounded fail-closed JSONL logs,nonce-protected smoke,capture manifest and separate sampled QEMU/collector metrics |
| New feature engine/training |None;all setup outputs remain training_eligible=false |

[Commands and cloud/local distinction](experimental/live-ids/TWO_VM_LAB.md).


## 1 December 2026 — offline dashboard

Offline prediction dashboard: implemented and cloud-tested. All 27 original UNSW inputs; 32 selected encoded features through unchanged native preprocessing. Responsive form/evidence/guide, example loading, native class/probability/timing. No live extraction compatibility claim. Server/browser memory is additional to historical native RSS. See dashboard/REPORT.md.


## 1 December 2026 — CICIDS2017 live compatibility audit

CICIDS2017 live input compatibility: research assessed, not implemented or certified. Thirty feature/family comparison rows; zero demonstrated release-row matches. Packet/count/time primitives reusable, but session membership, payload lengths and direction need a separately validated profile. Legacy flags/global size statistics excluded from first candidates. IPv4 baseline conditional; IPv6 parser support does not imply IPv6 model evidence. Existing UNSW/dashboard/capture behavior unchanged. See research/cicids-live/feature-compatibility.csv and REPORT.md.


## 1 December 2026 — bounded packet/CSV attempt

CSV-only evidence strengthened for duration/count/payload-based rates,IAT anddirectional extrema; no packet-level equivalence established. Explicit S/N mean and rates are additional cheap candidates, not admitted training inputs. Original globalmean/average fields cannot be substituted. All182 sampled rows excluded from packet-compatibility acceptance;8 additionally fail finite-rate contract. IPv6,attack coverage,producerbuild andcompleted-flow membership remain unverified. See research/cicids-live/PACKET_VERIFICATION.md.


## 2 December 2026 — Hugging Face packet/CSV pilot

New separate proposedTCPsegment whitelist:nine clean derivedfeatures verified againstreal packet/CSV pairs;notimplemented asproductionfeatures. No changes toold28capturecatalogue orUNSW27inputs. LegacyfirstFIN/RST semantics,minuteCSVtimestamps,flagcolumnshuffle,firstpayloadduplication,scientificnotationrounding andpacketrecurrences documented. IPv6/UDP/timeout/RST-only paritynotestablished. SourcePCAPng notdirectlyacceptedbyfrozenclassicreader. See research/cicids-live/HF_PACKET_VERIFICATION.md andhf-pilot/feature-parity.json.
# 2026-12-06 — CIC cohort checkpoint

The existing nine-feature sentinel-cic catalogue is unchanged. Combined admission:326 observations, including10 independently verified source-padding differences retained as clean native payload measurements.162 unresolved Wednesday packet/CSV mismatches are excluded. No trained CIC classifier, new native inference artifact or new model/resource score is available:training readiness failed. Details:research/cicids-live/cohort/REPORT.md and AUDIT.json.

## 6 December 2026 — decisive CIC context audit

The9-feature C++ schema and native inference engines are unchanged. Source-admission-v2 corrects insufficient preceding exporter-state context;266 new Wednesday benign measurements pass,0 malicious admitted. No learned CIC feature selection, trained model, C++ export or live-detection performance exists. Preserve old arithmetic evidence and all historical engines. See research/cicids-live/decisive/REPORT.md.

## 6 December 2026 — separate CSV-first research profile

Nine derived C++ features were shared between CSV preparation and the sentinel-cic TCP segment path. Legacy flags/buggy means were excluded. A frozen native LR and passive IPv4/TCP shadow scorer are implemented; unsupported, incomplete or loss-affected observations are unknown. CSV training rows are not equivalent to all live segments, and the frozen classifier fails cross-day quality targets. No expansion of the historical 28-feature or UNSW catalogues. See [final report](research/cicids-csv-first/REPORT.md).

## 7 December 2026 — selected known-family v2 runtime profile

The fixed Phase 1 comparison measured the existing nine C++-derived TCP segment features against six additional first-observed-direction counts and payload totals/maxima (15 total). The extension did not meet the roadmap's macro-family improvement rule. The selected 105-node tree uses **all and only the existing nine**, so no new capture feature was implemented. Its runtime supports checked IPv4 TCP complete handshake/first-FIN segments in passive shadow mode; UDP, IPv6, incomplete/loss-affected traffic and unsupported captures remain unknown. CSV/deployed observation membership equivalence and independent live accuracy remain unverified. See [v2 report](research/cicids-csv-first/v2/FINAL_REPORT_V2.md).
# Final demonstration status

Frozen nine-feature native tree: implemented and parity-checked. Passive libpcap IPv4 TCP capture, bounded completed-segment aggregation, unknown/loss diagnostics, live Start/Stop, visual and audible alert with mute, live process CPU/RAM, bounded SQLite history and manual classifier: implemented and fixture-tested. Actual laptop interface/capability checks and independent live detection quality: **not verified**. See [final system guide](FINAL_SYSTEM.md). Historical entries below are preserved.
