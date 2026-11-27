# Revised feature matrix

| Component or requirement | Current revised status |
| --- | --- |
| Objective and laptop-first roadmap | Updated; historical specification/roadmap preserved |
| C++20 decoder, normalized packets, bounded flows/windows | Reused unchanged with existing regressions |
| Existing ten feature formulas and original CLI | Unchanged |
| Available libpcap fields and cost classes | Documented in revised/NETWORK_TRAFFIC_ANALYSIS.md |
| Strict offline inspection | Reuses existing reader; exact CSV parity tested |
| Minimal passive Linux live inspection | Implemented; fixtures tested and user reports successful all28 laptop capture, raw logs/build identity pending |
| CPU, RAM and processing-time measurements | Cloud benchmarks preserved; user-reported all28 laptop0.26% CPU/6.49MiB RAM recorded with workload/coverage limits |
| Authorized-interface/time/packet limits | Enforced and tested; no any-device capture |
| Dataset selection and training | Revised Phase2 raw selection active; small IoT-23 all28 pilot verified, no model trained |
| Model compression | Future work after a credible baseline |
| eBPF, dual models and adaptive IDS infrastructure | Outside revised scope |

[Historical feature matrix](LEGACY_FEATURE_MATRIX.md).

## Documentation-only dataset research extension

| Item | Status/evidence |
| --- | --- |
| Four candidate datasets and two DIAD tracks | Audited;419 non-label names with per-column methods/uncertainties in revised/dataset-comparison |
| Original-calculation reproducibility | Incomplete; producer versions/settings and paired replay unresolved. No certified native vectors. |
| Existing10 C++ features | Unchanged; own versioned schema, not interchangeable with similarly named native columns |
| User laptop field availability | User reported537 TShark packets and32 named observed fields; no C++ parity/resource evidence inferred |
| Additional feature proposal |48-candidate ceiling including existing10; documentation only, implementation/cost validation pending |
| Dataset recommendation | Conditional DIAD AD flow; N-BaIoT native115 least suitable primary live-pipeline candidate |
| Model training/compression | Not performed in revised Phase1 |

See [full audit](revised/DATASET_FEATURE_COMPARISON.md), which distinguishes field ingredients, calculability and verified native equality.

## DIAD paired-validation checkpoint

| Item | Current evidence |
| --- | --- |
| Official DIAD documentation | Retrieved;84-column AD flow table, generic CIC license FAQ and registration gate recorded |
| Original generating revision/configuration and paired sample | Not established/obtained; native adoption on hold |
| Native empirically verified feature columns |0/77 nonidentifier candidates; Protocol6/17 is a static primitive only |
| Existing own-schema IPv4/IPv6 | Six synthetic TCP/UDP/extension cases pass for all10 features; real smoke captures are IPv4 only |
| Own-schema raw-labelled fallback | Two cached sessions,8,541 accepted windows; repeated bytes and historical subset identical;23 malicious windows, not new ML evidence |
| Initial practical catalogue |28 own-schema features:10 existing,18 pending;20 of earlier48 deferred |
| Model-specific selective computation | Design complete; runtime implementation pending |
| Model training / new production features | Not performed |

[Decision/evidence](revised/DIAD_VALIDATION_DECISION.md), [C++ design](revised/SELECTIVE_FEATURE_ENGINE.md).

## Implemented selective extraction,28 November2026

| Capability | Status |
| --- | --- |
| Catalogue28 /18 additions | Implemented with independent hand-derived feature/flag tests |
| Original10 default | Preserved; CSV/diagnostic/packet-sidecar byte comparisons with pre-change executable |
| Ordered user/future-model selection | CLI --features and C++ Plan API; invalid/duplicate/empty/deferred selections rejected |
| Selective work and memory | Optional columns/pool only when needed; updater instrumentation; bounded by flow capacity |
| Shared offline/live formulas | Same decoder, plan and finalizer; IPv4/IPv6 options/extensions and simulated-live equality tested |
| Release/sanitizer × PCAP ON/OFF |12 CTest cases/configuration; PCAP-specific subtests skipped when disabled |
| CPU/RAM/throughput | Actual identical mixed-PCAP benchmark; raw repetitions in revised/selective-engine |
| Real laptop live selected-feature validation | Pending authorized laptop execution; no cloud interface opened |
| Dataset ingestion /training | V2 adaptation and sufficient independent labelled raw data remain next; no model trained |

[Implementation](revised/SELECTIVE_FEATURE_IMPLEMENTATION.md), [measured results](revised/SELECTIVE_FEATURE_RESULTS.md). Earlier feature/design entries above are dated historical checkpoints.

## Revised Phase2 raw selection

| Item | Status |
| --- | --- |
| Public raw-source comparison/licensing | Documented with authoritative sources in revised/RAW_DATASET_SELECTION.md |
| Authentic small source sample | New Muhstik3-1 PCAP + original labels + README, pinned; Hue cache reused |
| All28 labelled construction pilot |325,550 accepted rows; exact packet/window/ten-feature projection; deterministic repeated hash |
| Quality/quarantine |6,151/331,701 windows excluded, no relaxed rules; full counters/hashes committed |
| Independent train/validation/test support | Insufficient; no splits or training, consumed tests preserved |
| Labelled IPv6 data | Unverified; decoded sample entirely IPv4, software IPv6 tests preserved |
| Regression/CI |13/13 local CTest checks each Release/sanitizer ×PCAP ON/OFF; branch added to CI |

## Expanded raw-data audit

| Requirement | Measured status |
| --- | --- |
| Expanded all28 labelled data |344,852 rows from six original labelled captures; no feature changes |
| New normal acquisition | Two complete dated PCAP/log/README sets;21,409 generated windows entirely quarantined for absent labels |
| Accepted behavior diversity | Scanning, C&C/Torii and unspecified Attack; zero accepted DDoS/brute-force/exploit coverage |
| Native labelled IPv6 |159 normal windows/353 packets from Somfy-01; malicious support unverified |
| Pattern/bias audit |32,851 unique input vectors;28 both-label vectors, severe source/class imbalance documented |
| Independent splits | Blocked, null assignments; device uncertainty and consumed groups retained |
| Tests |14/14 local CTest cases per Release/sanitizer ×PCAP configuration |
| Training | Not authorized or performed; source/diversity/holdout gates remain |

Full evidence and next source requirements: revised/DATASET_EXPANSION.md.

## Acquisition strategy/proposed behavioral context

| Item | Status |
| --- | --- |
| Corrected CIC2017 | Code/provenance inspected; complete paired raw/label validation pending; index503/raw registration observed |
| AIT enterprise raw data | New authoritative metadata/labelling inspection; eight configured testbeds; large archives/heuristics/license gates |
| Existing28 features and data | Unchanged, previous readiness remains blocked |
| Collision mechanism | Two original same-capture witnesses verify lost context across one-second boundaries; no universal label verdict |
| Three host-history candidates | Proposal only: SYN count, distinct destination IPs/services over10s |
| Refusal/no-response ratios | Conditional later proposal; sequence/ACK normalization and mature-cohort semantics required |
| Proposed cost |416KiB first-stage logical state,928KiB with outcomes under stated layout assumptions; no measured CPU/RSS |
| IPv4-first baseline | Credible in principle with fresh independently grouped labels and narrow scope; no training now |
| Isolated lab | Proposed only, no network or workload executed |

Evidence and limitations: revised/ACQUISITION_STRATEGY.md.

## Final focused source attempt

| Item | Status |
| --- | --- |
| Corrected CIC2017 |Final check503/index, registration/raw; no pair |
| AIT archive access |Exact HTTP206 ZIP64 metadata/member access verified, not generally inaccessible |
| Suitable complete paired sample |Not obtained; no prefix or unverified label admitted |
| Engine/catalogue/data |Unchanged28; no training or label-policy changes |
| Local lab requirements |Finalized in revised/LAPTOP_LAB_SETUP.md; hardware not yet verified |
| Lab execution |None; next preflight then authorized five-minute pilot |
