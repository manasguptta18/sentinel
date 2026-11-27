# Revised feature matrix

| Component or requirement | Revised Phase 1 status |
| --- | --- |
| Objective and laptop-first roadmap | Updated; historical specification/roadmap preserved |
| C++20 decoder, normalized packets, bounded flows/windows | Reused unchanged with existing regressions |
| Existing ten feature formulas and original CLI | Unchanged |
| Available libpcap fields and cost classes | Documented in revised/NETWORK_TRAFFIC_ANALYSIS.md |
| Strict offline inspection | Reuses existing reader; exact CSV parity tested |
| Minimal passive Linux live inspection | Implemented; control/error paths simulated, real laptop capture pending |
| CPU, RAM and processing-time measurements | Actual repeated cloud synthetic benchmark committed; laptop measurements pending |
| Authorized-interface/time/packet limits | Enforced and tested; no any-device capture |
| Dataset selection and training | Outside Phase 1; no new dataset or project model |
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
