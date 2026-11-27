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
