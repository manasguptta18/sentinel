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
