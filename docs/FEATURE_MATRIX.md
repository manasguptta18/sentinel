# Feature matrix

| Requirement | Phase 1 state | Implementation phase |
| --- | --- | --- |
| C++20 engine | Offline C++20 library and CLI compiled and tested | 1 foundation, 2 engine |
| Offline PCAP processing | Streaming classic-PCAP reader implemented and tested | 2 |
| Live collection with libpcap | Interface and parity approach designed | 4 |
| XDP/eBPF and TC egress | Kernel checks and passive-hook design recorded | 5 |
| Incoming and outgoing visibility | Direction semantics and verification planned | 4, 5 |
| Five-tuple flow aggregation | Canonical bidirectional key, VLAN-domain isolation and capped flow-window map tested | 2 |
| Window-based feature extraction | Shared v1 finalizer, event-time windows and deterministic export tested | 2 |
| Bounded queues and multithreading | Single-worker bounded reorder and flow stores implemented, with multithreading pending | 4 |
| Custom datasets from public labeled raw PCAP | Pinned real pilot, C++ extraction, packet-label joins, quality quarantine, evidence audit and grouped split planner implemented | 3A |
| Shared training/live feature logic | C++ finalizer and packet-observer interface tested offline, with live parity pending | 2, 4, 5 |
| Python ML training | Four baseline estimators and both feature tiers implemented and contract-tested, with grouped real results showing poor held-out generalization | 3B, 6 |
| Feature selection and dimensionality reduction | Comparison planned | 6 |
| Pruning and quantization | Comparison planned | 6 |
| ONNX Runtime and two models | Artifact interface and parity gate designed | 6 |
| Confidence cascade | Escalation and abstention policy designed | 7 |
| Adaptive CPU and memory | Budget and controller plan documented | 7 |
| Real-time security alerts | Alert metadata and latency target designed | 7 |
| Explicit loss and incomplete-analysis reporting | Offline exclusions, rejections, loss, corrections and reconciled completion counters tested | 2, 3, 4, 5, 7 |
| Preserve network operation | Passive design and isolated validation planned | 4, 5, 8 |
| Reproducible benchmarking | Protocol documented | 8 |
