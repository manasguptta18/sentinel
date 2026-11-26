# Feature matrix

| Requirement | Phase 1 state | Implementation phase |
| --- | --- | --- |
| C++20 engine | CLI scaffold compiled and tested | 1 foundation, 2 engine |
| Offline PCAP processing | Adapter designed | 2 |
| Live collection with libpcap | Interface and parity approach designed | 4 |
| XDP/eBPF and TC egress | Kernel checks and passive-hook design recorded | 5 |
| Incoming and outgoing visibility | Direction semantics and verification planned | 4, 5 |
| Five-tuple flow aggregation | Proposed key and limits documented | 2 |
| Window-based feature extraction | Proposed v1 schema documented | 2 |
| Bounded queues and multithreading | Ownership, barriers and capacity policy designed | 4 |
| Custom datasets from public labeled raw PCAP | Sources compared and join/split plan documented | 3 |
| Shared training/live feature logic | One C++ finalizer specified | 2, 4, 5 |
| Python ML training | Grouped training and calibration planned | 6 |
| Feature selection and dimensionality reduction | Comparison planned | 6 |
| Pruning and quantization | Comparison planned | 6 |
| ONNX Runtime and two models | Artifact interface and parity gate designed | 6 |
| Confidence cascade | Escalation and abstention policy designed | 7 |
| Adaptive CPU and memory | Budget and controller plan documented | 7 |
| Real-time security alerts | Alert metadata and latency target designed | 7 |
| Explicit loss and incomplete-analysis reporting | Reason taxonomy and accounting approach designed | 2, 3, 4, 5, 7 |
| Preserve network operation | Passive design and isolated validation planned | 4, 5, 8 |
| Reproducible benchmarking | Protocol documented | 8 |
