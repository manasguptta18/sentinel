# Project specification

SENTINEL observes network traffic on a Linux device and emits timely security alerts while enforcing resource limits. The target use case is a low-power host or edge device monitoring an explicitly selected interface. Evaluation compares detection quality, processing cost, and coverage across fixed and adaptive inference configurations.

## Required system behavior

1. The C++20 core consumes offline raw captures, live libpcap packets, and compact kernel-side metadata from XDP ingress and an egress hook. Every deployment reports its actual interface and directional coverage.
2. The parser normalizes packet metadata for bounded, multithreaded five-tuple aggregation and windowed feature export. Offline and live paths use identical feature formulas, timestamps in the same units, and window policy. Feature parity is a release gate.
3. An offline dataset builder extracts features from public raw PCAPs and transfers independently auditable labels. It retains original labels and evidence. Session-level partitioning keeps related sessions, rotations, and repeated captures from leaking between folds.
4. Python trains lightweight and detailed models and evaluates feature selection, dimensionality reduction, pruning, and quantization. ONNX Runtime runs versioned artifacts with identical input ordering, transformations, and units.
5. A confidence-based cascade escalates selected windows to the detailed model. Resource control limits CPU and memory use and exposes when policy skips work or coverage declines. Alerts report evidence and model version without carrying packet payloads.
6. All sources and pipeline stages report observable loss, known exclusions, incomplete windows, and unavailable counters. Queues and flow tables have hard capacity. Monitoring preserves normal packet forwarding.
7. Benchmarks document captured workloads, target hardware, run configurations, commands, raw measurements, and quality-versus-cost tradeoffs. Security testing uses authorized isolated environments.

## Phase 1 boundary

Deliver a tested C++20/CMake scaffold, environment and dataset research, and a design with measurable milestones. Subsequent milestones implement collection, features, training, inference, alerting, and benchmarks. Target hardware and production operating thresholds are pending.

## Dataset and feasibility checkpoint

Phase 3 constructs labelled windows with the existing C++ engine and packet observer. Python imports original labels, matches packet tuples and exact times to connection intervals, applies coverage corrections and records provenance. Incomplete, conflicting, ambiguous and unmatched evidence is quarantined.

Before live/concurrent and kernel networking milestones, evaluate fixed baseline classifiers only when independent session/device/capture groups support train, validation and test. Compare the four-feature Eco and ten-feature Precision candidates. A blocked result must report missing support and retain the gate, with no scientific performance claim from synthetic fixtures or random row splits.


## Current feasibility evidence

Phase3 now reports a fixed, independently grouped real-device experiment and its negative generalization outcome. An experiment can be correctly implemented while failing the detection objective. The current feature schema has not demonstrated acceptable false-positive behavior on held-out benign devices. Preserve the consumed test and require new independent data before subsequent model/feature selection. Phase4 remains out of scope.
