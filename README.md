# SENTINEL

The revised project goal is to compress an intrusion-detection ML model so it uses less storage, RAM and CPU, with minimal loss of detection quality. Development starts on a Linux laptop. Current work is **revised Phase 2: labelled raw-data selection**. The all28 engine has run successfully on the user’s Omarchy laptop. The labelled construction collection now has344,852 all28 rows; independent training/test readiness remains blocked. No model is trained.

The C++20 engine now supports28 selectable features for recorded PCAP and passive live inspection. Omit --features to preserve the original ten-feature output, or use --features all / an ordered name list. No model is trained. The strict reader, bounded flow/window engine and original feature formulas are reused. The new Linux sentinel-inspect tool inspects features from an existing PCAP or an explicitly authorized live interface, and measures a synthetic extraction workload. It is passive and does not implement a trained detector.

Previous code, branches, datasets outside Git and experimental reports are preserved. Current branch: revised/phase-2-dataset-selection, based on preserved revised/phase-1-traffic-analysis. phase-3/dataset-pipeline and PR#2 are historical work and remain unchanged. [Earlier specification](docs/LEGACY_PROJECT_SPEC.md) and [earlier roadmap](docs/LEGACY_IMPLEMENTATION_PLAN.md) retain the former scope.

## Current dataset decision

**Final focused check completed:** [public-data result](docs/revised/FINAL_PUBLIC_DATA_ATTEMPT.md) and [exact laptop lab requirements/read-only preflight](docs/revised/LAPTOP_LAB_SETUP.md). No validated new PCAP/label pair was obtained: corrected CIC access is503/registration; AIT range inspection found reachable files but format/probe/label gates remain. Stop repeating acquisition surveys. The practical next step is laptop preflight, then explicitly authorized isolated setup and a five-minute ground-truth pilot using the unchanged28 features. No VM/network/workload or model was run.

**Current acquisition strategy: [corrected CICIDS2017, AIT and an IPv4-first evidence gate](docs/revised/ACQUISITION_STRATEGY.md).** Stop repeated IoT-23 expansion. Public raw/label pairs remain conditional on access, lineage and independent support. Exact collision witnesses show that one-second windows omit connection context. [Three lightweight history candidates and optional outcome ratios](docs/revised/BEHAVIORAL_FEATURE_PROPOSAL.md) are design only, with explicit unmeasured cost budgets. A [small isolated lab fallback](docs/revised/ISOLATED_LAB_PLAN.md) is proposed, not executed. No new features, dataset bodies or models were added in this strategy task. The current collection and blocked readiness below are preserved.

**Latest: [dataset expansion and readiness audit](docs/revised/DATASET_EXPANSION.md).** Six labelled captures yield21,841 normal and323,011 malicious windows. Two additional normal raw PCAPs were downloaded but all21,409 windows remain quarantined because the advertised logs lack label columns. Original Somfy-01 supplies159 accepted normal IPv6 windows; malicious IPv6 and usable DDoS remain absent. Exact-feature conflicts, source bias and consumed/unverified device groups block a new independent train/validation/untouched-test split. No C++ features or source labels were changed. The linked report includes the complete local reproduction block and remaining source-access/annotation blockers.

[Complete source comparison, measured pilot and one local command block](docs/revised/RAW_DATASET_SELECTION.md). **IoT-23 v1 is the best immediate construction source**, using original PCAPs and labelled Zeek logs. A new complete Muhstik pair plus reused Hue traffic produced325,550 reproducible all28 rows:11,178 normal and314,372 malicious. Two captures, severe imbalance and no decoded IPv6 make this a plumbing pilot, not sufficient training/evaluation data. CTU-13 is unsuitable as the primary two-class raw source because full mixed PCAPs are withheld. Corrected CICIDS2017 annotations are a broader follow-up candidate. No raw captures or generated datasets are committed.

[Laptop measurement](docs/revised/LAPTOP_LIVE_RESULTS.md): user reports all28,30s,2,377 captured,2,373 processed,0.26% of one core and6.49MiB peak RAM. Four intentional unsupported exclusions reconcile the counts;99 rows include9 incomplete,1,183 snapshots are truncated with zero truncated-header errors, reported drops are zero and upstream loss is unknown. Raw logs/hardware/build are not independently verified; training_eligible=false.

## One local engine test block for Omarchy

Run from your Sentinel checkout. Package installation and the capture command use sudo on your own laptop. Only name an interface you own or are explicitly authorized to monitor. Normal browsing during an optional ten-second capture is sufficient; no attack traffic is needed. Set RUN_AUTHORIZED_LIVE=1 only when you intend to run that optional test.

```bash
set -euo pipefail
sudo pacman -S --needed base-devel cmake pkgconf libpcap python
cmake -S . -B build-inspection -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON -DSENTINEL_ENABLE_LEGACY_DATASET_TESTS=OFF
cmake --build build-inspection --parallel 2
timeout 90s ctest --test-dir build-inspection --output-on-failure
mkdir -p artifacts
RUN_DIR=$(mktemp -d artifacts/selective-XXXXXX)
./build-inspection/sentinel --list-features
timeout 180s python tools/inspection/benchmark_selective.py --binary ./build-inspection/sentinel-inspect --output "$RUN_DIR/benchmark.json"
# Set RUN_AUTHORIZED_LIVE=1 only when you want the optional passive test.
if [ "${RUN_AUTHORIZED_LIVE:-0}" = 1 ]; then
  ip -brief address
  read -r -p 'Interface you are authorized to monitor: ' IFACE
  sudo timeout 20s ./build-inspection/sentinel-inspect --authorized-interface "$IFACE" --seconds 10 --packets 100000 --features protocol,packets,mean_ip_bytes,syn_count > "$RUN_DIR/flows.csv" 2> "$RUN_DIR/live.jsonl"
  tail -n 3 "$RUN_DIR/live.jsonl"
fi
printf 'Results saved in %s\n' "$RUN_DIR"
```

The tool never enables promiscuous/monitor mode, injects traffic or attaches kernel programs. It refuses any-device capture and currently requires Ethernet link type, including Ethernet-style managed Wi-Fi. The duration/packet limits stop a busy or idle capture. No persistent capture capabilities are installed. Input/output errors return nonzero. A timeout or interrupted command is not a successful measurement.

flows.csv contains the selected one-second flow features plus audit metadata. Explicit selections use schema v2 and plan_id; omit --features for the legacy ten-column contract. inspection.jsonl contains quality counters, bounded packet samples and CPU/time/RAM measurements. Samples use the existing hexadecimal IP-address representation. Direction remains unknown per packet even though both capture directions are requested. Payload is never exported. Keep these files local and outside Git.

## Offline-only testing

The default build needs CMake3.20+, a C++20 compiler and Python3 for tests, without ML packages. It builds with SENTINEL_ENABLE_PCAP=OFF and still supports the synthetic benchmark. Enable libpcap for offline/live collection. Existing strict PCAP behavior remains available through sentinel --offline input.pcap and sentinel-inspect --offline input.pcap --samples 4. Bound offline execution with the shell timeout command. Use --quiet to discard feature CSV while retaining counters and timing.

The original sentinel --help/--version behavior is unchanged. sentinel-inspect --help documents its options. Flow/reorder stores retain4096 slots each. Synthetic inputs have at most1024 distinct flows. Live snapshots are256 bytes with a requested1MiB capture buffer. Samples are capped at16; duration at300s and synthetic/live packet count at10million.

GCC/Clang sanitizer builds use SENTINEL_ENABLE_SANITIZERS=ON and CMAKE_BUILD_TYPE=Debug. CI builds Release and ASan+UBSan with libpcap ON/OFF. Tests use synthetic files and a libpcap fixture, not real interfaces. Archived dataset/ML tests remain available through SENTINEL_ENABLE_LEGACY_DATASET_TESTS=ON but are outside current revised validation and are not run by its CI. The new standard dataset.v2_pilot test uses stdlib-only fixtures and never imports model-fitting modules.

## Dataset and feature research

The [complete four-dataset comparison](docs/revised/DATASET_FEATURE_COMPARISON.md) includes419 non-label fields, original-method/reference-code caveats and a proposed48-feature engineering ceiling. CIC IoT-DIAD2024’s AD flow track is the conditional best fit; N-BaIoT’s native115-feature release is the weakest primary fit for this live pipeline. No native CSV vector has passed paired replay. This earlier comparison predates the now-implemented selective engine; no model is trained. The user’s537-packet TShark observation is documented separately from C++ parity/resource measurements.

The preserved [DIAD validation decision](docs/revised/DIAD_VALIDATION_DECISION.md) now places native DIAD CSV adoption on hold: the official download is registration-gated and original producer/pair provenance remains unavailable. A cached raw-to-labelled-feature smoke check regenerated8,541 windows reproducibly, with no training. Its28-feature implementation catalogue is now implemented;20 earlier candidates remain deferred. [Selective C++ design](docs/revised/SELECTIVE_FEATURE_ENGINE.md) is preserved, and the implementation now calculates only requested outputs/dependencies. Six independent IPv4/IPv6 cases passed for the existing ten features.

## Selective engine implementation

[Implementation, exact formulas and usage](docs/revised/SELECTIVE_FEATURE_IMPLEMENTATION.md) · [Actual performance and validation](docs/revised/SELECTIVE_FEATURE_RESULTS.md)

The28-feature catalogue includes the original ten, IP version, directional counts/bytes, IP-size dispersion, gap statistics and nine TCP flag counters. Users select only the inputs they require. Optional statistics are bounded and allocated only when needed; disabled calculations are verified by instrumentation. The old v1 output remains byte-compatible, and explicit selections use v2. The archived dataset builder intentionally rejects v2. A bounded pilot bridge now verifies exact packet/window/legacy-feature projection before carrying its audited labels to all28 C++ values. It does not relax quarantine or define a training split. The next task is adequate independent normal/attack groups and labelled IPv6 evidence.

## Historical results and next step

The cloud synthetic benchmark measured median CPU0.271637s for one million decoded/aggregated packets versus0.024934s for decoding alone, with feature-mode median peak RSS2244KiB. These numbers include synthetic generation and feature CSV formatting to a discard stream. They exclude network collection and are not laptop measurements or detection-quality results.

This workspace has no effective or bounding capture capabilities, so no cloud interface was opened. The user has completed one all28 laptop run, recorded above. Repeated idle/busy-load behavior, exact build/hardware and raw logs remain useful follow-up measurements; do not treat the light workload as a throughput limit.

- [Revised project specification](docs/PROJECT_SPEC.md)
- [Revised roadmap and acceptance criteria](docs/IMPLEMENTATION_PLAN.md)
- [Available fields, feature costs and reuse review](docs/revised/NETWORK_TRAFFIC_ANALYSIS.md)
- [Measurements, test evidence and local checklist](docs/revised/MEASUREMENTS.md)
- [Progress](docs/PROGRESS.md), [feature matrix](docs/FEATURE_MATRIX.md), [decisions](docs/DECISIONS.md)
- [Preserved earlier ML results](docs/ML_FEASIBILITY.md)

No new dataset acquisition, model training, compression, eBPF or dual-model inference is implemented in revised Phase1.
