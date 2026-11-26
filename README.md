# SENTINEL

SENTINEL is a college engineering project to detect network intrusions in real time on resource-constrained Linux devices. Its planned C++20 engine will share flow-window feature extraction across offline datasets, live libpcap capture, and passive eBPF monitoring.

Phase 2 implements a bounded single-worker offline core with strict packet decoding, bidirectional flow windows, deterministic features, and explicit coverage reporting. The CLI also supports help and version output.

## Build and test

Use a C++20 compiler, CMake 3.20 or later, Python 3 for tests, and a supported build tool such as GNU Make. From the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/sentinel --help
./build/sentinel --version
```

## Offline processing

Install libpcap development files (libpcap 1.5.1 or later) and pkg-config for the optional reader. Debian supplies these through `libpcap-dev` and `pkg-config`.

```sh
cmake -S . -B build-pcap -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON
cmake --build build-pcap --parallel 2
ctest --test-dir build-pcap --output-on-failure
./build-pcap/sentinel --offline input.pcap > features.csv 2> coverage.jsonl
./build-pcap/sentinel --offline input.pcap --max-flows 1024 --max-reorder 1024 > bounded.csv 2> bounded.jsonl
```

The reader streams seekable Ethernet classic PCAP 2.4 with microsecond or nanosecond timestamps in either byte order. Features use one-second event-time windows and 100 ms lateness. Supported headers include IPv4 options, IPv6 Hop-by-Hop/Routing/Destination/AH extensions up to eight total, TCP, UDP, and up to two VLAN tags. Fragments that could contain supported traffic are rejected with a coverage correction. Clearly non-IP Ethernet and resolved non-TCP/UDP protocols, including ARP and ICMP, are counted as intentional exclusions. Payload truncation is usable when required headers and original length suffice. The decoder checks header structure and lengths.

Each CSV row carries schema, window start, canonical endpoints, observation domain, completeness and the ten ordered float32 features. Addresses are fixed-width lowercase network-order hex, with IPv4 in the first four bytes. Direction is unknown for this offline profile. Observation domain 0 identifies untagged Ethernet. Tagged frames use a deterministic VLAN-stack domain so equal tuples on different VLANs remain separate. The domain encoding is specified in [the feature schema](docs/FEATURE_SCHEMA.md).

Keep the diagnostics with the CSV. Apply coverage corrections to already exported windows and check the final summary and process exit code before using the output. First and last observed windows are conservatively incomplete. Actual rejection or loss marks subsequent rows incomplete. Intentional profile exclusions leave supported-flow completeness intact. Upstream capture loss is reported as unknown. See [the offline architecture](docs/ARCHITECTURE.md) for correction scope and stream semantics.

The adapter also accepts a synchronous optional PacketObserver callback for successfully decoded packets in original record order. It preserves timestamps, original endpoint orientation, observation domain and source sequence before aggregation admission. Phase 3 exports this evidence with --packet-events for packet-level label joins while keeping label policy outside the offline core.

The default build keeps the reader disabled and provides an actionable error when offline processing is requested. Enable AddressSanitizer and UndefinedBehaviorSanitizer on GCC/Clang with `-DSENTINEL_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=Debug`. Tests generate small benign PCAPs in temporary directories and cover enabled and disabled reader paths.

## Project documents

| Document | Contents |
| --- | --- |
| [Project specification](docs/PROJECT_SPEC.md) | Scope, invariants, and operational requirements |
| [Architecture](docs/ARCHITECTURE.md) | Offline and live paths, observability, and resource bounds |
| [Dataset research](docs/DATASET_RESEARCH.md) | Candidate sources, label joins, audit, and splits |
| [Feature schema](docs/FEATURE_SCHEMA.md) | Proposed input fields, window semantics, and model features |
| [Implementation plan](docs/IMPLEMENTATION_PLAN.md) | Milestones and measurable gates |
| [Feature matrix](docs/FEATURE_MATRIX.md) | Requirement coverage and implementation status |
| [Progress](docs/PROGRESS.md) | Environment inventory, test evidence, and next task |
| [Benchmarks](docs/BENCHMARKS.md) | Measurement protocol and result status |
| [Decisions](docs/DECISIONS.md) | Design choices and their rationale |

Repository guidance lives in [AGENTS.md](AGENTS.md).

## Acceptance validation and CI

The acceptance suites independently check ordinary exclusions against supported-flow coverage, VLAN isolation, original packet identities, on-disk record framing, counter reconciliation, caller stream formatting, timestamp boundaries, bounded-store stress, and failed output sinks. The original golden fixtures and CLI regressions also run.

GitHub Actions defines a four-job Release/ASan+UBSan matrix with libpcap enabled and disabled on Ubuntu 24.04. The checkout action is pinned, credentials are not persisted, and tests use synthetic local fixtures. From a checkout with the dependencies above:

```sh
set -eu
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
for pcap in OFF ON
do
    cmake -S . -B "build-release-$pcap" -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP="$pcap"
    cmake --build "build-release-$pcap" --parallel 2
    ctest --test-dir "build-release-$pcap" --output-on-failure
    cmake -S . -B "build-sanitized-$pcap" -DCMAKE_BUILD_TYPE=Debug -DSENTINEL_ENABLE_PCAP="$pcap" -DSENTINEL_ENABLE_SANITIZERS=ON
    cmake --build "build-sanitized-$pcap" --parallel 2
    ctest --test-dir "build-sanitized-$pcap" --output-on-failure
done
```

Diagnostic schema sentinel.offline-diagnostics.v2 requires exit status 0, read_complete=true and output_complete=true for a successful export. Complete flags and incomplete_rows describe row state at emission. Apply subsequent coverage corrections before accepting any row for training or evaluation. Rejected and excluded reason counts are separate.

## Dataset construction and real ML feasibility

Phase 3 now has an independently grouped real-device experiment. Validation selected Precision Logistic Regression, but held-out test macro-F1 was 0.4206 with 29.69% benign false positives. The current schema has not demonstrated useful generalization. [Measured results, per-group evidence and recommendations](docs/ML_FEASIBILITY.md) explain the negative result. Phase 4 remains closed.

The [extended acquisition lock](datasets/iot23-feasibility.lock.json) uses the publisher-authorized IoT-23 distribution. Its dataset-root README declares CC-BY-2.0 and Zenodo declares CC-BY-4.0. Preserve attribution to Garcia, Parmisano and Erquiaga and the original notices. Screening rejects the entire truncated Echo and scenario42 sources. Five independently documented devices remain usable. The earlier four-capture pilot and blocked reports are preserved as historical checkpoints.

C++ supplies every feature value and window assignment. Python retains exact label/source evidence, applies coverage corrections and quarantines uncertain observations. A missing duration becomes a point interval only when original packet counts explicitly sum to one. Duplicate singleton observations, overlaps, unknown labels, missed_bytes and incomplete coverage remain excluded. Already incomplete windows are counted as coverage_incomplete without unnecessary label joins.

From a fresh checkout with C++20, CMake, pkg-config, libpcap development files and Python3.11+ available:

```sh
set -eu
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
python3 -m venv .venv
.venv/bin/python -m pip install -r tools/dataset/requirements.txt
cmake -S . -B build-pcap -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON -DPython3_EXECUTABLE="$PWD/.venv/bin/python"
cmake --build build-pcap --parallel 2
ctest --test-dir build-pcap --output-on-failure
mkdir -p artifacts
timeout 1200 .venv/bin/python tools/dataset/acquire.py --lock datasets/iot23-feasibility.lock.json --output data/iot23-feasibility --max-download-mib 640
timeout 480 .venv/bin/python tools/dataset/screen.py --manifest data/iot23-feasibility/manifest.json --engine ./build-pcap/sentinel --output data/iot23-feasibility/evaluation.manifest.json --report artifacts/screening.json
timeout 1800 .venv/bin/python tools/dataset/resume.py --manifest data/iot23-feasibility/evaluation.manifest.json --engine ./build-pcap/sentinel --output artifacts/iot23-v2 --cache artifacts/session-cache --session-timeout 300
timeout 60 .venv/bin/python tools/dataset/protocol.py --dataset artifacts/iot23-v2/dataset.csv --assignments datasets/protocols/iot23-v2-assignments.json --output artifacts/iot23-v2/protocol.json
timeout 180 .venv/bin/python tools/dataset/evaluate.py --dataset artifacts/iot23-v2/dataset.csv --protocol artifacts/iot23-v2/protocol.json --output artifacts/evaluation-v2
timeout 60 .venv/bin/python tools/dataset/audit_features.py --dataset artifacts/iot23-v2/dataset.csv --protocol artifacts/iot23-v2/protocol.json --output artifacts/evaluation-v2/shortcuts.json
```

Acquisition reuses verified complete files and supports checked HTTP-range resumption of partials. The 640MiB option is explicit; the original default remains32MiB. Maximum expanded files are512MiB, XZ decoder memory128MiB, and acquisition has a hard1GiB aggregate ceiling. No malware executables are requested.

Generation and evaluation outputs require new paths. A failed later session preserves successful content-addressed checkpoints. Reuse the same cache on retry. Assembly retains a separate audit.sqlite and original C++ sidecars for each session. Source paths in manifest snapshots retain their acquisition-root base. Raw captures and all generated artifacts stay outside Git.

The frozen protocol uses whole device/session/capture/digest components. It selects models on equal-group validation macro-F1 and persists selection before opening test features. Deterministic group/class hash sampling bounds training to200,000 rows. Validation/test are unsampled and have explicit per-partition200,000-row memory guards, with predictions batched4096 at a time. Larger evaluation inputs fail explicitly. The old train.py CLI preserves blocked-pilot reporting and directs ready experiments to the frozen-protocol entry point.

Eco selects protocol, packets, ip_bytes and minor_direction_fraction. Precision selects all ten schema features. Addresses, ports, IDs, timestamps and labels remain outside predictors. Logistic Regression preprocessing fits training data only. No test tuning or advanced optimization is performed. Reproducing the fixed experiment is not a new independent evaluation; future changes require a new untouched test collection.

The four core CI configurations and dedicated pinned-dependency dataset job use synthetic fixtures, including freeze ordering, group leakage, deterministic capped sampling, resumable checkpoints, source framing rejection and singleton label evidence. Synthetic scores test software contracts only. The [original pilot report](docs/DATASET_QUALITY.md), [new quality report](docs/reports/iot23-v2-quality.json), [selection](docs/reports/iot23-v2-selection.json), [test results](docs/reports/iot23-v2-results.json) and [implementation plan](docs/IMPLEMENTATION_PLAN.md) record scientific status and remaining limits.
