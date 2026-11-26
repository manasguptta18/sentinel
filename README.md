# SENTINEL

SENTINEL is a college engineering project to detect network intrusions in real time on resource-constrained Linux devices. Its planned C++20 engine will share flow-window feature extraction across offline datasets, live libpcap capture, and passive eBPF monitoring.

Phase 1 provides a dependency-free CLI foundation and design documents. The executable supports help and version output. Packet processing starts in Phase 2.

## Build and test

Use a C++20 compiler, CMake 3.20 or later, and a supported build tool such as GNU Make. From the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/sentinel --help
./build/sentinel --version
```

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
