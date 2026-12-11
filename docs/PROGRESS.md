# Progress

Current milestone: final179-node Tree@0.6 freeze and held-out evaluation complete; recall91.81%/FPR4.73% PASS. Test permanently consumed; C++ unchanged. C++ is frozen at GitHub a53714c. Read ml-research/DATASET_RECOMMENDATION.md; all earlier entries below are preserved historical work.

## 2026-11-25 · Phase 1

The C++20 CLI foundation, test harness, dataset comparison and design are complete. No kernel programs were attached, no live capture was opened, and no dataset archives were downloaded. CMake was installed without root in a workspace-local Python virtual environment. No system packages were changed.

## Development environment

| Check | Observed |
| --- | --- |
| Distribution and kernel | Debian GNU/Linux 13.7 (trixie), Linux 6.18.57 |
| CPU | x86_64, AMD EPYC 9V74, three logical CPUs visible, cgroup CPU quota equivalent to two logical CPUs |
| RAM and disk | 9.7 GiB visible RAM, 9.2 GiB available at inspection, 8 GiB cgroup memory limit, zero swap, about 7.5 GiB free in the workspace |
| Build tools | GCC/G++ 14.2.0, GNU Make 4.4.1, Git 2.56.1, Python 3.12.14, pkg-config 1.8.1, GNU readelf 2.44. CMake and CTest 3.31.6 from the workspace venv. |
| Other development tools | ip/tc from iproute2 6.15.0. Clang, Clang++, Ninja, bpftool, tcpdump, ethtool, LLVM objdump and perf absent from PATH. UAPI `linux/bpf.h` present, matching kernel build tree absent from its standard path. |
| eBPF | `CONFIG_BPF=y` and `CONFIG_BPF_SYSCALL=y`. JIT disabled. Effective and bounding capability masks zero. Seccomp filter mode active. `kernel.unprivileged_bpf_disabled=0` alone says little about access to networking hooks. Loading untested. |
| XDP | Two visible Ethernet NICs use virtio-net. Native and generic XDP attachment unverified. AF_XDP sockets disabled by `CONFIG_XDP_SOCKETS`; passive XDP metadata monitoring has separate requirements. |
| TC egress | `CONFIG_NET_SCHED=y`, `CONFIG_NET_XGRESS=y`, `CONFIG_NET_INGRESS=y`, `CONFIG_NET_EGRESS=y`. Legacy BPF classifier/act path unavailable in the visible kernel config (`NET_CLS_BPF` and `NET_CLS_ACT` disabled, ingress qdisc symbol absent). TCX has the upstream config prerequisites and is untested at runtime. |
| BTF and bpffs | `CONFIG_DEBUG_INFO_BTF` disabled. No `/sys/kernel/btf/vmlinux`. The standard running-kernel BTF path for CO-RE is unavailable. `/sys/fs/bpf` is a directory on read-only sysfs, with no bpffs mounted there. |
| libbpf | Runtime `libbpf.so.1`, package 1.5.0-3. Headers and pkg-config metadata absent. |
| libpcap | No loader-cache entry, pkg-config metadata, or standard headers. `CONFIG_PACKET=y`, but this session lacks capture capabilities. Offline parsing will need a libpcap development dependency. |

Evidence came from `uname -srmo`, `/etc/os-release`, `lscpu`, `free -h`, `df -h`, cgroup files, `/proc/self/status`, `/proc/config.gz`, `findmnt`, `pkg-config`, `ldconfig -p`, `dpkg-query`, tool version output, and read-only sysfs inspection. Upstream evidence for TCX build guards and CO-RE/AF_XDP interpretation is linked below. [Linux 6.18 TCX header](https://github.com/torvalds/linux/blob/v6.18/include/net/tcx.h) [Kernel libbpf overview](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) [Kernel AF_XDP documentation](https://docs.kernel.org/networking/af_xdp.html)

## Build and test evidence

From the repository root:

```sh
python3 -m venv /workspace/work/sentinel-build-tools
/workspace/work/sentinel-build-tools/bin/python -m pip install 'cmake==3.31.6'
export PATH="/workspace/work/sentinel-build-tools/bin:$PATH"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/sentinel --version
```

CMake identified GCC 14.2.0. The build used `-std=c++20` and completed with no compiler diagnostics. All five CTest cases passed. They cover default, help and version output, invalid options and extra arguments, checking exit status and both output streams. The version command printed `SENTINEL 0.1.0`.

## Open items and handoff

- Add the offline libpcap dependency, streaming reader, normalized packet interface, and golden synthetic fixtures in Phase 2.
- Select a reference low-resource target. Confirm BTF, XDP attach modes, TC/TCX egress, libpcap duplex visibility, privileges and network pass-through there during their respective milestones.
- Verify file-use terms and exact PCAP/label alignment before accepting an IoT-23 pilot. Audit class and group support, the proposed schema, and resource targets before making claims about detection performance.

## 2026-11-26 · Phase 2 Offline Core

Phase 2 implements the streaming offline reader, versioned normalized packet interface, strict bounded header decoder, canonical bidirectional flow keys, capped single-worker flow windows, event-time reordering, deterministic float32 CSV export and explicit rejection/coverage diagnostics.

The remote development branch already contained capture foundation commit 4f9cb692936264efea38231d272788519abc0513. Its CMake setting and packet representation were imported into a separate local worktree at /workspace/sentinel-phase2 before implementation. The original Phase 1 checkout and bundle were preserved. The published implementation extends the remote development head through the authenticated manasguptta18 GitHub plugin. Local worktree commits use the preserved local Phase 1 history, so local and published commit IDs differ while the final trees are checked for equality.

### Verification evidence

GCC 14.2.0, CMake/CTest 3.31.6 and Python 3.12.14 were used. libpcap 1.10.5 Debian packages were extracted under /workspace/work/pcap-prefix for user-space builds. The local pkg-config prefix points there and omits an unused static-only dbus development requirement. System packages and authentication settings were unchanged.

| Configuration | Observed result |
| --- | --- |
| Release, libpcap disabled | 7/7 CTest cases passed |
| Release, libpcap enabled | 7/7 CTest cases passed |
| Debug, libpcap enabled, ASan + UBSan | 7/7 CTest cases passed, no sanitizer diagnostics |
| Debug, libpcap disabled, ASan + UBSan | 7/7 CTest cases passed, no sanitizer diagnostics |
| Missing libpcap pkg-config metadata | Configuration failed with dependency/install/disable instructions as expected |

The five original CLI tests passed in each configuration. The core test performs 15,300 checks covering valid/truncated/malformed Ethernet, IPv4/IPv6 TCP/UDP, VLANs, options/extensions, fragments, unsupported link/protocol, timestamp limits, deterministic randomized decoder inputs, canonical flow identity, domain/protocol separation, exact features, out-of-order data, duplicates, boundary windows, late corrections, both capacity failures, slot reuse, checked accumulator overflow, EOF, empty input, output failure and rounding mode.

Enabled integration tests perform 78 checks using generated classic PCAP fixtures in both byte orders and microsecond/nanosecond precision. They compare exact golden features and completeness, repeat full runs for byte-identical CSV and diagnostics, verify canonical row order, exercise all four IP/transport combinations, safe payload truncation, fragment/header rejection, lateness, flow/reorder limits, EOF and empty captures, corrupt/unsupported inputs, missing files and CLI validation. Disabled integration tests check the dependency error and CLI argument validation.

### Operational limits and next milestone

The implementation accepts seekable Ethernet classic PCAP 2.4 with snaplen up to 262144 bytes, IPv4 options, up to eight supported IPv6 extension headers, and up to two VLAN tags. Fragment reassembly, checksum verification and TCP stream reconstruction are outside the header-feature profile. All parser exclusions and capacity losses are visible in diagnostics. After a quality failure, subsequent rows are conservatively incomplete. Earlier rows may be invalidated by window/capture corrections. Apply the complete diagnostics stream and successful EOF before accepting complete rows.

Memory limits bound reorder and flow-window entries, while library/container overhead depends on the implementation. Throughput, RSS and target-device benchmarks remain unmeasured. Upstream capture loss remains unknown. Phase 3 dataset labeling and training work has not started.

## 2026-11-26 · Final Phase 2 acceptance audit

The audit reproduced the following defects with independent regression fixtures before applying fixes.

| Finding | Fix and evidence |
| --- | --- |
| Ordinary ARP/ICMP poisoned later supported windows | Definitive profile exclusions have separate counters. Mixed captures now produce the same supported-flow CSV as their TCP/UDP-only counterparts, with no loss corrections. Malformed packets, fragments, traversal limits and actual admission losses retain conservative coverage corrections. |
| Equal tuples on different VLANs merged | The decoder assigns collision-free literal tag-stack domains, including tag count and TPID. PCP/DEI changes retain a flow's domain. Separate and stacked VLAN fixtures now remain isolated. |
| libpcap could hide malformed on-disk lengths by snaplen trimming | A bounded raw-record header check precedes every read. Independent fixtures cover both byte orders, both timestamp precisions, caplen above snaplen/original length and invalid native timestamp fractions. |
| Invalid normalized input mutated counters and watermark | Outcome and normalized-field invariants are validated before state mutation. Invalid input followed by valid earlier packets no longer produces spurious lateness. |
| Caller numeric formatting or locale changed CSV/JSON | Both streams now normalize locale, numeric flags and width. Regression outputs match canonical baseline bytes. |
| Output failure lacked explicit completion status | CSV flush precedes the summary, which reports output_complete. Real /dev/full and failed-stream tests return failure and report incomplete output. |
| Reader did not expose packet-level alignment evidence | An optional synchronous observer now exposes source-order normalized packets before aggregation admission. Tests preserve original endpoints, nanosecond timestamps and raw record ordinals across exclusions, reverse traffic, duplicates, out-of-order input and late packets. Callback exceptions invalidate the capture. |

Aggregate initialization and time extrema were hardened and tested directly. Timestamp arithmetic, checked byte/count accumulation, source-sequence bounds and bounded map/heap ownership were reviewed. A 50,000-observation stress regression exhausts both stores, verifies configured occupancy limits and reconciles every decoded disposition. No memory-safety defect was observed in the exercised decoder paths.

### Final local verification

GCC 14.2.0, libpcap 1.10.5 and the existing workspace-local CMake 3.31.6 toolchain were used. Release with libpcap disabled, Release enabled, ASan+UBSan disabled and ASan+UBSan enabled each passed 9/9 CTest cases. Sanitizer runs used leak detection and halt-on-error settings and produced no sanitizer diagnostics.

The original CLI regressions, 15,300 core checks and 78 enabled reader integration checks still pass. Two independent acceptance suites cover the audit findings, counter equations, retroactive correction of an already emitted window, exact watermark admission, the upper timestamp boundary, output failures, sustained bounds and observer behavior. Diagnostic reconciliation counts exclude partial unreadable records and requires successful final drain. Unknown upstream loss remains null.

A pinned-checkout, read-only GitHub Actions workflow defines the same four configurations on Ubuntu 24.04. Its YAML structure and four matrix entries were validated locally. Hosted execution results belong to the pull request checks and must be inspected separately from these local results.

### Remaining limits

Input remains seekable Ethernet classic PCAP 2.4 with bounded snaplen, two VLAN tags and eight supported IPv6 extensions. Checksums, fragment reassembly, payload semantics and TCP stream reconstruction remain outside the profile. Capture/session identity and reliable attack-label joins are Phase 3 responsibilities. Incomplete-row counts describe emission-time flags, and consumers must apply all later corrections. The header peek/restore has bounded space and unmeasured throughput overhead. Actual target-device RSS and performance benchmarks remain pending.


## 2026-11-26 · Phase 2 merged and Phase 3 construction checkpoint

PR #1 was verified at 342993a387ed6aff871ba0b7b2b7688bb420579a with successful CI, then merged into main as a3d650d27066da2bb3dfc4cd3e1cafe9602be995. The resulting tree is 901e0e2943d63b00b8be0d01066a6380583b2dd7, matching the audited source. The remote phase-3/dataset-pipeline branch was created from that merge. Local Phase 3 development uses a separate worktree preserving the existing local lineage. Plugin publication uses the remote merge as parent and verifies identical tree contents. No existing history was rewritten.

### Resume inspection and resolved execution blocker

The current worktree, cached datasets and existing outputs were inspected before resuming. No acquisition, build or processing job remained running. The earlier failed command reported LZMAError: Memory usage limit exceeded. The decoder budget is now 128 MiB, sufficient for the source XZ dictionary, while the expanded-file limit remains 64 MiB and aggregate download cap remains 32 MiB. Existing verified source files were reused. No successful pilot download was repeated during resume.

### Implemented and measured

The C++ observer now has an exclusive-create packet-events CSV adapter with checked output failures. Its window helper is shared with the engine. Python imports original labelled Zeek intervals, matches session-scoped canonical tuples with exact integer nanosecond times, applies all C++ coverage corrections, quarantines uncertain windows and retains disk-backed packet/source evidence. Feature formulas remain exclusively in C++. Acquisition verifies pinned source checksums, PCAP format and canonical release metadata. Reproducible grouping and four baseline estimators with Eco/Precision whitelists are implemented.

Four complete paired IoT-23 scenarios require 12,945,882 unique source bytes. C++ emitted 61,883 candidate windows. Strict source-completeness and alignment checks accept 17,378 windows, comprising 11,180 benign and 6,198 malicious, and quarantine 44,505. In particular, nonzero Zeek missed_bytes excludes most long Torii connections. The earlier relaxed output remains preserved but is ineligible. The final labelled CSV SHA-256 is a6589ff053362197933607d59beb7a3be0e245c909f5f8f4b159390fd224b204. Reprocessing the cached captures produced the same dataset bytes. A deterministic evidence audit rechecked 180 accepted windows. Exact alignment anchors, rates and source categories are in DATASET_QUALITY.md and docs/reports.

### Verified tests

GCC 14.2.0, libpcap 1.10.5 and workspace-local CMake 3.31.6 compiled all four configurations. Release with libpcap OFF and ON, plus Debug ASan+UBSan with libpcap OFF and ON, each passed 10/10 CTest cases. The final enabled Python suite passed 17 tests, including packet/source alignment, exact arithmetic, source gaps, profile rejection, grouping leakage, deterministic exports, safe acquisition reuse and synthetic estimator/metric contracts. Disabled reader builds skip reader-dependent dataset cases. All original CLI, core and offline acceptance regressions remain passing. No sanitizer diagnostics were observed. CI adds a fifth pinned-dependency dataset contract job without network capture downloads.

### Remaining scientific and provenance limits

The pilot supplies only two independent benign components and one malicious component under the conservative device/capture/digest grouping policy. Three per class are needed for independent train/validation/test partitions. Real-data evaluation is therefore blocked, no estimators were fitted to this pilot, and no detection metrics are claimed. The baseline code is exercised only as a software contract with synthetic data. The exact blocked split and experiment reports are committed.

The canonical release declares CC-BY-4.0, while mirror scenario notes retain an older authorization notice. Archive member equivalence could not be independently established without the large archive. These limitations are disclosed and raw data is not redistributed. Unknown upstream capture loss, capture-profile limitations and target-device performance measurements remain unresolved. Phase 4 has not started. The next task is to resolve source permission/provenance ambiguity and acquire sufficient independently identified, usable real groups before opening the scientific feasibility gate.

The original /workspace/sentinel repository, commit 7631e1b, existing Phase 2 worktree and sentinel.bundle remain preserved. Raw captures and generated datasets remain outside Git.


## 2026-11-26 · Resumed Phase 3: actual real-device feasibility

The existing phase-3/dataset-pipeline worktree and PR#2 were preserved at remote bcd5a05b2028174139c8c8941a8da599e874c6a4 before changes. Publisher project and university-hosted dataset-root evidence establish an explicitly linked individual-scenario distribution under CC-BY2.0, alongside canonical Zenodo CC-BY4.0. Attribution, older notices, version differences, observed checksums and the absence of archive-member equivalence claims are recorded.

Added complete Mirai/RPi02 and Somfy captures and screened additional Trojan42 and Echo sources. All successful capture downloads were reused. Both42 and Echo are internally truncated despite complete HTTP bytes and are rejected entirely. The extended pinned artifact budget is525,839,692 bytes, including reused inputs. Original pilot files, reports, worktrees, Phase1 history and Git bundle remain intact.

A verified matcher defect treated explicit single-packet missing-duration connections as unbounded intervals. Matching policy v2 uses exact point intervals only with source packet-count evidence and quarantines duplicate claimants. All uncertainty, source gaps and time tolerances remain conservative. A publisher det_label alias is supported with original row hashes retained. On the original cached pilot, accepted windows increase from17,378 to27,183 and quarantine falls from71.92% to56.07%. Source-gapped traffic remains excluded; unknown-device Hakai remains outside all model partitions.

The larger capture exposed a300-second SQLite deadline failure. Indexed source-line joins, deduplicated corrections and avoiding supervised joins for already incomplete windows resolved the operational blocker. Accepted dataset bytes on the original cached pilot are identical before and after this optimization. Every skipped normalized observation is counted as coverage_incomplete. Content-addressed session checkpoints retain completed sources across later failure, seal all artifact hashes and reject tampering. Reusing all five successful checkpoints reproduced identical combined dataset and quality bytes without re-extraction.

The final usable collection has24,188 accepted windows:15,549 benign and8,639 malicious. A224-window source-evidence audit includes every eligible validation/test malicious observation. Training uses Mirai/RPi02; validation uses Torii/RPi01 and Somfy; final test uses Torii/RPi05 and Hue. All five capture digests and documented devices are disjoint across partitions. Frozen dataset digest d81610e80d17676aaf79497c5e5c4cf646bc1400f53a89a2fde5e0b67faaaa6d and quality digest bind the protocol.

Deterministic group/class training quotas replace a hard failure for inputs above the200,000-row cap. This run is below the cap and uses all10,351 training rows. Validation/test are unsampled, explicitly bounded per partition, and predicted in batches. Validation equal-group macro-F1 selects Precision Logistic Regression. Selection is fsynced before test feature access and test comparisons are predeclared. The old train CLI directs ready experiments through the new frozen protocol.

The selected model's actual test confusion is[[6324,2670],[0,21]], macro-F1 0.420591, malicious recall1.0, precision0.007804, AP0.007503 and benign FPR0.296865. Hue alone has54.63% false positives. Training malicious traffic is entirely TCP; held-out Torii positives mostly repeat a single-packet TCP feature vector. Only21 test malicious windows exist and can be temporally correlated. Qualified malicious labels cover C&C and horizontal scans in training and C&C-Torii in validation/test, with no qualified DDoS measurement. These results do not establish useful real-world detection.

Local Release and ASan+UBSan with libpcap OFF and ON each passed10/10 CTest cases. The enabled dataset suite passed26 tests covering singleton and duplicate alignment, alias provenance, raw-source screening, checkpoint recovery and integrity, group leakage, sampling bounds/order independence, frozen selection ordering, undefined metrics and all eight estimator/tier contracts. No sanitizer diagnostic was observed. Full per-group metrics, quality, split/selection evidence, provenance and shortcut analysis are committed under docs/reports and documented in ML_FEASIBILITY.md.

Recommendation: the current schema has not demonstrated sufficient benign-device generalization. Preserve this consumed test, obtain additional independent benign TCP and usable malicious groups, and use a new untouched test before changing models or features. Phase4 remains closed and was not started. No model was tuned using the final test.


## 2026-11-27: Revised Phase1 network traffic analysis

Created a separate development branch/worktree from the verified published Phase3 tree. Prior branches, PR#2, experimental results, raw cached data outside Git and the original Git bundle remain untouched. Updated the active objective to laptop-first compression of one validated model with minimal quality degradation. Previous specification, roadmap and matrix remain in LEGACY_ documents.

Reviewed and reused the C++20 decoder, normalized metadata, strict reader, canonical flows,4096-slot stores and one-second finalizer without changing their formulas or the original CLI. Added a separate Linux inspection tool with passive authorized-interface capture, no promiscuous/monitor mode or packet injection, Ethernet-only validation, snaplen256, requested1MiB capture buffer, nonblocking idle stop and explicit loss/unknown-coverage reporting. All inspection exports remain training-ineligible.

Documented direct libpcap/header fields, existing calculated statistics and expensive unimplemented analysis. The bounded benchmark uses generated headers only, one warm-up per mode and five alternating measured repetitions. The one-million-packet64-flow workload measured median CPU0.024934s decode versus0.271637s decode/features, an added246.703ns/packet, with median feature-mode process peak RSS2244KiB. Full raw observations and environment are committed. No dataset or trained project model was added.

The cloud has no effective or bounding capture capabilities, so no real interface was opened. Synthetic offline parity and simulated live-control tests cover limits, idle stopping, drops, unavailable statistics, invalid metadata, unsupported framing and output failure. Real laptop capture and resource measurements remain pending. README supplies one Omarchy build/test/measurement/authorized-capture block.

Archived ML tests remain preserved but are disabled for revised Phase1 and its CI. The next task is to run the local checklist, record actual authorized-interface behavior and idle/normal-workload CPU/RAM, then consider future evaluation/data design. No dataset selection, eBPF, dual-model or compression implementation has begun.

Final local verification: all four Release/ASan+UBSan × libpcap ON/OFF configurations passed10/10 CTest cases. Inspection has four unit/integration cases, with two PCAP-dependent skips in OFF builds. Original CLI, decoder/core and offline acceptance tests remain passing. No sanitizer diagnostics were observed. The archived dataset/ML suite was excluded from these revised-phase configurations.

## 2026-11-27: Dataset and feature compatibility research

Completed a documentation-only comparison of four datasets and both DIAD tracks. Original CIC2023/N-BaIoT/NF methods, publisher tables, UCI115-column header and pinned public reference code were inspected; DIAD paper metadata/abstract were accessible but full text returned HTTP418. The report does not claim its packet formulas were recovered. All419 non-label columns have inventories, methods or explicit uncertainties, units, evidence and cost classes. Small source artifacts were hashed; no dataset body or raw capture was downloaded.

Preserved the user-reported537-packet Omarchy TShark observations (496IPv6), separately from our existing engine/parity measurements. Current10 features remain unchanged. Exact native release-row parity is unvalidated for every dataset; protocol6/17 is the single statically equivalent primitive in NF and DIAD flow. The conditional recommendation is DIAD AD flow; native N-BaIoT115 is the least suitable primary live-pipeline choice. Proposed48-input bounded engineering envelope is documentation only.

Next: obtain authentic producer/configuration plus a small paired raw/row/label example and validate IPv6 and grouping, or explicitly choose a new shared contract rather than claim native equivalence. No code changes, feature additions, model fitting, Phase4/eBPF or changes to earlier branches/results. See revised/DATASET_FEATURE_COMPARISON.md for the full evidence and future validation gates.

Research validation: all419 catalogue names/counts/classes,12 source IDs,19 retained source hashes,48 proposed formulas,10 unchanged existing definitions,32 named laptop fields,537-packet partitions and local links passed checks; git diff --check passed. Local CTest could not start because ctest is unavailable (exit127). No prior test result is relabelled as a current run. CI is checked against the published research commit.

## 2026-11-27: DIAD evidence gate and selective-feature design

Continued from the exact tree published at9b5e120 without altering previous branches/results. Retrieved official DIAD page, CIC FAQ/registration response, pinned author-project README/license and reused hashed reference source. Native DIAD writer/settings and a paired PCAP/labelled CSV were not obtained; the official registration gate and IEEE HTTP418 are recorded. No registration data was submitted, no gate bypassed and no large/raw download made. Native DIAD adoption is on hold;0 native columns certified, Protocol6/17 is static primitive evidence only.

Regenerated the existing ten C++ features with conservative packet-level labels on cached Hue4-1 and Torii20-1. Two runs produced8,541 identical accepted rows (8,518 benign,23 malicious), matching the preserved historical dataset subset.17,433 of25,974 windows remain quarantined. Both smoke captures decode only IPv4; this is software/provenance evidence, not a new untouched dataset or ML result. Source hashes, class/counter reconciliation and exact commands are committed as aggregate evidence.

Added a standalone synthetic software probe: six IPv4/IPv6 TCP/UDP/extension cases, ten hand-derived feature values and deterministic repeats pass in Release and sanitizer-enabled builds. Found cached CTest by absolute path; all four existing Release/ASan+UBSan × PCAP ON/OFF suites pass10/10. The CI now also runs the IP contract probe in PCAP-enabled builds. No production C++ feature calculation or trained model was added.

Finalized a28-feature initial own-schema implementation design (10 existing plus18 pending), deferring20 earlier candidates. One immutable ordered model feature plan compiles dependency masks once, updates only requested statistics/dependencies and bounds optional storage; quality/membership checks remain invariant. Implementation can begin for that explicit new own contract; native DIAD ingestion/training remains gated. See revised/DIAD_VALIDATION_DECISION.md and revised/SELECTIVE_FEATURE_ENGINE.md.

## 2026-11-28: Selective28-feature C++ implementation

Implemented18 additions, a28-entry stable registry, ordered CLI/C++ selections, dependency gating and bounded optional statistic columns in the existing shared engine. Default10 v1 CSV/diagnostics/sidecars remain byte-identical to the pre-change executable on three replay inputs. Explicit selections use v2, record ordered plan/names/units and nullable TCP flags in packet events. Recorded PCAP and passive live adapters use identical decoding/window/finalization; no new model or networking architecture.

Final Release and ASan+UBSan with libpcap ON/OFF each pass12/12 CTest cases, including4,122 C++ selective checks/configuration. Tests independently verify18 additions, all256 flag combinations,60 permutation/subset plans, every single feature/full projection, optional work/storage, slot reuse and failure/coverage behavior. Seven IPv4/IPv6/options/extensions recorded/simulated-live cases pass. No real interface was opened, privileged change made, model trained or large data downloaded.

Actual five-repeat250,000-packet mixed-PCAP benchmark: current default10 CPU0.127761s/RSS2384KiB/1.957M packets/s; full28 CPU0.171341s/RSS2980KiB/1.458M packets/s; subset4 CPU0.106489s/RSS2432KiB/2.348M packets/s; subset8 CPU0.118273s/RSS2604KiB/2.113M packets/s (medians). Full optional capacity576KiB versus64KiB for subset4; no rejected, late or dropped packets in measured runs. Current default10 measured10.2% more CPU than the preserved historical10 binary; this known overhead is reported, not hidden. Counts/CSV costs and cloud limitations are explicit. Raw runs/build/source hashes are committed under revised/selective-engine.

README/implementation provide one bounded Omarchy build/test/benchmark block and optional authorized passive live test. Real laptop selected capture/overhead remains pending. Next: sufficiently independent reliably labelled raw captures, then explicit v2 dataset-pipeline adaptation. Native DIAD parity and training remain gated; earlier experiments, branches and bundle preserved. See revised/SELECTIVE_FEATURE_IMPLEMENTATION.md and SELECTIVE_FEATURE_RESULTS.md.

## 2026-11-28 · Revised raw data selection

Recorded user-confirmed Omarchy all28 metrics:30s,2,377 captured,2,373 processed,0.26% one-core CPU,6.49MiB peak RAM. Four intentional exclusions reconcile;99 rows/9 incomplete,1,183 capture-truncated/zero header errors, reported drops0, unknown upstream loss and training_eligible=false. Raw artifacts/build identity were not supplied.

Compared IoT-23v1/v2, corrected CICIDS2017, UNSW-NB15, HIKARI2021, CTU-13, MQTT-IoT-IDS2020 and prior CIC candidates. Downloaded only82,306,972B new complete Muhstik PCAP/original labels/README; reused Hue. All28 C++ pilot yields325,550 accepted rows (11,178 normal/314,372 malicious);6,151/331,701 windows quarantined. Two full28 replays have identical SHA-256 and exact legacy projection. Synthetic pipeline tests and all four Release/sanitizer ×PCAP configurations passed13/13 CTest cases. No source formulas/features changed or models trained.

IoT-23 is the immediate construction-pilot source; independent training support remains insufficient. All decoded pilot traffic is IPv4. More diverse normal/attack groups and labelled IPv6 evidence are next; historical consumed tests/negative results are preserved. Full sources, hashes, counters, limits and local command: revised/RAW_DATASET_SELECTION.md.

## 2026-11-28 · Revised dataset expansion and blocked readiness

Expanded all28 construction data to344,852 rows (21,841 normal/323,011 malicious) from six original labelled PCAPs, reusing four cached recordings. Added Mirai/Torii C&C; no Mirai DDoS windows survive coverage checks. Acquired50,302,111B of two additional normal PCAP/log/README sets, but their logs lack labels:21,409 windows remain unsupervised. Verified159 normal IPv6 windows/353 packets from original Somfy-01; no malicious IPv6. Exact28-value audit found32,851 distinct vectors and28 both-label vectors. Conservative source grouping plus consumed tests blocks independent train/validation/untouched-test assignments. New audit contracts and all four local Release/sanitizer ×PCAP builds pass14/14 CTest cases. No model training, new features or label relaxation. Full evidence and blockers: revised/DATASET_EXPANSION.md.

## 2026-11-28 · Acquisition strategy and behavior investigation

Published source-code-level investigation of CNS2022 corrected CIC2017 and new AIT/ISCX2012/CIDDS evidence. Corrected label index returned503; raw CIC/ISCX downloads require registration; no dataset body acquired. Traced two identical-vector witnesses to original Zeek rows/events: benign reset crossed a one-second boundary, scan retries crossed three windows. Proposed three bounded history features and optional properly named refusal/no-response ratios with unmeasured resource budgets. Defined a conditional credible IPv4 baseline and proposed a small isolated lab fallback. No features/models/lab were implemented; current collection, quarantine, grouping and consumed tests remain unchanged. Read revised/ACQUISITION_STRATEGY.md, BEHAVIORAL_FEATURE_PROPOSAL.md and ISOLATED_LAB_PLAN.md.

## 2026-11-28 · Final focused public-data attempt and exact lab requirements

Corrected CIC index still503 and raw access registration-gated. New bounded AIT ZIP64 range inspection retrieved the2,298,832B central directory and three small complete metadata members with CRC checks, without a7.13GB archive download. Inspected partial headers only: smaller webserver rotation is not a verified class pair; attacker PCAP uses unsupported SLL113; victim Ethernet member is larger and still requires exact label alignment. No complete PCAP/training pair obtained, no prefix admitted. Stop the public acquisition loop. Finalized x86_64/KVM three-guest laptop requirements, isolated IPv4 topology, target-NIC capture, package/resource budgets, source logs and five-minute pilot gates. No lab, features or models executed. See revised/FINAL_PUBLIC_DATA_ATTEMPT.md and LAPTOP_LAB_SETUP.md.

## 2026-11-28 · ML first, C++ later

Created separate research/ml-first-compression branch from the exact frozen a53714c tree. Existing C++28 source/build/tests/workflow, old branches, datasets, source caches, consumed tests/results and Git bundle remain unchanged. Compared prepared UNSW official subsets, NF-UNSW-v2, corrected CIC2017, CICIoT2023, N-BaIoT and merged NF-UQ using source/reference metadata. Recommended UNSW prepared pair for the first manageable binary compression benchmark, subject to a no-training file/leakage audit; N-BaIoT is now admissible as a secondary neural/device study because C++ feature compatibility is deferred. Proposed baselines, pruning/distillation/quantization and quality/resource targets without fitting anything. Raw acquisition/lab setup paused. No prepared dataset table downloaded, new package/dependency or trained model produced. Sources, freeze inventory, limitations and next audit are in docs/ml-research.

## 2026-11-28 · Prepared UNSW audit, no classifier training

Continues remote b40620a. Publisher-linked SharePoint returned403; acquired revision/hash-pinned alternative prepared tables, each corroborated against another distribution after exact BOM/newline normalization. Total257,673 rows (93,000 normal,164,673 malicious),42 inputs. Full pair47,416,143 bytes; downloads incl witnesses95,093,968 bytes, cached outside Git. No missing/blank/nonfinite values or category/target disagreements.414 input patterns (1,758 rows) have both binary labels;1,302 patterns span original files. Source filenames have sizes opposite publisher-stated roles. No silent relabelling, discarding or official-split claim.

A new frozen label-blind input-group split has156,357/50,623/50,693 training/validation/test rows and zero raw/encoded input overlap. It does not establish independent recordings: no session/device/time metadata, native contextual dependencies remain. All rows/labels retained. Train-only preprocessing produces196 CSR float64 columns. Two complete preprocessing runs yield identical assignment and matrix bytes. No classifier trained, test used for QC only. Nine new tests pass;56 CTest passes across four existing configurations,25 frozen blobs unchanged. No GitHub CI auto-trigger claimed.

[Measured report, actual rows and local commands](ml-research/UNSW_DATA_AUDIT.md), [42-feature guide](ml-research/UNSW_FEATURE_GUIDE.md) and machine-readable evidence under ml-research/unsw-audit/. Next: separately authorized bounded baseline experiment with declared validation selection, then compression. C++/previous work preserved.

## 2026-11-28 · Validation-only baseline experiment

Continues GitHub65a2b77. Reused frozen split/preprocessor/caches; no downloads or preprocessing refit. Trained Dummy(prior), Logistic Regression(C1,lbfgs), depth/leaf-bounded Tree and64-tree bounded RF once each, one thread, seed20261128. Predeclared parameters/threshold/selection in ml-research/baselines/protocol.json before fitting. No test.npz/test-labels.npy access, test transformation or model predictions.

RF selected: validation accuracy .93809, precision .94622, recall .95656, F1 .95136, macro-F1 .93311, AP .99362, FPR .09376; matrix[[16837,1742],[1392,30652]]. Source/Fuzzers/duplicate dependence remains material. Compact Tree is about42x smaller but recall .93899 exceeds allowed one-point loss. RF is an initial prepared-table research reference, not production-ready detection.

Actual cloud RF model9,365,321 bytes, preprocessor6992 bytes, inference peak148.09MiB, pipeline batch1 median6.199ms, p957.126ms, pipeline batch256 median CPU35.15us/row; Python/runtime/preprocessing included as declared. Training all four used about51.4 CPU seconds. Fixed batch-one prefix coverage and inherited ru_maxrss measurement defects, added independent regressions and remeasured timing/RAM only for all unchanged models. Original rounds preserved locally. Executable-only training peak unavailable for original fits; raw inherited maxima retained as upper bounds only.

Twenty tests pass and25 frozen blobs match. Full quality/resources/family/source/group evidence: [baseline report](ml-research/BASELINE_RESULTS.md), machine-readable results in ml-research/baselines/. No compression or C++/main changes. Next: review false-alarm/Fuzzers weaknesses and quality requirements before separately authorized validation/compression work.

## 2026-11-28 · Compact-model tuning, no final-test use

Continues GitHub8415612. Predeclared6 LR settings,7 Tree settings,8 thresholds plus the unchanged RF threshold sensitivity:112 points. Reused original LR/Tree/RF;11 new fits cost58.68 CPU seconds, no warnings/nonconvergence. No new data/preprocessing/splits, no raw CSV or final-test feature/label access. Protocol SHA08b70dd3f6b46b594418f6629c2b411f03616f9b89b1a2b5b5db3843b39f40fe matches pre-fit receipt.

With recall>=90% andFPR<=5% declared before fitting, eligible quality anchor is leaf16 Tree@0.6; smallest close model is native ccp_alpha1e-4 Tree@0.6:179 nodes,realized depth15,15,657 model bytes,93.22% accuracy,macro-F1 .92837,recall .91905,FPR .04511. Fresh inference peak130.61MiB,pipeline batch1 p503.924/p955.341ms,CPU4.026ms/row,batch256 CPU17.58us/row. RF@0.5 remeasured7.260ms/148.14MiB under same inputs/threads. No claim of equivalent-quality RF compression.

Same tree@0.5 is a high-recall diagnostic:95.45% recall vs RF95.66%,9.98% FPR vs9.38%; fails previous FPR-equivalence allowance. Low-FPR selected tree loses Fuzzers recall (55.85% vs75.19% original RF), and stratum FPR differs3.11%/6.62%. LR best macro-F1 .90071 but10.46% FPR at91.36% recall; no LR point meets new gate. No grid point reaches95% recall/5% FPR.

29 tests pass;25 frozen C++/build/test/workflow blobs and historical result/model hashes verified. [Latest report](ml-research/TUNING_RESULTS.md), all112 metric rows and resource/fit/diagnostic evidence under ml-research/tuning/. Models/scores remain cached outside Git; prior results preserved. No RF retraining/compression, C++ change or new dataset. Next: settle quality/false-alarm trade-off and repeat resource validation locally before further model work.

## 2026-11-28 · One bounded neural pair, tree remains recommended

Continues700737b. Frozen protocol8ce0dc927eafddb2bff76d1822d89bb2e6685a71860ce10315e35bd5b5d58403:MLP196→32→1,6337 active float64 parameters, one seed, balanced training weights, cap30 epochs, external validation-log-loss checkpointing. KD q=.5*y+.5*RF_train_probability,T1. Teacher targets generated from156,357 training rows in1.244 CPU seconds; no teacher validation/test targets in gradients. Direct21epochs/best16,23.047 CPU seconds; KD30epochs/best28,35.921 CPU seconds. No additional real-data neural fits or thresholds.

At0.5 direct/KD recall92.99%/93.20%,FPR8.15%/7.77%,macro-F1 .92073/.92362. At0.6 recall89.26%/89.86% misses90% target; no neural point qualifies90%-recall/5%-FPR gate among frozen thresholds. Resource caps pass but quality/source-FPR promotion checks fail. Retain Tree@0.6 and its0.5 high-recall alternative.

Seven fresh cold-process benchmarks:each MLP108,587 serialized bytes vsTree15,657; pipeline p503.344/3.351ms vsTree3.412ms; all compact process peaks~130.9MiB. Shared Python/preprocessing floor prevents meaningful end-to-end neural advantage. Native backups/metadata included; optimizer/loss-history removal preserves exact predictions. Active weight bytes50,696 each, not a claim of minimal export.

Fuzzers4938 rows:196 share exact input groups with Normal, insufficient to explain1793 KD misses. Direct/KD Fuzzers recall63.75%/63.69% at0.5, shared misses1531; KD gains259 but loses262 cases. Probability fidelity improves without Fuzzers-detection gain. No labels/features changed and no targeted tuning.38 tests and independent artifact/numeric/partition checks pass;25 C++/build/test/workflow hashes unchanged. [Full neural report](ml-research/NEURAL_RESULTS.md) and all40 point metrics/resource/history/teacher/diagnostic receipts published. No raw data, model binaries or row scores committed. Final test, C++, original artifacts and Git bundle remain preserved.

## 2026-11-28 · Preregistered final held-out evaluation

Continues bc293b0. Published immutable freeze e21b54b1777cc773a368d0b33f0567cacad7688a with exact selected Tree179@0.6,9 model artifacts/11 fixed points,metric/gate/label-integrity criteria,code and1.67MB trusted kit before test-array access. Protocol aee567d8d638dd0f5b118053b0be694692201ae5387e53d720cae7f9f0966c15. Remote commit/tree verified; attestation precedes test-access ledger.

Final50693 rows (18469 Normal,32224 malicious),30761 input groups; matrix matches old preparation hash and labels/features independently match pinned source rows/unchanged preprocessor. No exclusions, rebalance, training, threshold/model changes. Selected recall .9181045183714002,FPR .047322540473225407 both PASS;accuracy .93070049,precision .97130569,F1 .94395610,macro-F1 .92659397,AP .99069722. Matrix[[17595,874],[2639,29585]].

Fuzzers54.06% recall accounts2185/2639 misses; smaller source-stratum FPR7.10% exceeds aggregate5% target. Equal-pattern-weight macro-F189.61% vsrow92.66%. All comparator failures published; passing larger-leaf Tree/RF0.7 remain diagnostic, never substituted based on test. Ledger permanently consumed,9 model prediction vectors/11 operating points,selected unchanged.

All11 fresh resource measurements use validation-only kit sample. Selected model15,657 bytes +6992 preprocessor,130.85MiB peak process,model-only batch1 p500.0765ms,pipeline p504.081/p955.995ms,CPU4.284ms/row,batch25619.42us/row. No meaningful Python pipeline gain over original Tree despite14.2x model-size reduction;RF9,365,321 bytes,148.38MiB,pipeline7.304ms. Cloud numbers,not laptop/live IDS.

Trusted kit SHA2560f5703a80bb6a17f37a89e0f4e538738ee2569dd0c34164c9b4ff6e463814f51 published in GitHub repro/ and preserved in shared/downloads;no full datasets or test rows. Portable benchmark-only launcher smoke-tested;root quota files optional,models/evaluator unaffected.47 tests pass;25 C++/build/test/workflow blobs and old artifacts unchanged. [Final report](ml-research/FINAL_RESULTS.md),freeze,complete JSON/CSV/resource/ledger/verification receipts under ml-research/final/. Next:laptop resource receipt;no retuning on consumed test or C++ changes.

## 2026-11-28 · Frozen-tree standalone pipeline complete

Continue from GitHub e9eeab7; separate inference/ C++20 project, capture engine unchanged. Same179 nodes/90 leaves/depth15/threshold0.6;24 numeric scalers +8 selected indicators from27 raw fields, no full196-column preprocessing, Python or external ML runtime at inference. No fitting, new quantization or consumed-test reuse.

Release and ASan/UBSan both exactly match both probabilities, label and leaf on156357 training+50623 validation rows, all90 leaves and179 node witnesses,267 split-boundary +313 raw-preprocessing cases.54 Python tests pass,7 independent CLI regressions also pass under sanitizers,1 native suite passes in both builds. Original artifacts and all25 capture source/build/test/workflow blobs unchanged.

Fresh cloud resource comparison on SAME2048 validation rows: Python130.86MiB peak vsC++ preloaded benchmark3.01MiB, standalone streaming1.82–1.83MiB; stripped executable35456 bytes, embedded typed prediction/preprocessing arrays6700 bytes excluding schema/string/layout overhead. Batch1 preprocessing+classifier p50 Python3.8397ms vsnative0.000118ms; batch2564.5473ms vs0.023207ms. Clock/caching/amortization/CSV/startup/runtime limitations explicit; no headline speedup or model compression claim. Actual laptop160MiB Python figure remains user-reported; native laptop repetition is next. [Full report, exact features, receipts and commands](ml-research/NATIVE_INFERENCE_RESULTS.md).

## 2026-11-29 · Live feature compatibility audit completed (documentation only)

From remote f6e9b8b, all27 frozen UNSW model inputs audited against actual C++28 code, original feature dictionary, recovered canonical2017 author thesis and Argus/Zeek manuals. Grouping:8 reusable building blocks,9 header/timing/state additions,4 application-semantic fields,6 cross-record histories.0 certified full-domain drop-in inputs; no paired original-PCAP/prepared-row experiment. TTL/state rule0..6 clarified; original flow orientation/lifecycle, float32-before-scaling, context order and encrypted HTTP are blockers.

No new extractor, model, training, inference-pipeline change, dataset download, final-test access or live capture. One4,834,335-byte canonical thesis PDF cached outside Git. Expected per-feature CPU/state costs are estimates, not measurements. Proposed routes and acceptance gates distinguish immediate maintained-sensor alerts from future separately authorized own-schema ML. [Audit, per-field matrix, source and preservation receipts](ml-research/LIVE_COMPATIBILITY_AUDIT.md).

Audit verification:all27 features covered once, CSV/JSON consistent,53 tracked code/test/ML/artifact files and25 frozen capture blobs unchanged. Existing Release regressions14/14 with libpcap enabled and14/14 disabled, standalone inference1/1 passed; these validate preserved behavior, not new detection. New commit uses single-command manasguptta18 identity override and the matching GitHub plugin.

## 2026-11-30 · Bounded Kitsune verification pilot

Experimental branch only,from4559163. Complete75.08MB author Mirai PCAPng acquired;cached labels reused. Exact764137 packet/label parity and independent libpcap ordered-stream digest verified. Label0=121621,label1=642516;one transition;554848 positive ARP packets (86.36%). Timestamp maximum lateness301us;1550 privacy-truncated packets,no observed short IP/TCP/UDP headers;upstream loss unknown. IPv6 only1105 ICMPv6+11UDP,no verified IPv6 attack-action labels. UCI CC-BY4.0/author Kaggle AGPL3.0 mismatch documented.

NO-GO as primary credible grouped live-IDS corpus;retained engineering case.32-candidate feasibility and nine-recording inventory published;no new features,ML rows,training or consumed-test use.30 QC tests pass,warning-clean independent reader Release+ASan/UBSan full replay passes;preserved capture14/14 on,14/14 off and inference1/1 pass. [Findings,receipts,next data gate and reproduction](experimental/live-ids/KITSUNE_PILOT.md).

## 2026-11-30 · Bounded AIT packet/event feasibility pilot

From ff8a614,experimental branch only. Acquired one complete343232723B victim PCAP,plus13 small source members using292134556 compressed payload bytes,not the7.13GB archive. CRC/observed SHA pins and independent688941-packet ordered digest pass. Header-only matching was weak;investigation recovered the supplied TLS key log and TShark corroborates7672/7695 attack-log requests(99.70%),208 normal. No keys/raw logs/data in Git.

Final NO-GO for primary training:normal witnesses207HTTP/1HTTPS versusattack1HTTP/7671HTTPS create a near-perfect availability shortcut;55980 inconsistent IP/frame lengths remain unrepaired. Matched requests occupy145 normal/118 attack streams in one testbed;not independent rows. Eight source testbeds remain metadata-supported candidates,not a verified split.49 QC tests pass;preserved capture14/14 on,14/14 off and native inference1/1 pass. No feature engine,ML rows,model fitting or consumed-test access. [Report/receipts](experimental/live-ids/AIT_PILOT.md) and[new isolated laptop plan](experimental/live-ids/ISOLATED_LAPTOP_COLLECTION.md) published.

## 2026-12-01 · Two-VM local laboratory foundation

Continue d9ba8fb;resume preserved work after usage-limit interruption. User-reported Ryzen7/16threads,7.6GiB installed/3.8GiB available RAM,197GB disk,KVM accessible. Chosen direct-QEMU headless Debian guests each512MiB/1vCPU,two6GiB overlays,no libvirt. Dedicated unnumbered bridge/TAPs in a private host namespace;one target TAP for bidirectional capture. Local lifecycle,source-image pinning,serial consoles,harmless HTTP/verified-HTTPS smoke,JSONL evidence and resource/capture checks automated.

85 saved tests pass(36 new lab+49 previous QC);preserved capture14/14 on,14/14 off andnative inference1/1. No local-laptop execution or actual VM memory/CPU result is claimed. No image download,VM boot,privileged interface creation,live capture,attack,feature/model change or training in cloud. [Full local procedure](experimental/live-ids/TWO_VM_LAB.md) and test/preservation receipts published on experimental branch only.


## 1 December 2026 — offline dashboard

Offline dashboard completed on `dashboard/offline-demo`: actual frozen C++ predictor, 27 validated fields, two permitted validation examples and historical evidence. 21 backend/API and 7 real-browser tests pass; Release and ASan/UBSan match all 2,048 validation records. Preserved regressions pass 14/14 libpcap on, 14/14 off and 1/1 inference. No new training, consumed-test access or live work. Laptop run remains an operator check. See dashboard/REPORT.md.


## 1 December 2026 — CICIDS2017 live compatibility audit

Completed documentation-only FlowGuard/CICIDS2017 audit on research/cicids-live-compatibility. Pinned45 upstream source/text blobs; audited an accessible20,000-row derived training-only table; seven bounded synthetic source checks passed. Found ordered-direction vs bidirectional grouping, frame/IP/payload byte mismatch, legacy first-packet flags, different flow lifetimes and inconsistent preprocessing. No end-to-end CIC release-row parity; six provisional cheap measurements require a paired-recording gate. Regressions:14/14 libpcap on,14/14 off,1/1 native and21/21 dashboard API. No implementation/training/live activity. See research/cicids-live/REPORT.md.


## 1 December 2026 — bounded packet/CSV attempt

Bounded packet-to-CSV attempt:182 complete benign rows in a64KiB pinned Monday mirror prefix;216 trailing partial bytes excluded.174 finite-rate rows match bytes/s and packets/s arithmetic;182 IAT/min/max table checks match.82 published global means and114 average sizes differ fromS/N. Eight zero-span Infinity rows excluded from rates. No correspondingPCAP:0 packet comparisons and0 paired matches. Decision NO-GO for live training/deployment. Ten research-helper check groups pass; preserved tests14/14 on,14/14 off,1/1 inference,21/21 dashboard API. See research/cicids-live/PACKET_VERIFICATION.md.


## 2 December 2026 — Hugging Face packet/CSV pilot

Real HF pilot:two pinned mirrors accessible;CSV ZIP Tuesday member CRC/SHA verified;90.0034MiB range bodies read.125 unique TCPsegment pairs,115BENIGN/10FTP-Patator,3856packet records.27 publishedmeasurements tested;23strictlymatchall125 andfourhaveexplicitserializationprecisiondifferences.1125/1125 derivedninefeature comparisons exact.196ambiguousjoins quarantined;allopen/timeouts/edges reported. FrozenC++decoder matches3856records inRelease+ASan/UBSan.13researchtests and14/14pcapon,14/14off,1/1inference,21/21dashboardAPI pass. ConditionalGO fornarrowimplementation;trainingcohort/labels/groups remainblocked. See research/cicids-live/HF_PACKET_VERIFICATION.md.
# 6 December 2026 — packet-backed cohort readiness checkpoint

Continued from remote14bd3b9 with the existing sentinel-cic engine. Frozen protocol committed before fitting/test-performance access. Bounded mirror expansion read139,313,861 body bytes in71 range requests; successful caches reused. The combined cohort has326 native measurements:276BENIGN and50 malicious across FTP,SSH and web brute-force annotations. Proposed day-group partitions:Tuesday295,Wednesday8,Thursday23. Zero duplicate/conflicting exact vectors; all support gates fail. Ten rows have independently reconciled frame-padding accounting;162 unresolved Wednesday membership/feature mismatches remain quarantined. No malicious validation support, so no fitting, optimization or final-test predictions. Checks:Release16/16,original125segments/1125values and6 audit tests. See [full checkpoint](research/cicids-live/cohort/REPORT.md), frozen protocol and receipts. Prior source,UNSW/dashboard and other branches preserved.

## 6 December 2026 — decisive CIC context audit

Resolved row177188 with complete tuple context: ACK appendix plus reused connection, exact85.402848s/6+4packets/11949bytes/max11584. Fixed prior1s history guard via source-admission-v2 and versioned outputs. New562626560-byte/76-range contiguous Wednesday audit:610305records,449candidates,266BENIGN,180ambiguous and3mismatches;0 admitted malicious. Original CSV admission strategy stopped, gates unchanged; no training/optimization/test predictions. Corrected index503; own event-backed two-VM collection recommended next. Tests8context+6audit,16/16 in all4Release/sanitizer×pcap configurations,125/1125replay,21dashboard pass. See research/cicids-live/decisive/REPORT.md.

## 6 December 2026 — CSV-first prototype and failed generalization

Separate research/cicids-csv-first branch: 1,157,493 admitted nine-feature CSV rows across Tue/Wed training, Thu validation and consumed Fri test. Eleven frozen candidates evaluated; none met 90% recall/5% FPR on validation or final testing. The resource-fallback LR@0.7 reached 9.54% recall/10.33% FPR on Friday. Native parity passed on 196,225 real development rows with a guarded 1e-12 boundary abstention. Optional passive IPv4/TCP shadow mode is integrated but not NIC-tested in cloud. Native process peak 1.98 MiB versus lean Python 118.53 MiB, same learned weights. Release and sanitizer PCAP ON/OFF all pass 17/17 groups. See [final report](research/cicids-csv-first/REPORT.md) and [all-model tables](research/cicids-csv-first/MODEL_COMPARISON.md). Original packet-backed NO-GO and UNSW/dashboard evidence remain intact.

## 7 December 2026 — known-family v2 roadmap and shadow prototype

Published a frozen final roadmap, session-grouped 500-tree nine-versus-fifteen-feature baseline, one optimization comparison, a 105-node native tree and separate dashboard mode. The nine-input forest reached 97.45% recall/3.21% FPR on development validation; the selected tree reached 96.29%/1.41%, with 99.94% serialized-model reduction. Only FTP, SSH and Hulk passed the support gate after 148,830 mixed-label tuple rows were quarantined. SSH recall declined materially (78.80%→69.16% validation). No fresh independent test or real NIC validation; Friday remained consumed. Native parity 180,497 development rows+104 probes exact; recorded/passive fixture 125/125 scores equal. Four CTest configurations 17/17 each, new dashboard API 5/5, preserved UNSW dashboard 21/21, headless desktop/mobile checks passed. See [v2 report](research/cicids-csv-first/v2/FINAL_REPORT_V2.md).
# Final demonstration checkpoint

The frozen v2 tree is wired to passive native capture and a Start/Stop loopback dashboard with suspicious-connection alerts, mute, sensor CPU/RAM, bounded SQLite history and an optional manual classifier. Controlled fixture/browser/native regressions are recorded in `docs/FINAL_SYSTEM.md` and the final completion report. Actual Omarchy capture, file-capability operation and independent live detection accuracy remain local/unverified. The prior UNSW model and all research evidence are preserved.
