# Revised Phase 1 measurements and acceptance

## What was actually measured

Cloud Linux6.18.57, x86_64, GCC14.2.0, CMake3.31.6, libpcap1.10.5, Release -O3 -DNDEBUG. The host reports approximately9.7GiB RAM; this is not the user's laptop. [Environment evidence](reports/environment.json).

The fixed workload generates1,000,000 Ethernet/IPv4/UDP headers over64 bidirectional flows at synthetic1ms event intervals. It is never transmitted and is not a training dataset. Each mode has one excluded warm-up and five measured fresh-process repetitions, alternating mode order. Both modes generate/decode identical headers. Feature mode also uses the existing engine and formats CSV to a discard stream. All observations decoded and aggregated with zero late/flow/reorder/overflow loss. Reported first/last incomplete windows follow the existing policy.

| Measurement | Decode only, median | Decode + features, median |
| --- | --- | --- |
| Elapsed seconds | 0.024935 | 0.271748 |
| Process CPU seconds | 0.024934 | 0.271637 |
| CPU percent of one logical core | 99.996534 | 99.947441 |
| Process peak RSS, KiB | 2120.000000 | 2244.000000 |
| CPU nanoseconds per generated packet | 24.934000 | 271.637000 |

Added median CPU cost is246.703ns per packet for this specific workload. Feature-mode CPU spans0.263454–0.278064s and peak RSS2240–2244KiB. Nearly100% CPU is expected for a tight replay loop; it is not a live idle-CPU estimate. RAM uses Linux /proc/self/status VmHWM for the current process, including libraries, not heap-only memory or the kernel capture buffer. The difference in peak RSS is not an exact allocation attribution. No per-feature microbenchmark, model latency or compression savings are claimed.

[Raw warm-ups, every observation, min/max/medians, executable digest and method](reports/cloud-extraction.json) are committed. Cloud scheduling and synthetic uniform UDP traffic limit interpretation. These measurements do not prove a NIC throughput rate, full Internet traffic behavior or Omarchy performance. Repeat the same release workload locally before comparison.

## Tests and scope

Release with libpcap OFF and ON and Debug ASan+UBSan with libpcap OFF and ON each passed10/10 CTest cases. No sanitizer diagnostics were observed. The inspection suite has four cases; two libpcap-enabled cases are skipped in disabled builds. Existing decoder/core, original CLI and offline acceptance regressions remain active. Inspection tests check bounded counts/samples/state, rejected options, exact original-reader CSV/counter parity and simulated-live/offline CSV parity and corrupt-input/output failures. A link-time libpcap fixture checks no-traffic deadline, duplex/non-promiscuous configuration, packet limits, reported drops, unavailable statistics, invalid metadata and unsupported link types. The fixture opens no socket and is not a real-capture test. Archived dataset/ML tests are disabled for the revised phase.

## Why live capture was not run here

/proc/self/status reports CapEff=0 and CapBnd=0. The workspace cannot obtain the Linux capture capabilities through an ordinary child process, and no cloud interface was authorized. No capture was attempted, no privileged change was made and no kernel monitoring program was attached. Live adapter behavior on an actual NIC remains unverified.

## Required Omarchy laptop checks

Use the single command block in README.md on an authorized Ethernet or managed Wi-Fi interface. Record kernel, compiler, libpcap version and the local benchmark JSON. During the ten-second capture, use only ordinary authorized network activity. Confirm:

1. The command exits normally within its limit, including an idle run. If capture activation stalls, the outer20s timeout must terminate it and its output is incomplete.
2. Packet samples and flow CSV contain plausible endpoints, protocol, lengths and count/length/time statistics. Offline CSV parity is already tested; live clock/driver behavior still needs observation.
3. Both locally generated outgoing traffic and its responses are visible at the chosen observation point. Per-packet direction is still reported unknown; loopback/offloads can change observed duplication/lengths.
4. pcap_stats_available, raw drop statistics, source summary rejections/loss/corrections and stop reason are retained. Zero interface drops does not establish complete upstream coverage.
5. Process CPU%, elapsed time and peak RSS are recorded for idle and normal workload. Keep capture duration, packet budget and build fixed for repeated comparisons. No success threshold for laptop overhead has yet been validated.
6. Normal connectivity continues and the tool made no network configuration changes. Raw payload is not exported, and inspection artifacts remain ignored by Git.

If the device uses cooked/radiotap framing, permissions are unavailable or counters cannot be trusted, record that exact limitation. Do not silently switch to any-device or monitor-mode capture. Phase1 laptop acceptance remains pending until these local observations exist. The next work item is this laptop validation, followed by a future evaluation/data design phase, not training or compression now.

## Subsequent user-confirmed laptop observation,28 November2026

The pending-laptop statements above describe the original cloud checkpoint. The user has since run all28 features on Omarchy:30s,2,377 captured,2,373 processed,0.26% of one core and6.49MiB peak RAM. Four unsupported exclusions reconcile;99 rows/9 incomplete,1,183 capture-truncated/zero header errors, zero reported drops, unknown upstream loss, training_eligible=false. [Full record and evidence limits](LAPTOP_LIVE_RESULTS.md). This is a user-reported light-workload observation; raw logs/build/hardware are not supplied. It is not a controlled comparison with cloud timings. Current next task is raw dataset selection, documented in RAW_DATASET_SELECTION.md.
