# CICIDS2017 TCP segment engine

The new `sentinel-cic` executable replays classic Ethernet PCAPs through the same `cic::Engine::ingest` API available to a future passive capture adapter. The decoder exposes optional checked transport metadata to this consumer. Older callers retain their feature schemas, outputs and behavior. The C++ finalizer also accepts validated integer base statistics for a future CSV adapter.

The engine implements the pilot profile from [packet verification](HF_PACKET_VERIFICATION.md). It admits untagged Ethernet IPv4 TCP, keys both directions together, and takes the initial sender as forward. It requires an observed SYN, a matching reverse SYN+ACK and a forward ACK of the responder's sequence. Retransmissions count as observed packets. The first FIN is included and closes the segment. RST by itself leaves the segment open under the legacy rule. Packet timestamps are truncated to integer microseconds before calculating duration. A segment expires after 120 seconds of active age. Equality stays within the segment. Expired segments are unknown.

The feature order is duration in seconds, total packets, total transport payload bytes, largest transport payload, mean payload bytes per packet, mean gap in seconds, the minority direction's packet fraction, payload bytes per second and packets per second. Duration must be positive. The finalizer checks numeric bounds before output. Payload length comes from checked IP and TCP lengths, including their variable header sizes. There is no payload-content storage.

Flow state uses two ordered indexes bounded by the configured capacity, default 4,096 and maximum 65,536. The reader holds a single buffer bounded by its validated snaplen, at most 256 KiB. Results stream to a sink as segments finish. The future adapter must supply capture order and report known capture gaps. Timestamps may trail the cross-flow high-water mark by up to 100 ms. Per-flow time must be nondecreasing. The extra tolerance also delays global expiry so it cannot discard an admissible late packet. Per-key active age still uses the exact cutoff.

Unsupported traffic, missing starts, incomplete handshakes, unclosed segments, ambiguous overlapping opens and capacity exclusions contribute to named unknown packet counters on stderr. Capacity exhaustion suspends new admissions for the rest of the run while already admitted flows can finish. Malformed input of uncertain scope, capture truncation affecting the profile, excessive time skew and reported packet loss invalidate all open state and suppress subsequent rows for that observation. Previously emitted rows precede the observed gap. Consumers that cannot localize a gap to capture order should discard the affected recording rather than rely on earlier rows. The executable exits with status 2 for coverage failure or a broken capture envelope. Treat output from a failed invocation as provisional. The CLI cannot infer upstream drops from a PCAP.

The source mirror recordings are PCAPng. The earlier pilot tooling provides a provenance preserving conversion for the verified subset. This executable consumes the converted classic PCAP and does not change the existing reader's format support. A future live adapter needs the same admission conditions and loss reporting. The profile does not cover UDP, IPv6, VLAN, ongoing prefixes, or full TCP teardown. Completed-segment alerts would wait for the first FIN.

```bash
cmake -S . -B build-cic -DCMAKE_BUILD_TYPE=Release
cmake --build build-cic
ctest --test-dir build-cic --output-on-failure
pilot=/workspace/work/hf-cic-parity/verified-125-segments.pcap
build-cic/sentinel-cic "$pilot" > cic-segments.csv
python3 tests/cic_pilot.py build-cic/sentinel-cic "$pilot"
python3 docs/research/cicids-live/engine/benchmark.py build-cic/sentinel-cic "$pilot"
```

For a fresh cache, follow the [existing pilot reproduction](hf-pilot/README.md). This task reused the saved recording and witnesses. The replay test binds output to original record positions and checks binary64 values against the previously generated witnesses. All 125 identities and all 1,125 feature values match. The workload includes 115 benign and 10 FTP-Patator-labelled segments, with 3,856 packets. The replay peaks at 24 concurrent segments. The engine tests exercise the decoder's length accounting, handshake and first FIN, incomplete segments, timeout, malformed and truncated frames, unsupported traffic, timestamp ordering, packet loss and capacity limits.

## Measured replay cost

GCC 14.2 Release on x86-64 Linux 6.18.64 processed 771,200 packet observations over 200 cached replays. Median elapsed time was 4.31 ms per 3,856-packet replay. Aggregate throughput was 830,044 packets per second. Child user CPU totaled 0.615 s and system CPU totaled 0.258 s over 0.929 s elapsed, or 93.94% of one core during the active workload. Linux `wait4` reported a maximum RSS of 12.00 MiB across the child runs. This is process accounting and can include inherited launcher high-water accounting. It does not estimate heap size. The end-to-end run includes process startup, capture parsing, decoding, aggregation and CSV formatting to `/dev/null`. It uses a filtered, cache-warm pilot and does not establish live CPU use under mixed traffic. [Benchmark receipt](engine/benchmark.json)

Release and ASan/UBSan each passed 16/16 CTests with libpcap enabled and disabled. The 125-segment replay also passed in all four builds. The preserved native inference suite passed 1/1 and the dashboard API suite passed 21/21.

## Packet-backed cohort from the existing mirrors

Use the pinned original-style labelled ZIP and byte-addressable PCAPs in the bencorn mirror. The bvsam Parquet mirror can be an index once its transformed timestamps are cross-checked. Its recordings share the advertised capture hashes with bencorn and give no additional independent groups. Keep the previous CSV and range receipts as provenance.

Start a future acquisition checkpoint by scouting the Tuesday SSH interval, Wednesday DoS intervals, Thursday Web/Infiltration and Friday Bot/PortScan/DDoS, plus benign ranges on multiple days. Select source-time bands before inspecting model performance. The publisher schedule narrows the search, while tuple-rich label rows and observed packet boundaries determine eligibility. Read central directory and file ranges with a fixed per-checkpoint budget. Parquet column and row-group ranges can be used for discovery without pulling whole recordings. Archive member checksums and exact packet offsets support repeatability. Bound each time slice and keep enough margin for complete flows. Document if a family needs a broader slice than the budget permits.

For each selected range, retain only segments admitted from packets by the same C++ path. Join with recording identity, protocol, tuple, observed direction and time. Quarantine multiple candidates and incomplete coverage. Publish eligible counts and exclusions by day, family and episode. This profile may disproportionately omit short scans and unsuccessful attempts, so measure their coverage before proposing a target class mix. Preserve repeated frame observations for parity and audit their concentration and influence separately. Keep addresses, ports, recording identifiers, timestamps and label rules outside model inputs.

Group by recording day and documented episode, and keep repeated flows or overlapping slices together. The five days share one testbed. A cross-day split tests transfer within that testbed and may hold out entire attack families, so report those support gaps explicitly. If the admissible groups cannot support independent training, validation and a reserved test under the planned evaluation, the cohort remains blocked. The current pilot alone is insufficient. Training has not started.
