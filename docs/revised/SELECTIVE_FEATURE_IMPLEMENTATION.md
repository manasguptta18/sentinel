# Selective C++ feature extraction

Implemented28 November2026 (Asia/Kolkata), continuing the tree at `3cb648afee9f51d71adfb9b972057ed29675936b`. The objective remains compressing one future model while measuring its quality and resource use. No model was trained, dataset selected for training or extra networking architecture introduced.

## What works

The existing shared decoder/window engine now supports28 features. Omit `--features` to retain the original10-feature v1 CSV, diagnostics and packet sidecar. Explicit `--features all`, `--features legacy` (the ten values under the selective v2 contract), or an ordered comma-separated list requests the new engine. `--list-features` prints all supported names, stable IDs and units. Selection is available in `sentinel --offline`, and every `sentinel-inspect` feature mode: recorded PCAP, bounded synthetic benchmark and authorized live interface.

Examples:

```bash
./build-inspection/sentinel --list-features
./build-inspection/sentinel --offline capture.pcap --features all
./build-inspection/sentinel --offline capture.pcap --features protocol,packets,mean_ip_bytes,syn_count
./build-inspection/sentinel-inspect --offline capture.pcap --features all --quiet
```

No trained-model loader is added. Future model code can call `features::Plan::select(span<Id>)` with its ordered IDs, or pass the same validated list through `Plan::parse`. Unknown/deferred IDs/names, duplicates, empty lists, more than28 features and selections longer than1024 characters fail before capture/file processing. Output order is exactly the requested order. Whitespace and aliases are not silently normalized. `--features` cannot accompany decode-only benchmark mode.

## The28 calculations

Let N be accepted event-time-ordered packets in one1s half-open window of one canonical bidirectional flow; L_i is validated IP bytes. A/B are lexically ordered address/port endpoints, not client/server or NIC ingress/egress. Protocol is6/17; IP version is4/6. The window/lateness/capture-quality profile remains unchanged.

| Features | Definition |
| --- | --- |
| protocol; packets; ip_bytes | IP protocol; N; sum L_i |
| min_ip_bytes; max_ip_bytes; mean_ip_bytes | Minimum, maximum, sum L_i/N |
| span_ms; mean_gap_ms | (last-first)/1e6; span_ms/(N-1), zero for singleton |
| minor_direction_fraction; is_bidirectional | min(N_A,N_B)/N;1 when both counts are positive, else0 |
| ip_version |4 or6, separate from protocol |
| packets_a; packets_b |N_A and N_B |
| ip_bytes_a; ip_bytes_b |Sum L_i in the named canonical direction;0 for absent side |
| ip_bytes_stddev |sqrt(M2_length/N), population standard deviation, singleton0 |
| gap_stddev_ms |Population standard deviation of adjacent sorted event-time gaps in milliseconds;0 for fewer than two packets |
| gap_min_ms; gap_max_ms |Minimum/maximum adjacent gap, including equal-timestamp zero gaps;0 for singleton |
| syn_count; ack_count; fin_count; rst_count; psh_count; urg_count; ece_count; cwr_count |Number of accepted TCP packets with the named bit set;0 for UDP. A packet can increment several counts. |
| syn_without_ack_count |TCP SYN set and ACK clear;0 for UDP |

Stable IDs retain the researched48-candidate positions, including gaps for deferred features. Welford moments use binary64 with population normalization, then finite float32 export in the requested order and round-to-nearest mode. Existing ten-feature finalization and selective finalization use **one common value function**. There is no second Python feature implementation. IP sizes include the appropriate IP headers/extensions; they are not Ethernet or transport-payload lengths. No raw IP, port, capture ID, label or absolute timestamp is a model feature.

## Selective work and bounded memory

An immutable plan is resolved once. Its identity is cached once, not reconstructed for every exported row. No per-packet name lookup, plugin system, reassembly or cross-flow history is added.

Only selected size/gap moments, gap extrema, directional byte totals and requested flag counters are updated. Min/max lengths and directional packet counts are gated in the common aggregate. Mean gap uses count/first/last time without collecting gap-distribution statistics. Flags are retained by the decoder only if the plan needs them. Parsing/header validation, checked packet/byte totals, event times, watermarks, membership and loss/completeness diagnostics remain mandatory regardless of selected outputs. The checked total-byte counter is also retained for consistent overflow admission even when not requested.

The existing bounded map and reorder queue remain. Optional statistic vectors and a free-slot pool are allocated once at engine initialization, sized by the configured flow capacity (1..65536); no new statistic allocation occurs during a packet update. Slot release/reuse resets all selected state. The existing map still allocates bounded nodes when new flow-windows arrive. No claim of an allocation-free entire engine is made.

At4096 flow slots, measured vector payload capacity is:

| Plan | Optional capacity bytes | KiB |
| --- | ---: | ---: |
| Legacy default10 |0|0|
| Full28 |589,824|576|
| Subset4 |65,536|64|
| Subset8 |229,376|224|

These figures include the selected engine's free-slot pool and selected statistic columns, but exclude map nodes, mandatory aggregate, reorder packets, vector objects/allocator overhead, streams, shared libraries and capture buffers. Full28 is144 optional bytes/slot, below the256-byte design ceiling. There is no unbounded allocation product: maximum capacity is checked before vector allocation. Common aggregate layout gains one slot index (8 bytes on the tested x86-64 host), including legacy mode; unused fields in that fixed aggregate do not disappear. Whole-process RSS must be measured separately.

The `feature_work` diagnostic records actual updater counts and optional state bytes for explicit plans. Tests prove disabled moments/extrema/flag counters stay inactive. Work counters have checked overflow. Numeric failure or missing required normalized flags fails or degrades coverage; it is never silently filled with invented values. Existing rejection, lateness, capacity, output-failure and incompleteness policies stay in force.

## Version and compatibility boundary

The default retains `sentinel.flow-window.v1` / `sentinel.packet.v1`, original column order and diagnostic bytes. Explicit selection emits `sentinel.flow-window.v2` with metadata:

`schema,window_start_ns,domain,flow_ip_version,endpoint_a,port_a,endpoint_b,port_b,complete,plan_id`

Only requested feature columns follow. The metadata name `flow_ip_version` avoids duplicating the optional `ip_version` feature name. `plan_id` contains ordered stable IDs; the config records names, units, window, lateness and capacities. All metadata remains outside model inputs. No downstream code should guess inputs from all CSV columns.

Explicit plans declare `sentinel.packet.v2`; `--packet-events` appends nullable `tcp_flags`. It is present for TCP only when the plan requests flags, blank for UDP or unrequested flags. Zero is a valid observed TCP flag value. The old packet sidecar remains unchanged by default. The decoder's in-memory struct gains this optional field; no binary struct ABI is promised. Offline and live adapters pass the same flag-retention requirement into the same decoder and same finalizer.

The archived labelled-dataset builder still intentionally accepts only its frozen v1 schema. It will reject v2 until a later explicit pipeline adaptation validates the new contract and feature whitelist. This implementation does not claim DIAD/native CSV equivalence, adequate labelled IPv6 data or detection quality. DIAD's producer/paired-evidence gate remains open.

## Tests and measurements

See [test/compatibility evidence](selective-engine/validation.json), [byte-compatibility hashes](selective-engine/compatibility.json) and [raw benchmark runs](selective-engine/benchmark.json). The old source reports and consumed historical experiment are preserved. The benchmark uses identical generated mixed traffic for every plan and an optional preserved pre-change executable; no packets are sent. It measures reading, decoding, reordering, aggregation, finalization and CSV formatting to a discard stream. Fewer exported columns are part of the measured saving; this is not an isolated arithmetic microbenchmark.

Local validation builds Release and ASan+UBSan with libpcap enabled and disabled. Existing parser/CLI/offline/control tests remain; new C++ tests independently check18 additions, all256 flag combinations,60 ordered subset/permutation plans, zero/singleton/one-sided cases, slot reuse, disabled work/allocation, plan limits and coverage equivalence. Adapter tests check all28 singleton selections, IPv4/IPv6 TCP/UDP, IP/TCP options/extensions, packet sidecars, malformed/late/capacity/output failures, and byte-identical recorded/simulated-live exports. Real hardware live capture remains a local laptop test, not cloud evidence.

## One Omarchy validation block

Run in your checkout. The first section is offline and needs no capture privilege. The optional final section passively monitors only an interface you explicitly authorize; leave it disabled to perform no live capture. It never enables promiscuous mode, transmits traffic, changes interface settings or attaches a kernel program.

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

Cloud timings are not expected laptop timings. Repeat the bounded benchmark on the laptop, inspect min/max variability, and review live loss/unknown coverage before making deployment claims. All inspection exports remain training-ineligible. Next work is finding sufficient independent, reliably labelled raw network captures and adapting the dataset pipeline explicitly to the selected v2 feature contract. No training occurs here.
