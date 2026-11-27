# Selective extraction: actual validation and performance

28 November2026 (Asia/Kolkata). Starting remote commit: `3cb648afee9f51d71adfb9b972057ed29675936b`. The complete implementation and local command block are in [SELECTIVE_FEATURE_IMPLEMENTATION.md](SELECTIVE_FEATURE_IMPLEMENTATION.md). No model was trained and no real interface was opened.

## Measured comparison

All profiles read the same27,113,280-byte generated classic PCAP:250,000 packets,64 bidirectional flows, equal IPv4/IPv6 and TCP/UDP, varying payload sizes/TCP flags, and supported IP/TCP options and IPv6 extensions. SHA-256: `fb0614c6d401612c60fdcb69ebaa81f1dba4a246b4b6b8d953c696cce1088ce5`. Each profile has one warm-up and five measured repetitions, with rotated execution order. All build/test processes stopped before measurement. Each repetition ran in a fresh process.

Cloud host: AMD EPYC 9V74 80-Core Processor; Linux-6.18.57-x86_64-with-glibc2.41; c++ (Debian 14.2.0-19) 14.2.0. Three affinity CPUs, a two-core cgroup CPU quota and8GiB memory limit. Release build, libpcap ON, sanitizers OFF. Raw environment, build flags, binary hashes, commands, every run, medians and min/max are in [benchmark.json](selective-engine/benchmark.json).

| Profile | Median CPU s | Median wall s | Median packets/s | Median process peak RSS KiB | Optional state KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Preserved pre-change10 |0.115951|0.115960|2,155,924|2,344|0|
| Current default10 |0.127761|0.127763|1,956,751|2,384|0|
| Full28 |0.171341|0.171420|1,458,409|2,980|576|
| Selected4 |0.106489|0.106491|2,347,613|2,432|64|
| Selected8 |0.118273|0.118312|2,113,057|2,604|224|

The four-feature selection is `protocol,packets,mean_ip_bytes,syn_count`. The eight-feature selection adds size/gap moments and uses `protocol,packets,mean_ip_bytes,ip_bytes_stddev,mean_gap_ms,gap_stddev_ms,syn_count,rst_count`. These are software benchmark profiles, not selected/trained models or evidence of detection quality.

The selected4 profile used37.8% less median CPU time than full28 and18.4% less median whole-process peak RSS in this run. Its optional statistic/pool capacity fell from576KiB to64KiB (88.9% reduction). Optional capacity is not total memory, and fewer output columns reduce CSV-formatting work as well as statistic work.

**Known overhead:** the current ten-feature default used10.2% more median CPU time than the preserved pre-change executable in this accepted run. Output compatibility is not performance identity. A cached plan identity and a fixed-size legacy export avoid unnecessary reconstruction/dispatch work, but the measurement still shows overhead from the integrated implementation/run environment. Exact attribution was not profiled. Do not claim the legacy path has no regression. Verify this tradeoff on the laptop before deployment.

| Profile | CPU min..max s | Peak RSS min..max KiB |
| --- | ---: | ---: |
| Preserved pre-change10 |0.109839..0.122151|2328..2352|
| Current default10 |0.124387..0.144353|2356..2408|
| Full28 |0.170444..0.175555|2928..2988|
| Selected4 |0.100195..0.113034|2428..2468|
| Selected8 |0.114626..0.126383|2600..2624|

Each busy replay used approximately100% of one core while running. That percentage does not mean full28 costs the same total CPU as a subset: total CPU seconds and packets/s differ. No idle/live CPU measurement was performed. All250,000 records were decoded and aggregated in every measured run; zero late packets, capacity drops, arithmetic overflow, corrections or rejected records. First/last observed windows remain conservatively incomplete; no benchmark row is being used for training.

## Actual software validation

All four final configurations passed12/12 CTest cases: Release with libpcap ON/OFF and ASan+UBSan with libpcap ON/OFF. Each configuration ran4,122 C++ selective checks. OFF configurations skipped two PCAP-dependent adapter subtests and two older inspection subtests; normalized-packet/feature tests still ran. No sanitizer diagnostic was observed. [Validation/build source hashes](selective-engine/validation.json).

Independent expectations cover every18-feature addition; all256 TCP bit combinations; singleton/equal-timestamp/one-direction behavior;60 ordered subset/permutation plans; every individual feature versus full extraction; optional block/work suppression; slot reuse; numeric/plan/capacity limits; malformed/late/output failures and consistent coverage diagnostics. Seven PCAP adapter cases cover IPv4/IPv6 TCP/UDP, IPv4/TCP options and IPv6 destination extensions. The link-time simulated live adapter produces byte-identical CSV to recorded replay with the same plan and packets. It opens no socket and is not a real NIC test.

The preserved pre-change executable was compared with the current default on a10,000-packet mixed fixture and cached complete Hue/Torii captures (21,664 and50,156 records). Feature CSV, diagnostics and packet sidecars are **byte-identical in all three cases**. [Input/output hashes](selective-engine/compatibility.json). Cached captures were read only for regression; no label processing, new evaluation split or model fitting occurred.

## What is ready and what remains

The28-feature own-schema engine and ordered selective execution are ready for further dataset-pipeline work. The existing v1 default is preserved; explicit selections use v2. The same C++ decoder/window/finalizer supplies offline and live adapters. Optional vectors are bounded and allocate only enabled statistic columns; a plan with no optional statistics allocates no statistic/pool payload. Mandatory count/checked-byte/timestamp/quality state remains active.

These measurements include PCAP reading, decoding, reordering, aggregation, finalization and CSV formatting to a discard stream. They exclude network collection, kernel buffers, inference, training and model compression. They are synthetic cloud replay results with a warm page cache, no CPU affinity/governor control and limited repetitions, not guaranteed laptop or real-network throughput. Do not extrapolate a CSV speedup directly to future in-memory model inference.

Real laptop selected-feature capture, driver/offload behavior, loss under load and laptop CPU/RAM remain local tests. Native DIAD feature equivalence and real labelled IPv6 evidence remain unverified. The archived dataset builder intentionally rejects v2 until its plan/whitelist/configuration checks are explicitly adapted. No trained model, detection accuracy or compression saving is claimed.

The next task is sufficient independent, reliably labelled raw captures, with licensing/provenance, packet/session/time alignment, duplicate/device grouping, class support and honest IPv6 coverage. Preserve the consumed historical test. Choose/freeze the model input contract before later baseline/compression comparisons; do not train on these synthetic fixtures or tiny cached smoke groups.
