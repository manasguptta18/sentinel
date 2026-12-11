# SENTINEL final system guide

## What runs

```mermaid
flowchart LR
  A[Authorized Ethernet interface] -->|passive libpcap, both directions| B[Native C++ checked decoder]
  B --> C[Bounded TCP segment aggregator]
  C -->|nine frozen flow values| D[105-node native decision tree]
  D -->|JSONL score or unknown| E[Unprivileged local dashboard controller]
  E --> F[Visible and optional audible alerts]
  E --> G[SQLite alert and session history]
  E --> H[127.0.0.1 dashboard]
  I[Optional manual feature entry] -->|same native model| D
```

The dashboard controls `sentinel-cic-v2-shadow` as a child process. It never parses packets or duplicates the model. The native process reads one named interface nonpromiscuously, checks each packet envelope, and uses the previously tested bounded CIC engine. Complete supported TCP segments are classified at first FIN. The controller reads bounded JSON lines, samples the sensor's `/proc` CPU and RSS counters, and stores only suspicious model scores plus a capped session log. Unsupported or incomplete observations are unknown. There is no firewall or packet blocking.

## Installation and permissions

Use the one-time Omarchy/Arch setup commands in [README.md](../README.md#omarchy--arch-setup-once). Install the compiled sensor under `/usr/local/libexec/sentinel` as **root-owned**, mode `0755`, then grant **only** `cap_net_raw=ep` to that installed binary. The build tree remains unprivileged. Do not run the Python server with sudo or grant capabilities to Python. Confirm the installed sensor is not user-writable and `getcap` reports exactly the intended capability. Reinstall and regrant after a sensor rebuild. Some hardened kernels/filesystems may reject file capabilities; in that case Start reports an error and laptop permission setup needs local investigation. The server binds to `127.0.0.1`, checks Host/Origin, rejects oversized requests, and never accepts a command or interface from its web API. The selected interface is fixed at launch.

Run `./sentinel YOUR_INTERFACE` from the repository root as your normal user. Open `http://127.0.0.1:8766`. Start and Stop are in the top card. A session ends after five minutes or 100,000 observed packets even if the page remains open. Ctrl+C stops the dashboard-owned process. Mute affects only browser sound and persists in that browser; visible alerts continue. If the tab is closed while capture runs, the sensor continues until the configured bound or until the server is stopped. The optional manual form below Live Monitoring calls the same frozen native tree.

SQLite state is in `~/.local/state/sentinel/history.sqlite3`, with directory mode `0700` and file mode `0600`. It retains at most 5,000 alerts and 100 sessions. Recent dashboard views show at most 100 alerts and 20 sessions. No full packet payloads or captures are written by the dashboard. Delete or back up the state directory using normal user permissions when appropriate for a demonstration.

## Failure and coverage behavior

Alerts are **provisional while capture is running**. If the sensor exits without a valid summary, reports packet loss/coverage degradation, or returns an error, that session and its saved alerts are marked invalidated. An alert is a model output, not proof of an attack. The dashboard shows captured records, completed flows, reported drops, CPU percentage of one core, and sensor RSS. Upstream loss may be unknown even when libpcap reports zero drops. The sensor's flow capacity and capture limits bound memory, and SQLite history is capped. The controller sends SIGINT to its own process group on Stop, then SIGTERM/SIGKILL on timeout. It does not terminate unrelated processes.

Current scope is verified **IPv4 TCP Ethernet completed segments**. UDP, IPv6, unsupported links, malformed or incomplete connections, and ambiguous timing are outside the trained live profile. TCP first-FIN segmentation differs from legacy CSV row membership. Scoring waits for a completed connection; it is not early-warning detection. File capabilities and actual interface capture have **not** been exercised in this cloud workspace.

## Verified achievements

- Frozen nine-feature 105-node tree at threshold 0.7; no retraining or model/feature changes for this final system work.
- Native packet capture, bounded segmentation and inference path; recorded-PCAP and libpcap link-time fixture checks.
- Loopback dashboard Start/Stop, live counters, CPU/RAM display, alert sound/mute, optional manual classifier, and SQLite history.
- Controlled backend, browser, and native integration tests without opening a real interface. See the final completion report for exact run counts.

The prior 500-tree model reached 97.45% malicious recall and 3.21% false-positive rate on grouped CICIDS2017 **development validation**; the selected compact tree reached 96.29% and 1.41%. Serialized model reduction was 99.94%, but SSH-Patator recall dropped from 78.80% to 69.16%. Those sessions share lab attack episodes. There is no fresh independent test or verified live detection accuracy. The consumed Friday test was not reopened. Historical UNSW work and the manual UNSW dashboard remain preserved.

## Laptop benchmark

After one-time installation, use one authorized interface and a repeatable benign workload that you document yourself. No traffic is generated by this procedure. Run:

```bash
python3 -m dashboard.benchmark_sensor --interface YOUR_INTERFACE --seconds 30 --out "$HOME/sentinel-benchmark.json"
```

The report contains half-second sensor CPU/RSS samples, the native process wall/CPU/peak-RSS summary, packet/flow counts, drops, unknowns, and observed packets/s. Repeat three times under comparable traffic and record host CPU/RAM, interface, workload, offload settings, and capture permissions. Report medians **only from the laptop outputs**. An idle or very small capture cannot establish sustained throughput or detection quality. Do not interpret simulated fixtures or the existing cloud inference microbenchmark as laptop hardware results.

## Development checks

```bash
cmake -S . -B build-local -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON
cmake --build build-local -j2
ctest --test-dir build-local --output-on-failure
python3 -m unittest dashboard.test_live_monitor dashboard.test_cic_v2 dashboard.test_dashboard -v
```

Optional browser checks require Playwright and Chromium and use a fake sensor: `python3 -m dashboard.test_live_browser`. The default runtime needs no Python ML library, web framework, Node runtime, or database server.
