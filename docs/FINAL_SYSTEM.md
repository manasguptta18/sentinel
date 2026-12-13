# SENTINEL real-time monitoring prototype

## Architecture

```mermaid
flowchart LR
  A[Authorized Ethernet interface] --> B[Passive libpcap]
  B --> C[Checked C++ IPv4/IPv6 TCP/UDP/ICMP decoder]
  C --> D[Bounded one-second windows]
  D --> E[Transparent scan and rate rules]
  E --> F[Local dashboard and audible alerts]
  F --> G[SQLite alert and session history]
  H[Optional manual nine-feature form] --> I[Frozen native CICIDS2017 tree]
```

Live monitoring uses transparent rules, **not** the frozen ML model. The model requires completed IPv4 TCP flow measurements incompatible with one-second TCP/UDP/ICMP windows. Rule results carry `method=rule` and `confidence=null`. A normal result means only that no threshold fired. SENTINEL is a passive experimental shadow monitor, not a validated intrusion classifier or packet blocker. The previous models, dashboards and research remain preserved.

The later [one-second IoT-23 ML feasibility check](realtime-ml/REPORT.md) used this same C++ window engine for packet-derived training features. Its held-out scores were dominated by one repeated SYN-packet vector, so no new ML model was deployed. The rule-based live method and separate manual model remain unchanged.

The C++ sensor groups packets by directed source, destination and protocol. Each one-second window counts packets, IP bytes, TCP SYN/RST flags and up to 256 unique destination ports per key. It holds at most 4,096 keys. Rules flag 12 SYN packets aimed at 12 distinct ports, 100 SYN packets/s to a destination, 200 UDP or ICMP packets/s, or 500 other packets/s. These thresholds are heuristics with no calibrated confidence or measured detection accuracy. Slow and distributed attacks may be missed; legitimate bursts may trigger alerts. Capture is nonpromiscuous with a 256-byte snaplen and no retained payload. IPv4 fragments, IPv6 fragment headers, ARP and other unsupported traffic are counted as excluded. Malformed/truncated headers, late packets, loss and capacity overflow mark coverage degraded; they are never silently normal.

## Installation and operation

Follow the one-time [Omarchy setup](../README.md#omarchy--arch-setup-once). Install the root-owned sensor with mode 0755 and only `cap_net_raw=ep`; run `./sentinel` as an ordinary user. Open http://127.0.0.1:8766 and press Start monitoring. The sensor selects an active nonloopback broadcast Ethernet interface, preferring the default route, and the UI shows its actual choice. An explicit authorized interface can be passed to the Python server if automatic selection is wrong. The server binds only to loopback and checks Host/Origin.

Stop sends SIGINT to the owned sensor process group, then SIGTERM/SIGKILL if needed. A session ends after 300 seconds or 100,000 packets. The browser enables sound after a Start or Test Sound gesture; Mute affects sound, not visible alerts. SQLite state at `~/.local/state/sentinel/history.sqlite3` has mode 0600 in a 0700 directory. It retains at most 100 sessions and 5,000 alerts. Recent activity holds at most 100 windows. No raw packet payload is saved. Failed or incomplete sessions invalidate stored alerts. The optional manual form invokes the preserved native tree separately.

The dashboard has two routes: `/` is Live Detection and `/manual` is Manual Check. Navigation changes the view without ending the sensor session, polling or alert audio. Live counters count backend window results; the protocol chart sums decoded packet counts from those windows, while the traffic graph shows changes in the sensor's captured-record counter. Recent activity is searchable and filterable, and its scroll position is retained during updates. The manual page holds all nine inputs, examples, model outputs and previously measured development evidence. Detection-method details remain in a compact expandable panel on the live page.

Browser audio uses three warning pulses after the Start gesture. Test Sound, volume and mute controls are available. The interface reports enabled, blocked or unavailable audio; errors are shown. Each newly observed alert ID is sounded at most once, including an alert received as a session completes. Existing history loaded when the page opens is silent. Physical speaker audibility still depends on the laptop/browser output and must be checked locally with Test Sound.

## Genuine recorded packet replay

The same decoder, windows and rules read classic Ethernet PCAP through `sentinel-realtime --offline FILE`. A cached CTU-IoT-Malware-Capture-34-1 prefix of 233,865 complete packet records yielded 170,980 decoded IP packets and 22,498 windows: 22,412 normal and 86 suspicious (56 `tcp_syn_flood`, 30 `high_packet_rate`). Its first alert at Unix time 1545426295 counted 1,103 TCP SYN packets from 192.168.1.195 to 66.67.61.168. The author-provided Zeek log labels the corresponding tuple/time malicious `PartOfAHorizontalPortScan`. The heuristic name describes packet rate and is **not** a verified family classification. The prefix excludes 57,489 fragments and 5,396 other EtherTypes, with zero rejected, late, capacity or reported-loss records. The cached file ends with a partial record; replay used `--packets 233865`, reported `input_complete=false` and exited 2. This verifies real packet-to-rule operation, not recall or false-positive rate.

The cloud replay used 0.225 CPU seconds over 0.379 wall seconds, 2,332 KiB peak RSS and processed about 617,000 records per wall second with output redirected to a local file. This is **offline cloud throughput**, not a laptop live-capture benchmark. The frozen ML model's prior benchmarks measure a different protocol and cannot serve as an optimization comparison for this rule sensor.

## Laptop tests still required

After installation, verify that the selected interface is yours, Start/Stop work, normal activity appears, browser sound/mute works, and capture drop counts are meaningful. Test alerts only using authorized recorded replay or an isolated lab; do not generate attack traffic on a shared network. File capabilities, live capture, interface selection, laptop sound and laptop CPU/RAM remain untested in this cloud workspace.

For a 30-second passive benchmark:

```bash
python3 -m dashboard.benchmark_sensor --seconds 30 --out "$HOME/sentinel-benchmark.json"
```

Record three runs under a documented benign workload. The output contains interface, half-second sensor CPU/RSS samples, native CPU/wall/peak RSS, packets, drops, unknowns and records/s. Report actual laptop values, not cloud fixture estimates.

## Development verification

```bash
cmake -S . -B build-local -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON
cmake --build build-local -j2
ctest --test-dir build-local --output-on-failure
python3 -m unittest dashboard.test_live_monitor dashboard.test_cic_v2 -v
```

The realtime CTest uses controlled IPv4/IPv6 TCP/UDP/ICMP PCAPs. The dashboard tests use controlled sensor events. An optional Chromium test checks visible activity, browser sound and mute. These fixtures do not establish attack accuracy.
