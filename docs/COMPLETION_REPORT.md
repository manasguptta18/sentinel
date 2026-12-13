# SENTINEL college demonstration: completion report

## One-second ML feasibility, 13 December 2026

Five cached IoT-23 packet/log pairs were checked against source hashes and the existing packet-level Zeek audit. The current live C++ window engine emitted 111,503 candidate windows; 31,980 received complete, consistent labels. One frozen 100-tree Random Forest was trained and measured on separate capture sessions. Its numerical scores were high, but 43/44 held-out malicious windows share one seven-value SYN vector and no malicious IPv6, UDP or ICMP windows were available. [The detailed measured report](realtime-ml/REPORT.md) records the NO-GO decision. The forest was **not deployed** or compressed; the existing working live rules, redesigned dashboard, alerts and Manual Check ML model remain unchanged. An offline-only packet-identity sidecar and reproducible quality/shortcut checks were added without changing live output.

---

## Dashboard redesign, 13 December 2026

The dashboard on `feature/real-time-ids` now has exactly two routes: Live Detection (`/`) and Manual Check (`/manual`). Navigation leaves the active sensor session and browser audio controller running. The live page uses actual backend window counters for normal/suspicious totals and protocol packet distribution, plus the sensor's captured-record counter for its packet-rate graph. It includes compact searchable/filterable activity, alerts, session history, CPU/RAM and an expandable rule-method disclosure. The manual page holds the unchanged native ML form, examples, results and development evidence. No sensor, detection rule, model or threshold changed.

The warning sound now has three stronger pulses, Test Sound, volume and mute controls, visible audio state/error handling, and per-alert-ID deduplication. A new alert can sound even when the session completes before the next dashboard poll. Headless Chromium tests exercise desktop and mobile navigation, manual native predictions, live API data, charts, filters, first and completion-time alerts, deduplication, mute, blocked/unavailable audio and responsive width. These tests simulate browser audio calls; actual speaker audibility remains a laptop check. See [dashboard instructions](../dashboard/README.md).

---

## Real-time extension, 13 December 2026

Branch `feature/real-time-ids` adds a passive C++ IPv4/IPv6 TCP/UDP/ICMP one-second window sensor, automatic active-interface selection, transparent scan/flood-rate rules, normal and suspicious activity in the dashboard, and rule alert history. It preserves the older completed-flow ML sensor and optional manual classifier. The cached 500-tree Random Forest cannot be used for these periodic windows because its nine training measurements describe completed IPv4 TCP flows; there is no compatible, independently labelled periodic-window corpus for a trustworthy new RF. Under the requested fallback policy, live outputs are explicitly **rules with no calibrated confidence**, not ML predictions. No new model was trained or compressed. [System details and recorded-packet evidence](FINAL_SYSTEM.md).

The real CTU-IoT-Malware-Capture-34-1 PCAP prefix replay processed 233,865 complete packet records into 22,498 windows: 22,412 normal and 86 suspicious. The first alert's source, destination and time correspond to malicious activity in the author-provided Zeek log. The PCAP ends with an incomplete record, so the replay is marked incomplete and exits 2. The output is not an independent accuracy evaluation. Cloud offline extraction used 0.225 CPU seconds, 0.379 wall seconds, and 2,332 KiB peak RSS; laptop live measurements remain outstanding.

Release CTest with libpcap enabled passed **19/19** after fixing an out-of-order controller statistics race. The new offline rule suite also passed with libpcap disabled and with ASan/UBSan enabled. The headless browser fixture passed desktop 1280×800 and mobile 375×812 layouts, including normal/suspicious activity, Start/Stop, sound generation and mute. Physical laptop capture, file capabilities and speaker output still require local checks. Earlier results below are historical and refer to the separate completed-flow model.

---

11 December 2026. Branch `research/cicids-csv-first`. The frozen v2 nine-feature model, threshold 0.7, earlier UNSW model/dashboard, historical research, and consumed-test status were preserved. No model fitting, feature changes, datasets, attack traffic, or hardware capture occurred in this completion work.

## Delivered

1. The native `sentinel-cic-v2-shadow` streams checked passive capture, completed-flow scores, periodic packet/flow/drop counters, endpoint identities, and final coverage/resource summaries. The selected C++ tree is still the only live inference implementation.
2. The loopback dashboard starts and stops a sensor only on the interface fixed at server launch. It shows visible suspicious-connection alerts, browser sound with a persistent mute switch, live sensor CPU/RAM and capture statistics, final coverage status, and optional manual classification.
3. Standard-library SQLite stores at most 5,000 alerts and 100 sessions under the user's private state directory. Running alerts are provisional; a failed or coverage-degraded session invalidates its alerts. Start/Stop input and event lines are bounded. Process-group SIGINT, then TERM/KILL on timeout, shuts down only the dashboard-owned sensor.
4. A root-owned native binary with only `CAP_NET_RAW` is the documented laptop capture setup. The dashboard remains unprivileged and loopback-only. `./sentinel YOUR_INTERFACE` is the single launch command after one-time setup.
5. The [final system guide](FINAL_SYSTEM.md) provides installation, architecture diagram, benchmark procedure, operating limits and troubleshooting scope.

## Verified checks in this cloud workspace

- Release with libpcap on/off and ASan/UBSan with libpcap on/off: **18/18 CTest groups in each of four configurations**. No sanitizer diagnostics observed.
- Native C++/Python controller/manual dashboard and preserved UNSW dashboard: **36/36 Python unit tests**. These include a real C++ link-time libpcap fixture consumed by the dashboard controller, malformed/coverage-loss handling, Start/Stop, SQLite status and request origin checks.
- Headless Chromium desktop **1280×800** and mobile **375×812**: live Start, visible alert, simulated audio call, mute, Stop, history, manual native classification, evidence display and no horizontal overflow passed using controlled fixtures. Physical speaker output remains a laptop check.
- Cached recorded classic PCAP: **3,856 packets, 125 native scores, peak 24 flow slots, zero reported drops, no degraded coverage**. This is recorded replay, not live laptop capture or a newly labelled evaluation.
- The laptop benchmark command was exercised against the native link-time fixture with a four-packet cap. It saved a complete report with process-resource fields and four observed fixture packets. This validates the procedure's plumbing only, not laptop performance.

Prior measured development results remain: 500-tree nine-feature forest **97.45% recall / 3.21% FPR** on validation; selected 105-node tree **96.29% / 1.41%** and **99.94% smaller** compressed model. The tree's SSH-Patator recall dropped from **78.80% to 69.16%**. Native/Python probability and label parity covered **180,497 development rows and 104 boundary probes** with zero discrepancies. The prior cloud warm-inference benchmark measured **1.95 MiB** native peak process RAM, excluding dashboard/capture. These are separate development/resource measurements and are not live detection accuracy or laptop benchmarks.

## Remaining limitations

Independent live detection accuracy is **unverified**. The selected model recognizes only the three supported CICIDS2017 development families; shared lab episodes limit independence. Live completed-flow membership differs from legacy CSV rows. IPv6, UDP, incomplete TCP, unsupported link types and capture degradation are unknown. A scored connection is visible only at completion, and the score is not calibrated proof of an attack. Browser sound requires an open tab and a user Start action. The cloud did not verify Omarchy file capabilities, capture an actual interface, or measure laptop CPU/RAM. Run the local setup and [benchmark procedure](FINAL_SYSTEM.md#laptop-benchmark) before presenting hardware measurements.
