# Resolved Wednesday witness: legacy appendix absorbs a reused connection

Starting remote commit: `65e95571c466cacb19d102ee7ee80290cd1f5fb5`.

The previous short-range mismatch was a wrong packet-to-annotation pairing, not a demonstrated C++ arithmetic or transport-length defect. Contiguous source context now covers 2017-07-05 13:47:50.258947 to 13:52:17.257391 UTC. It contains 610,305 packet records, including 37 packets on TCP tuple 172.16.0.1:59892 → 192.168.10.50:80. No packet bytes were fabricated, repaired, reordered or deduplicated. Full source ranges remain outside Git in the compressed resume cache.

## Exact correspondence

| Statistic | Reconstructed legacy segment | CSV row 177188 |
|---|---:|---:|
| Start, UTC |13:50:02.942144|10:50 local, minute precision|
| Duration, microseconds |85,402,848|85,402,848|
| Forward packets |6|6|
| Backward packets |4|4|
| Forward payload bytes |354|354|
| Backward payload bytes |11,595|11,595|
| Maximum payload bytes |11,584|11,584|
| Initial TCP window |274|274|

This observed segment starts with ACK (flags 0x10), after the preceding first-FIN closure. It contains a later initial SYN on the reused tuple and closes at 13:51:28.344992. The inspected legacy producer does not reset on that new SYN or on RST. Thus its segment can combine connection appendices and a subsequent connection.

The earlier SYN-started nine-packet witness at 13:50:02.938716–13:50:02.941349 is inside the *preceding* legacy segment, which started with RST at 13:48:24.048757. Its 2,633 microseconds and 11,922 payload bytes were correctly calculated, but it was incorrectly proposed as the packet membership of the minute-matched row177188. The CSV row is numerically explained by the full context; it is not evidence of an admissible SYN-started training example or successful intrusion. Neither mixed legacy segment is admitted to the restricted profile.

## Correction and regression

`cohort/admission.py` defines source-admission-v2, requiring 120 seconds of preceding exporter-state context for a byte range, unless it starts at actual capture offset zero. It additionally checks initial SYN without ACK/FIN/RST and first-FIN closure. Reconstruction retains all observed tuple traffic before candidate selection; it does not reset the legacy state on a new SYN. Native handshake, packet-quality, unique annotation and feature checks remain mandatory. The one-second *trailing* edge guard remains. This strengthens evidence of the existing profile, not a change to feature arithmetic, labels or frozen class-support/quality gates.

The historical small-range `cohort/build.py` now uses the shared admission check and writes `cohort-context-v2.jsonl`, `cohort-context-v2-summary.json` and `mismatch-context-v2.json`. Earlier output files and published counts remain preserved; they must not be promoted as a newly certified cohort. The original engine/replay fixtures remain useful arithmetic evidence. Historical reproduction is available at their original commits.

Eight independent regression tests cover the real row's base statistics, old-window mispairing, new SYN inside warm-start state, timeout/FIN precedence, nonmonotonic tuple time, insufficient context, exact context boundary, and cached-source integrity/contiguity. These tests do not train or load a model. The forensic replay in admission.py is a single-tuple research check, not a replacement packet engine or inference implementation.

## Producer evidence

- Inspected [legacy FlowGenerator.java](https://github.com/ahlashkari/CICFlowMeter/blob/15b379ae8db327172cb4e2dd0831e0ccf6ff805c/src/main/java/cic/cs/unb/ca/jnetpcap/FlowGenerator.java): `addPacket` checks age >120 seconds, then FIN, otherwise appends; no new-SYN or RST reset. The exact original release binary remains uncertified, so this finding is scoped to the observed witness and inspected source behavior.
- [CICIDS2017 capture/annotation provenance and terms](../HF_PACKET_VERIFICATION.md) remain unchanged. These are unofficial, pinned mirror bytes, not a newly publisher-authenticated copy.
- [Engelen et al., WTMC2021](https://intrusion-detection.distrinet-research.be/WTMC2021/) documents TCP appendices and flow/label faults. It supports the mechanism, not a claim that every mismatch has the same cause.
- `witness.json` retains source offsets, packet-header metadata/frame hashes, all same-tuple annotation summaries and reconstructed boundaries. `Wednesday-context.json` and `ranges.json` bind the expanded observation to immutable mirror revision 811c007f08d693a8a8b4226c197c138391806ce6.

The separate expanded-cohort audit determines readiness; resolving one witness does not certify the entire dataset.
