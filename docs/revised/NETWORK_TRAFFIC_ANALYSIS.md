# Network traffic analysis on Linux

## What libpcap supplies

libpcap supplies captured bytes plus a timestamp, captured length and reported original frame length. Link type comes from the capture handle. Header fields must be decoded from those bytes; libpcap does not compute ML features. Availability depends on interface, link type, snapshot length, encryption and Linux/driver offloads.

| Direct field or metadata | Availability and current use |
| --- | --- |
| Timestamp, captured length, original frame length, link type | libpcap metadata. Inspection validates lengths and timestamps; the normalizer retains nanoseconds and source ordinal. Timestamp resolution does not guarantee clock accuracy. |
| Ethernet source/destination MAC, EtherType, VLAN IDs | Available when Ethernet headers/tags are present. Existing decoder accepts up to two tags and retains their observation domain. MACs are not in the current normalized feature export. |
| IPv4/IPv6 source and destination, transport protocol, IP length | Decoded and retained by the existing engine. Payload/frame size differs from IP bytes. |
| IPv4 TTL, DSCP/ECN, ID/fragment fields; IPv6 hop limit/traffic class/flow label | Available in captured IP headers. These are not additional implemented model inputs. Fragments remain rejected under the current profile. |
| TCP source/destination ports, flags, sequence/acknowledgement, advertised window and options | Available with sufficient captured header bytes. Ports are retained; other TCP fields are not exported by the current normalizer. Header availability is not stream reconstruction. |
| UDP ports, UDP length and checksum field | Available in a complete UDP header. Ports/IP length are used. Checksums are not verified; offloads can change what a capture sees. |
| Payload bytes | Available only up to snaplen; encrypted content is not application plaintext. The tool does not inspect or export payloads. |
| Kernel/libpcap capture statistics | Raw ps_recv, ps_drop and ps_ifdrop are reported when available. Their semantics differ by platform; zero ps_ifdrop does not prove zero interface loss. Upstream loss remains unknown. |
| Per-packet ingress/egress, process PID/UID, application identity | Not supplied by ordinary Ethernet packet bytes or pcap_pkthdr. PCAP_D_INOUT requests both capture directions but does not annotate each packet. The tool reports direction unknown. |
| Wi-Fi radio signal/channel information | Requires suitable hardware/mode and radiotap support. Managed Wi-Fi commonly supplies Ethernet-style packets. Monitor mode/radiotap are outside this tool. |

Sources: official [libpcap interface manual](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.10.5/pcap.3pcap.in), [packet-read interface](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.10.5/pcap_next_ex.3pcap), [statistics](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.10.5/pcap_stats.3pcap) and [nonblocking capture](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.10.5/pcap_setnonblock.3pcap). These are API/reference sources; laptop behavior still requires observation.

## Feature cost classes

| Class | Examples | Cost and implementation status |
| --- | --- | --- |
| Direct decoded fields | IP version/protocol, addresses, ports, IP length, timestamp, VLAN domain | Bounded header parsing; current normalizer exposes these. The existing protocol feature is direct. Addresses, ports and timestamps are inspection/flow metadata, not newly chosen model inputs. |
| Calculated statistics, existing | packets, ip_bytes, min_ip_bytes, max_ip_bytes, mean_ip_bytes, span_ms, mean_gap_ms, minor_direction_fraction, is_bidirectional | Existing shared one-second C++ finalizer. Counters/extrema update in constant space per active flow-window; bounded map/reorder operations add lookup/ordering cost. Mean gap is span/(n-1), not a stored gap distribution. |
| Calculated candidates, not implemented | Flag counts/ratios, variance, bounded rates | Could use small online state, but require a versioned formula, tests and measurement before becoming inputs. They are not selected in this phase. |
| Expensive candidates, not implemented | Reassembly, payload/DPI/string matching, large histograms/entropy, exact distinct-peer tracking and long cross-flow histories | More CPU, state, privacy exposure or dependence on complete traffic. They need explicit bounds and demonstrated benefit. No such feature is added. |

The benchmark measures the entire existing feature pipeline versus decoding, including flow/reorder management and CSV formatting to a discard stream. It does not isolate the cost of each individual statistic. Cost classifications are engineering estimates; measured totals are in MEASUREMENTS.md.

## Reused components and inspection boundary

sentinel-inspect is a separate Linux executable. Offline inspection calls the unchanged strict reader and packet observer; feature CSV bytes match sentinel --offline. The original C++ decoder, normalized packet schema, canonical flow key, one-second windows,100ms lateness, float32 feature output and4096-entry flow/reorder limits remain unchanged. IP addresses in samples/CSV use the existing32-hex-digit representation; IPv4 occupies the first four bytes.

Live inspection requires --authorized-interface NAME. It refuses the aggregate any interface, requests non-promiscuous Ethernet capture and both directions, sets snaplen256 and requests a1MiB capture buffer. Nonblocking reads and a5ms idle sleep keep the duration limit responsive. Default duration is10s, maximum300s; packet budget is at most10million. It does not transmit packets, attach kernel programs, request monitor mode or change interface settings. Another process may independently have enabled promiscuous mode; this tool does not alter that process.

Output contains bounded packet samples (at most16), the existing flow-feature CSV, existing quality diagnostics and inspection_metrics. No payload is exported or saved. All inspection runs explicitly report training_eligible=false. Known drops or unavailable capture statistics cause capture-wide degradation in the reused engine. Engine correction text capture_read_error is inherited for such incomplete collection. Loss/rejections and unknown upstream capture loss must not be interpreted as complete training coverage. First/last windows remain incomplete. A256-byte snapshot can truncate long extension/option chains, which remain explicit rejections.

For offline inspection the authoritative record/flow/loss totals are the existing reader summary. Redundant metric totals unavailable through its observer are null. Input errors and output failures return nonzero without a successful inspection_metrics record. Quiet mode discards feature CSV but still measures its formatting. Capture startup precedes the internal duration deadline; the laptop command also has an outer timeout.

Cloud tests use synthetic packets and a link-time libpcap fixture, never a real interface. The fixture exercises idle deadlines, packet limits, drops, missing statistics, metadata errors and unsupported link types. It is not evidence that capture works on a particular Linux NIC. The real laptop checks are in README.md and MEASUREMENTS.md.
