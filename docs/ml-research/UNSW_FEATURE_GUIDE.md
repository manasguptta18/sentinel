# All 42 prepared UNSW input features, in simple English

**Later checkpoint:** [BASELINE_RESULTS.md](BASELINE_RESULTS.md) now records authorized validation-only baseline training. Statements below about no models/training describe this earlier audit/proposal checkpoint. Source/split/preprocessing evidence remains frozen; final-test performance remains unused and no compression has been performed.

These are the **actual 42 input columns** in the downloaded 45-column prepared tables, in their original order. They are independent of the frozen C++28 catalogue. Definitions use the UNSW feature dictionary (a pinned 4,007-byte witness is listed in ml/unsw_sources.json) and publisher documentation. Some older dictionary names differ from the prepared headers; aliases are explained below. We preserve the supplied numbers, not recomputed formulas.

“Source” and “destination” are the original flow's recorded orientation. They do not automatically mean local/outgoing and remote/incoming. A zero can mean no corresponding activity or protocol applicability; zero is not automatically missing. This explanation does not certify that every field is live-reproducible or causally available in C++.

| Input | Simple meaning | Unit/type/caution |
| --- | --- | --- |
| dur |How long the recorded flow lasted.|Seconds. |
| proto |Recorded network/transport protocol, such as tcp, udp or ospf.|Nominal category, not an ordinal number. |
| service |Recognized service, such as http, dns or ftp.|Nominal; `-` means unspecified/unrecognized service and is retained as a real category. |
| state |Extractor's connection/transaction state.|Nominal code; meanings depend on protocol, not an ordered score. |
| spkts |Packets in the recorded source-to-destination direction.|Count. |
| dpkts |Packets in the reverse direction.|Count. |
| sbytes |Bytes sent source to destination.|Bytes as the source extractor defines them, not assumed identical to our C++ IP-byte measure. |
| dbytes |Bytes in the reverse direction.|Bytes. |
| rate |Recorded packet rate for the flow.|Packets/s; preserve native value, do not infer an exact formula from the name. |
| sttl |Source-direction IP time-to-live value.|Header/hop-limit-related integer; can reveal lab/device identity. |
| dttl |Reverse-direction time-to-live value.|Same caution. |
| sload |Source-direction traffic rate.|Bits/s in the source dictionary. |
| dload |Reverse-direction traffic rate.|Bits/s. |
| sloss |Source packets classified as lost/retransmitted.|Extractor-derived count, not a direct capture-drop counter. |
| dloss |Reverse-direction lost/retransmitted packets.|Same caution. |
| sinpkt |Time between source-direction packets.|Milliseconds per dictionary; do not substitute C++ gap_ms blindly. |
| dinpkt |Time between reverse-direction packets.|Milliseconds. |
| sjit |Variation/jitter in source packet timing.|Dictionary describes milliseconds; preserve supplied extraction semantics. |
| djit |Variation/jitter in reverse packet timing.|Same caution. |
| swin |Source TCP advertised window value.|TCP window field; no application-success meaning. |
| stcpb |Source TCP base sequence number.|Sequence-number value; may behave like an incidental identifier. |
| dtcpb |Reverse TCP base sequence number.|Same caution. |
| dwin |Reverse TCP advertised window.|TCP window value. |
| tcprtt |Recorded TCP connection-setup round-trip time.|Source definition: synack + ackdat; timing value in the native table. |
| synack |Time between SYN and SYN/ACK in connection setup.|Native TCP setup interval, commonly seconds; not a Boolean SYN/ACK flag. |
| ackdat |Time between SYN/ACK and the following ACK.|Native TCP setup interval; not an ACK packet count. |
| smean |Mean packet size source to destination.|Bytes; older dictionary alias smeansz. |
| dmean |Mean packet size in reverse direction.|Bytes; alias dmeansz. |
| trans_depth |Depth of pipelined HTTP request/response transactions.|HTTP transaction-depth count. |
| response_body_len |Recorded uncompressed HTTP response-content size.|Bytes; dictionary alias res_bdy_len. May require application parsing. |
| ct_srv_src |Recent connections sharing this source and service.|Context count within the source extractor's 100-connection history. |
| ct_state_ttl |Connection-state/TTL grouping statistic.|Source-derived count/code for state and TTL ranges; not a normal/attack label. |
| ct_dst_ltm |Recent connections to this destination.|100-connection history count. |
| ct_src_dport_ltm |Recent connections sharing source and destination port.|100-connection history count. |
| ct_dst_sport_ltm |Recent connections sharing destination and source port.|100-connection history count. |
| ct_dst_src_ltm |Recent connections sharing both endpoint addresses.|100-connection history count. |
| is_ftp_login |Documented as whether FTP user/password login occurred.|Described as binary, but actual data has 0,1,2,4. The 26 non-binary rows are flagged and preserved numerically; meaning of2/4 is not established here. |
| ct_ftp_cmd |Recorded FTP-command activity.|Dictionary describes flows with FTP commands; do not infer a success rate or exact command total. |
| ct_flw_http_mthd |Flows with HTTP methods such as GET/POST.|Recorded activity count. |
| ct_src_ltm |Recent connections from this source.|100-connection history count; older dictionary has spacing/alias differences. |
| ct_srv_dst |Recent connections sharing destination and service.|100-connection history count. |
| is_sm_ips_ports |Whether source/destination IPs and ports match.|Native0/1 condition. It does not mean malicious. |

The older dictionary contains inconsistent column-number references and does not establish every implementation detail of these prepared features. It supplies useful plain-language meanings, not a newly verified extractor specification. Exact timing formulas/window state and live applicability remain later deployment questions. No feature formula was added to C++.

## Three columns deliberately excluded

| Column | Why it is not an input |
| --- | --- |
| id |Row identifier; repeats across the two files and can encode release order. Does not make repeated feature observations independent. |
| attack_cat |Original attack family or Normal. This directly reveals the binary answer and is retained only for audit/per-family evaluation. |
| label |The binary target:0 normal,1 malicious. Never include it in X. |

Source file/data-row IDs and split/group hashes are also metadata only. The dataset has no original endpoint addresses, recording-session IDs or event timestamps in these prepared columns; `id` is not a substitute for time. Protocols beyond TCP/UDP remain eligible in this ML-first benchmark.

## Prepared representation

The pipeline uses 39 numeric columns plus the 3 nominal columns. Numeric values use training-fitted median imputation and standardization; there are no missing numeric values in these files, so no source values were imputed in the audit. Nominal values use training-fitted one-hot encoding with unknown categories mapped to an all-zero category block. The actual training data covers every nominal category seen in validation/test.

The fitted representation has **196 columns**, is CSR sparse and float64. Float32 conversion, quantization, feature selection and dropping suspicious fields are separate later experiments, not hidden changes in this audit. All learned preprocessing is fitted only on training rows. Feature names/order and version pins are in the audit artifact and ml/requirements.txt.

## Later deployment audit,29 November2026

[The detailed compatibility audit](LIVE_COMPATIBILITY_AUDIT.md) now checks the frozen27 used inputs against the actual C++ code and original author thesis. In particular, thesis Algorithm3.3 defines ct_state_ttl as a rule code0..6 from state and both TTLs, rather than a traffic-volume/history count. Other ct fields have distinct context/ordering contracts; do not infer formulas from names. The native engine has no certified original-UNSW feature export. This update adds source evidence without altering prepared data, models or historical results.
