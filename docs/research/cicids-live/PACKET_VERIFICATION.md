# Bounded CICIDS2017 packet-to-CSV verification attempt

Date: 1 December 2026. Continue from `16223c1089c31a35bb27cd125d8bb22cd9c6896b` on `research/cicids-live-compatibility`. See the [previous source audit](REPORT.md).

## Decision

**NO-GO for training a live model from these CSVs or implementing a claimed compatible extractor yet.** A real mirrored CSV prefix was obtained and its arithmetic audited. **No corresponding original PCAP was obtained: zero packet records were compared and zero packet/CSV pairs verified.** CSV-internal consistency is not packet extraction parity. This completes the bounded access/feasibility attempt, not a successful packet-to-CSV verification.

The original UNSW model, inference program, dashboard and earlier results remain unchanged. No training, model loading, production feature implementation, live capture, traffic generation, VM or system changes occurred. Only targeted sources already identified in the previous report were checked. No broad dataset search or large download was started.

## Access: exact observations

Seven bounded HTTP source requests were made, with15-second-or-shorter individual socket timeouts, range requests and read caps. Total response-body bytes actually read: **143,655 bytes** (about140.29KiB), excluding API metadata/TLS/headers. Two requests failed before a body was read. Both protocol and content were checked: HTTP206 alone did not mean data was obtained.

| Source | Observation | Admission |
|---|---|---|
| [Official download portal](https://cicresearch.ca/CICDataset/CIC-IDS-2017/) | HTTP206,10,535-byte HTML registration form; SHA-256 `6df6a49b408a057ac2e43fcb76d8745e92ce40ab7500d66d5fcbf6d95c35a67e` | Metadata only; no CSV/PCAP |
| [Previously documented corrected-download page](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html) | HTTP503 Service Unavailable | No data; no substitution with an original/corrected mixture |
| Legacy HTTP dataset directory at205.174.165.80 | Redirected to UNB dataset index HTML;65,536 bytes read | Not a directory listing or recording |
| Same legacy directory via HTTPS/IP | TLS certificate hostname mismatch | No TLS bypass; no data |
| Legacy Monday PCAP path, HTTP/IP | Redirected to UNB dataset index;1,024 bytes of HTML, magic `3c21444f43545950` | Not PCAP |
| Same legacy Monday PCAP path, HTTPS/cicresearch.ca | Same redirect/HTML;1,024 bytes | Not PCAP |
| [Pinned FlowGuard Monday LFS media URL](https://media.githubusercontent.com/media/puneetdixit200/flowguard/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/data/cicids2017/Monday-WorkingHours.pcap_ISCX.csv) | HTTP206 `bytes 0-65535/176927918`,65,536-byte text CSV prefix | CSV arithmetic only |

The exact attempted paths, redirects, ranges, content types, sizes, errors and partial-content hashes are in [access.json](packet-verification/access.json) and [paired-access.json](packet-verification/paired-access.json). Neither registration details nor credentials were submitted. The old PCAP path includes `/CICDataset/CIC-IDS-2017/Dataset/CIC-IDS-2017/PCAPs/Monday-WorkingHours.pcap`; these tested routes did not yield packets. This does not prove every possible CICIDS2017 distribution is inaccessible.

FlowGuard's small sample/attack PCAPs were not substituted: no verified correspondence to these CIC CSV rows is established, and its README describes an infected-Android capture without per-flow ground truth. A tiny unrelated or synthetic recording cannot satisfy a CICIDS2017 release-row check. Prior source caches were reused; previous downloads were not repeated.

## Which CSV variant was obtained?

The pinned mirror is an **original-style CICIDS2017 MachineLearningCSV representation**, not a tuple-rich GeneratedLabelledFlows table or a demonstrated corrected2022 release. Its first header has **79 columns:78 non-label columns and Label**, including two occurrences of `Fwd Header Length` (zero-based positions34 and55). It retains Destination Port but lacks source/destination IPs, source port, protocol, Flow ID and timestamp. Duplicate headers must be handled by ordinal/occurrence, never silently overwritten in a name-to-column dictionary.

The prefix contains **182 complete data rows**, all `BENIGN`, plus216 bytes of a cut trailing record. The complete rows are not a random or representative sample. No malicious example or independent recording group was acquired. No full Monday row count is inferred.

The mirror commit is `cb6523d1f104f0272b7995e7bc25ff13b4f7b29c`. Its Git LFS pointer advertises a176,927,918-byte object with SHA-256 `852c4beb34eda186f32561fa79df7a0747e92e1a6535b01270820dd9ffe17f34`. The returned Content-Range agrees with that size. **The full object hash was not verified**, because the full file was deliberately not downloaded. The exact prefix SHA-256 is `feb2fa5d957cc95775155cb0ad4edc42034825bcbd1914bd48b578868c835161`. It is genuine retrieved mirror content with pinned provenance, not publisher-authenticated complete bytes. The publisher documents research use with its paper citation; a public mirror does not independently establish the producer build or canonical-byte equivalence.

### Methodology: established and still missing

The [previous source manifest](source-manifest.json) pins the original-style Java producer evidence and newer incompatible revisions. In inspected legacy code, TCP/UDP payload lengths feed directional sums; IPv4 timestamps are microseconds; bidirectional flows use legacy120-second/first-FIN segmentation; flag counts update only on the initial packet; combined size statistics insert the first payload twice. Later producer revisions change parts of this behavior. The acquired prefix's fields and extra-sample relationship are consistent with this legacy methodology.

**The exact build that generated this mirrored release is still unproven.** There is no packet witness for its payload layer, flow membership, flags, orientation, truncation handling, time zone/order, EOF or timeout boundaries. Tuple/time metadata absent from this ML variant also prevents a defensible packet join: matching a few numeric statistics or destination ports would be ambiguous, especially for common short flows. We need the companion tuple-rich labelled flow records and corresponding raw packets, not nearest-feature matching.

## Actual calculations: CSV arithmetic, not packets

An independent research-only standard-library script recalculates arithmetic from each complete row's directional counters and duration. It does not call the training pipeline, infer packets, manufacture a recording or run a model. Tolerance, fixed before interpreting match counts: `abs_error <= max(1e-9,1e-7*max(abs(expected),abs(published)))`, following `math.isclose`.

Let N=FwdPackets+BwdPackets, S=FwdPayloadBytes+BwdPayloadBytes and D=FlowDuration in microseconds.

| Check against published columns | Compared | Matched | Mismatched |
|---|---:|---:|---:|
| Flow Bytes/s = S*1e6/D for positive finite cases |174|174|0|
| Flow Packets/s = N*1e6/D |174|174|0|
| Flow IAT Mean = D/(N-1), N>1 |182|182|0|
| Min Packet Length from populated directional minima |182|182|0|
| Max Packet Length from populated directional maxima |182|182|0|
| Directional means*counts sum to S |182|182|0|
| Duplicate Fwd Header Length columns agree |182|182|0|
| Packet Length Mean equals ordinary S/N |182|100|**82**|
| Average Packet Size equals ordinary S/N |182|68|**114**|
| Average Packet Size = Packet Length Mean*(N+1)/N |182|182|0|

The last relation is an additional CSV consistency check. It is compatible with the legacy extra sample in the combined size statistic, but cannot independently identify the first packet's value or prove that particular packets generated these rows. A field can match S/N for some rows by coincidence while remaining incorrectly defined for other rows.

### Actual row values

Ordinals count data rows from the beginning of the pinned Monday file, excluding its header. Hashes of the original complete row bytes are retained. These are actual published mirror values; recomputed columns below use other CSV values, **not a PCAP**.

| Data row | N | S | D(us) | Published bytes/s | Recomputed bytes/s | Published IAT mean(us) | Recomputed IAT mean(us) |
|---|---:|---:|---:|---:|---:|---:|---:|
|1|2|12|4|3,000,000|3,000,000|4|4|
|9|11|898|609|1,474,548.44006568|1,474,548.4400656815|60.9|60.9|
|56|2|7|1|7,000,000|7,000,000|1|1|

| Data row | Ordinary S/N | Published Packet Length Mean | Published Average Packet Size |
|---|---:|---:|---:|
|1|6|6|**9**|
|9|81.6363636364|**74.8333333333**|81.6363636364|
|56|3.5|**4.6666666667**|**7**|

Row56 is a particularly clear warning: seven total bytes over two packets is3.5 bytes/packet, even though the similarly named published fields say4.6667 and7. A cleaner derived `payload_mean = S/N` can be defined for a future representation without copying these global fields. This mathematical repair **does not** fix unknown packet membership, missing capture data or labels.

See [full arithmetic results](packet-verification/csv-arithmetic.json), [extra-statistic check](packet-verification/extra-statistic-check.json) and [ordinal/row hashes](packet-verification/row-hashes.json). The raw prefix stays outside Git; only three selected row projections and provenance/check outputs are published.

## Exclusions and reconciliation

- 216 bytes of the cut final CSV record were excluded before parsing. No fabricated completion was attempted.
- All182 complete rows have79 fields; duplicate column names are retained by position.
- Eight rows have D=0 and stored `Infinity` for both rates: data ordinals **34,78,81,93,98,104,106,115**. They are excluded from finite-rate comparisons and are not eligible under a positive-duration/rate training contract. They remain in checks whose arithmetic is defined, such as mean IAT=0. No epsilon clamp, zero replacement or label change was used.
-174 rows pass the CSV finite-rate gate; that is **not** training admission or packet compatibility approval.
- **All182 rows are excluded from packet-level compatibility acceptance** because no corresponding original packets and tuple-rich row identity were verified. Real packet comparisons=0; paired matches=0. These are source/coverage exclusions, not model errors.
- Both putative PCAP responses were HTML and never passed to a packet decoder. The directory page was also rejected as data. The corrected route's HTTP503 and TLS failure did not become benign records.

## Feature decision

**No feature is certified safe for this CSV-to-live deployment yet.** Confidence in algebra and computational feasibility is separate from evidence that the same packets yield the same training inputs.

| Candidate or family | Current evidence | Decision |
|---|---|---|
| Duration, bidirectional count, payload total | Existing source definitions; rates reconcile with CSV values | Retain for paired proof; lifecycle/payload decoding still unverified |
| Payload min/max | Both agree with directional extrema on182 rows | Retain; include zero-payload packets and ignore absent-direction placeholders |
| Mean IAT | D/(N-1) agrees on182 rows | Retain; pin timestamp order, precision and grouping |
| **Explicitly derived payload mean S/N** | Can be recalculated consistently without buggy global fields | Additional inexpensive candidate; use a new name/contract |
| Payload bytes/s and packets/s |174 positive-span cases reconcile exactly within tolerance | Additional O(1) candidates, not mandatory; exclude or explicitly model zero spans identically offline/live |
| Directional counts, payload means and extrema | Directional algebra reconciles | Inexpensive possible additions, but first-observed direction differs from SENTINEL A/B; defer until real orientation proof |
| Original global Packet Length Mean/Average Packet Size/std/variance | Mean/average discrepancies demonstrated; legacy producer behavior remains a risk | Exclude direct substitution; std/variance were not packet-validated here |
| Legacy flag counts/ratios | Previous pinned source audit shows first-packet/all-packet incompatibility | Exclude as true all-packet counters; no relabel/rename workaround |
| Identity columns, labels, source file/day and row IDs | Needed for joins/groups, not behavior evidence | Metadata only, outside model inputs |
| IPv6 | No corresponding packet or labelled attack sample obtained; ML CSV lacks protocol identity | No IPv6 compatibility/detection claim |

These candidates require only constant per-flow state and O(1) arithmetic per admitted packet or at finalization; no decryption or payload-content storage is needed for lengths/timing. This is a design estimate, not a new CPU/RAM measurement. The current normalized packet exposes IP bytes rather than transport payload bytes, and its one-second rows remain incompatible with these legacy completed-flow rows. No extractor code was changed to hide that difference.

## Exact blocker and next practical step

The blocker is **missing accessible corresponding original packets and identity-rich labelled rows**, plus an unpinned release producer. Official registration HTML, legacy HTML redirects, corrected HTTP503 and TLS hostname failure are the observed access results. The available stripped ML CSV cannot supply omitted packet/tuple/time evidence. More arithmetic checking or a model fit cannot resolve this.

The next useful input is an authorized official download link or already obtained paired material: the corresponding original PCAP and `GeneratedLabelledFlows` records for the same recording, retaining source/destination IPs and ports, protocol, start time, direction, duration/counters and label. Registration should use the operator's own academic details; no other person's credentials/details should be reused. Obtain a **small complete-flow subset**, retaining original capture ordinals/timestamps and source checksums—not an arbitrarily cut flow—and include normal and malicious examples. An end/time boundary must be checked against the rest of the source so truncated prefixes are not mistaken for completed flows.

Once supplied/access is resolved, perform independent packet decoding and count/layer/time/flag comparisons with pinned segmentation; publish exact residuals and unmatched/quarantined records. A tiny subset proves only its admitted cases, not every attack or producer boundary. Do not start another dataset hunt, request whole multi-gigabyte downloads, regenerate labels heuristically or train on the182 benign prefix rows.

## Reproduce this bounded CSV check

From the repository root, Python3 standard library only. This downloads exactly the pinned64KiB prefix or stops; no whole-file fallback. Use a new temporary directory so an existing cache is not overwritten.

```bash
research_dir=docs/research/cicids-live/packet-verification
pilot_dir=$(mktemp -d)
python3 "$research_dir/fetch_csv_prefix.py" --output "$pilot_dir/monday.prefix"
python3 "$research_dir/audit_csv_prefix.py" \
  --prefix "$pilot_dir/monday.prefix" --output "$pilot_dir/results"
# Inspect results/csv-arithmetic.json. This is not packet-parity verification.
```

The raw data remains temporary and ignored/not staged. No estimator, capture adapter or frozen inference code is imported. The prefix's hash must match before reuse. Its acquisition failure must not be silently replaced with a different mirror/file.

Ten bounded research-helper check groups passed, including mocked range/size/hash failures, no full-file fallback and no cache overwrite; no successful download was repeated for these tests. Preserved regression checks rerun:14/14 libpcap-enabled capture tests,14/14 disabled,1/1 native inference and21/21 dashboard API tests. Existing unchanged build/source trees were reused. No browser, sanitizer or packet-parity success is newly claimed. Receipts and preservation hashes are in `packet-verification/verification.json` and its adjacent logs.
