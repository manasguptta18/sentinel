# Proposed small isolated IPv4 collection

28 November 2026. **Plan only. No VM, network, capture or attack workload was created or run.** The current task authorizes proposing a fallback, not executing it. The purpose is a reproducible laptop-first baseline/compression experiment when public paired data remains inaccessible, with an honest lab-only claim.

## Smallest useful setup

Use the user's Linux laptop and a private virtual network containing a legitimate workload client, a service target and a second client/target when resources allow. Small Linux VMs offer clearer independent guest/server logs than an elaborate IDS deployment. Reuse available local images; exact RAM/CPU allocation depends on measured laptop capacity. An indicative three-VM budget is about3–4GiB guest RAM plus host headroom, **not a verified hardware requirement or measured usage**. If insufficient, use fewer roles sequentially and narrow the generalization claim.

The virtual network has no external route, bridged physical NIC or NAT. Restrict destinations to explicitly assigned lab addresses; permit no external forwarding. Use harmless dummy accounts/files and only locally owned targets. Capture passively at one declared virtual-switch/probe location in both directions. Avoid mixing host/guest duplicate observations or Wi-Fi/internet browsing into a supposedly isolated benign trace. Make an address allowlist and a stop switch part of the workload configuration before execution.

Only configure networking and run these workloads after explicit authorization. No privileged commands, attack commands, malware binaries, exploits against third parties or kernel programs are needed for this proposal.

## Behaviors and counterexamples

| Intended scenario | Controlled traffic and ground truth | Important control |
| --- | --- | --- |
| Normal interactive and automated activity | Local HTTP(S) browsing, downloads/uploads, DNS against a lab resolver, SSH login/file transfer, idle periods, local update/file-server workload. Client and server request/session logs. | Several normal rates, file sizes, concurrent connections and think times; avoid one fixed script or packet length becoming the normal-class signature. |
| Normal failures/fan-out | A few mistyped SSH passwords, a connection to an intentionally closed port, ordinary retry after a short planned outage, discovery/contact with several lab services. Log exact intent and observed outcome separately. | Failure/refusal/high degree alone must not become the attack label. These directly challenge the observed collision and proposed context features. |
| Authorized scanning | Controlled connections across a small allowlisted set of lab addresses/ports. Record initiator tuples and target accept/refuse logs. | Distinguish repeated retries from unique attempts. Keep all same-host traffic, including ordinary background requests, in the capture. |
| Authentication guessing | Repeated failed logins to a dummy lab SSH/application account under low fixed rate limits; correlate authentication logs to connection IDs. | A TCP handshake is not login success. Do not label all concurrent traffic from the guest as attack; mixed benign actions remain benign where proven. |
| HTTP connection/request-rate abuse | A bounded burst toward a harmless local server, with request IDs, status codes and server latency/availability recorded. | Call it **rate abuse/load generation**, not successful DoS unless measured unavailability exists. Include a legitimate busy-download control. Do not induce a laptop-wide denial of service. |

No exploit or real malware is needed. Do not promise detection of exfiltration, command execution or encrypted application abuse if header observations do not distinguish it. A normal dummy upload and an identical upload with malicious intent cannot automatically receive opposite learnable packet labels. Local-only privilege escalation is not a network attack example merely because it occurs during capture.

## Recording budget and cohorts

A practical initial target is **four fresh30-minute campaigns**, up to two hours total. Each includes normal-only periods, short bounded behavior episodes mixed with normal activity, and final quiet/normal time. Vary application parameters, order, schedules and workload seeds by a plan fixed before collection. Do not replay identical PCAPs or clone the same generated packet sequence across splits. Suggested safety limits are at most20 new connection attempts/s and100 captured packets/s for the first experiment, with a conservative per-run file cap; these are future configured ceilings, not observed rates.

A256-byte snapshot and100 packets/s for30min gives at most48.96MB including16-byte per-record classic-PCAP headers, plus the24-byte global header (shorter frames reduce this bound). Set a hard128MiB per-campaign file budget and stop rather than exceed it; four campaigns then have a512MiB PCAP ceiling plus small logs. Record snapshot truncation explicitly. For the initial IPv4 TCP/UDP no-tunnel test profile, required Ethernet/IP/TCP/UDP headers must fit the snapshot; reject fragments or required-header truncation under the existing engine rules. If full payload is needed for ground-truth review, use bounded full-packet captures on this isolated dummy-data network and revise the byte budget before collection. No payload is required by the current28 features.

Prefer classic-PCAP with a documented link type and timestamp precision at acquisition. If the collector defaults to PCAPNG, choose classic-PCAP or explicitly verify a lossless supported conversion, including every record's captured bytes, timestamps and original lengths. Do not silently truncate a live capture file or use a failed/time-limited prefix as a completed planned recording.

Reserve campaigns before collection: two for development/training candidates, one for validation and one final campaign for untouched testing. This is a **provisional laboratory cohort plan**, not a present split or a guarantee of independent devices. Keep scenario repetitions, rotations, VM instance identities, derivative captures and duplicated packet material in one partition. Use distinct campaign configurations/VM instances and workload seeds where feasible; rotate client roles so that “attacker guest” or one service image is not the class label. A new IP or VM clone is not evidence of a new physical device/testbed.

All campaigns share the physical laptop/hypervisor and some software. At best this establishes held-out campaign/workload behavior in a controlled lab. It cannot establish unseen physical-device/site or internet-wide detection quality. If the chosen claim requires independent devices/images and available resources cannot separate those groups, report that gate as blocked rather than weakening it silently. Do not modify the historical IoT grouping policy to make this plan fit.

## Label evidence, not schedule guesses

For each run preserve:

- A run manifest: immutable campaign ID, guest/config/image identities, software versions, observation point, clock synchronization evidence, activity plan, seeds, declared label semantics and intended partition.
- Client logs recording actual operation start/end, intended behavior, local/remote tuple, request/session ID and completion/error. Record intention separately from whether the action reached the server.
- Target logs recording accepted/refused transport/application actions, authentication outcome, request IDs, status and measured service effects. Do not derive “attack success” from a transport timeout alone.
- Collector diagnostics: snaplen, link type, timestamp precision, captured/original lengths, drops, interface statistics and stop reason. Record unknown upstream loss honestly; isolated control and endpoint counters help corroborate, not magically remove uncertainty.
- Original PCAP/log digests and exact derivation records. Keep raw data outside Git; publish only manifests, hashes, workload configuration and aggregate results when later authorized.

Prefer host clocks derived from the same controlled time source and check offsets before/after each run. Map packet timestamps/tuples to actual client and target evidence, not just a scheduled attack time range. A busy attack interval also contains normal traffic. Unknown/missing/contradictory client or server evidence remains quarantined, with original lines/IDs retained.

For scanning/rate-abuse labels, define the cohort rule and which initiated attempts belong to it before recording; separately preserve ordinary single failures and busy legitimate activity. Audit whether packet-count/rate rules themselves define the label, because this can make later feature-based scores partly circular. Authentication logs provide useful independent failure evidence, but the claim remains observable attempt-pattern detection, not recovery of encrypted credentials.

## Processing and acceptance

1. Validate complete raw files and clock anchors using a small recording before the four campaigns. Confirm normal laptop networking remains unaffected outside the private lab. Verify visibility of both directions, retransmissions and resets without modifying source data to obtain expected results.
2. Run the unchanged28 C++ engine first; use its exact default windows, selected-plan metadata and all coverage/quarantine checks. The inspection tool's `training_eligible=false` live observation is not promoted directly into training; supervised data requires separate raw-file provenance and packet-level label validation.
3. If optional behavioral features are later authorized, collect enough complete context and reserve at least13s warm-up plus appropriate tail/context quarantine. Do not fill histories across campaigns or split boundaries. Keep existing-only and extended-feature experiments separate until the baseline/input contract is frozen.
4. Review class/scenario/group counts, unmatched and incomplete rates, contradictory labels, packet duplication, exact feature-pattern overlap and source/device shortcuts. Manually review witnesses from each class, failures and episode boundaries. Numeric support thresholds should be predeclared after the small source-validation recording and before final campaigns; do not fabricate statistical power from a row count.
5. Verify both classes and relevant behaviors survive quarantine in each planned cohort. If a class/attack exists only in one campaign, it cannot support an independent per-class held-out estimate. Keep the final test untouched by model/feature selection; quality control cannot become performance-driven cohort replacement.
6. Only after the data gate passes and training is explicitly authorized, train a small baseline and freeze it before comparing compression. Report a limited synthetic-lab result, not real-world detection capability. Model bytes, RAM, CPU and latency must be measured on the same laptop alongside quality degradation.

## Stop conditions

Stop the run on any unexpected external destination/route, loss of normal connectivity, exceeded rate/resource/file cap, clock discontinuity, collector failure or host distress. Stop the dataset pipeline on unresolved label alignment, source loss/incomplete coverage, absent independent class support or unverified source files. Keep raw evidence and mark incomplete outputs; no repair-to-success, normal-label guessing or row-split fallback.

This plan is a small fallback with explicit limitations. Obtaining a verified corrected public pair remains useful, but the project need not collect terabytes or add deployment infrastructure before a controlled IPv4 model-compression experiment can be evaluated.
