# Experimental research gates

30 November2026. Proposed work only. No extractor implementation,training or final model selection is authorized by this report.

| Gate | Evidence required | Current status / stop rule |
| --- | --- | --- |
| G0: preserve the college project |Separate experimental branch;all code/models/benchmarks/older branches unchanged;manasguptta18 publication identity |Branch created from d932929;original252 tracked-file pins recorded;preservation checked before publication |
| G1: small trustworthy raw/label pilot |Complete raw hash,size,container,packet count,original ordinal/label count and label semantics;bounded acquisition |Kitsune author raw and label routes reachable;one full small label file audited;raw PCAPng prefix only. Full packet-index/integrity proof still required. Do not call labels764137 extracted rows |
| G2: independent and realistic support |Document recording/device/episode/derivative identities;normal modes and different attack behaviors;both-class support in future train/validation/test groups |Not established. Shared devices and benign-prefix chronology prevent treating nine filenames as independent networks. Stop training preparation if support is insufficient |
| G3: reproducible input contract |Declare flow role,windows,units,byte layer,proto applicability,causal context,SEQ matching,missingness,warm-up and quality semantics |Research hypotheses only. Do not inherit28 formulas or plug new values into the frozen UNSW model |
| G4: separately authorized extractor prototype |One shared offline/live implementation;bounded state;dependency selection;packet provenance;synthetic expected cases and replay parity |Not implemented. Keep current engines unchanged;any new source module/version requires a later task |
| G5: measure feature utility and cost |Compare12 flow candidates vs17 flow+context vsconditional18;later optional cadence/DNS only if justified. CPU,RSS,state saturation,coverage,latency and deterministic parity on identical traffic |No feature cost or accuracy measurements exist for the new proposal. Planning budgets are not acceptance results |
| G6: separately authorized bounded ML experiment |Predeclare small comparator/configuration budget;fit preprocessing on training only;select on validation;freeze before one fresh grouped test;per-family/group/false-alert/resource reports |No model selected or trained. Old consumed tests and scores stay historical;no random-row fallback |
| G7: deployment evidence |Authorized passive laptop observation,negative controls,actual security-event evidence,loss/abstention/restart/output checks,normal drift and combined resource measurements |Not attempted. Parser/inference correctness alone does not satisfy this gate |

## Candidate contract details that must be fixed before code

- Use B as the1s record start and T=B+1s as decision event time. Flow statistics cover [B,T);freeze context at T even if processing waits until watermark T+L. Working hypothesis:10s short context,3s mature response horizon;optional60s cadence. Longer/first-N alternatives may be preregistered before fitting,not selected on a final test.
- First TCP SYN sets the observed role only when valid;UDP uses declared first-observed direction,not inferred application identity. Midstream,tuple reuse,sequence wrap/retransmission/simultaneous-open and idle expiry need explicit definitions. Never confuse capture ordinal with TCP SEQ.
- Unique membership is exact across the whole horizon,not a sum of per-bucket distinct counts. Caps are global;address/port values are internal keys,not raw identity predictors.
- The no-reply ratio is conditional:zero denominator is undefined,loss/asymmetry is unknown,andUDP silence is not TCP failure. An explicit validated missing-value policy or omitting the feature is required;do not delete all normal UDP to avoid the issue.
- Distinguish valid unsupported traffic,malformed/missing required headers,actual capture loss and unknown upstream loss. Report attack-family admission harm. Consider a distinct IP/fragment/ICMP observation profile if the target attacks need it;do not infer ports/flags from non-initial fragments.
- PCAPng,SLL and multiple interfaces are format/provenance engineering considerations. The frozen classic-PCAP/Ethernet reader's restrictions do not determine the new research dataset choice.

## Proposed resource validation

Shared logical state estimate in REPORT.md:about2.97MiB at4096 flow-window slots,256 sources/destinations andglobal8192-slot membership/attempt tables. Provisional extractor-state budget≤4MiB;whole-process goal≤32MiB to review after measurement. These are hypotheses,not measured RSS or proof of fit. Optional TLS/DNS reassembly is outside the initial core.

Measure several offered packet rates,concurrent-key counts,bursts,idle and hostile saturation. Include parser,capture buffer,reorder/expiry,feature updates,preprocessing,inference and output. Report resource failures/coverage,not only throughput on admitted records. Do not compare native classifier nanosecond kernels with complete Python/packet pipelines as equal-scope detection speed.

## Data strategy and bounded stops

1. Complete at most one under128MiB Kitsune raw capture plus its under3MiB labels in a later acquisition task;pin creator-version/provenance and verify all packet counts. The current label file is an inspected engineering artifact,not a reserved final test.
2. Inventory actual independent groups before more acquisition. Add new mechanisms and diverse normal operating modes,not more dominant-capture rows.
3. Reuse IoT-23 caches for construction checks. HIKARI requires a documented producer/join,corrected CIC is currently503,CICIoT2023 requires official access/scenario attribution,andAIT requires event-to-packet validation. Stop any path after a small predetermined access/label gate fails.
4. If public sources cannot support fresh independent both-class splits,report that blocker and propose the small authorized isolated lab. Do not repeatedly enlarge a weak corpus or combine incompatible label semantics to declare readiness.
5. Keep IPv6 features conceptually supported but labelled attack evidence separate. Native IPv6 packet fields are not a substitute for evaluation evidence.

The next practical task is G1+G2:verify one complete authentic pair and a feasible group inventory,without model training. Implementation and later training require separate scope. No database,dashboard,federation,kernel monitoring or advanced compression is needed now.

## Completed bounded verification checkpoint

See [Kitsune pilot](KITSUNE_PILOT.md) and machine-readable receipts. G1 structural portion passes:complete raw/label counts764137,original ordinal contract,two-reader ordered-byte/timestamp parity,source/quality pins. G1 semantic/rights limitations persist:one transition;no independently verified Mirai packet-action annotation;UCI/Kaggle license metadata differ. G2 does not pass:one Mirai episode/two described environments across nine attacks,not three independent both-class environment components.

**NO-GO for primary train/validation/test use;limited engineering-replay use only.** No extra Kitsune acquisition now. Do not advance to G4/G6. The previous17/18-feature comparison at G5 is not compulsory:reassess ARP/ICMP scope and no-reply semantics after data gates pass. Reuse existing AIT archive/event findings for one scoped feasibility gate or take the documented isolated-lab route;do not silently restart old data loops. The full inspected pilot is development evidence,not an untouched final test.

## AIT focused gate outcome

[AIT pilot](AIT_PILOT.md):complete manageable PCAP acquisition and independent stream integrity pass;supplied TLS keys establish7672 unique attack-request witnesses. G1 technical correspondence passes for a bounded subset,not all-packet ground truth. G1/G2 dataset readiness remains blocked:normal-TLS label availability differs sharply,55980 inconsistent frames,one inspected testbed,no verified three-partition both-class corpus. Final decision:NO-GO for primary training;stop acquisition.

Next practical route is the[isolated laptop plan](ISOLATED_LAPTOP_COLLECTION.md).Its collection/setup is not yet authorized or executed. Do not advance to feature implementation/training or impose the old17/18/28 counts. If AIT is ever resumed,unbiased normal-TLS labels,capture representation and independent groups must pass before preparation/model claims.

## Two-VM local setup checkpoint

The user authorized a two-VM alternative for the reported7.6GiB laptop.[TWO_VM_LAB.md](TWO_VM_LAB.md) supplies executable local setup and harmless verification. Cloud checks pass;guest boot,isolation,capture,drops and actual resources require local receipts before collection. No attack generator,feature count,extractor or training is introduced. The older three-VM plan and dataset NO-GO results remain historical evidence. Do not promote setup traffic to a labelled intrusion dataset.
