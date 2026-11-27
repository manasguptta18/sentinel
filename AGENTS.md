# Working on SENTINEL

Active scope is the revised laptop-first model-compression project, Phase1 Network Traffic Analysis, on revised/phase-1-traffic-analysis. The user explicitly authorized minimal passive inspection in this revised phase. Earlier phase numbers/gates below apply to the preserved old plan. The user subsequently authorized dataset suitability research and small official paired-sample acquisition/validation; use the latest decision in docs/revised/DIAD_VALIDATION_DECISION.md. Native DIAD use is on hold. The28-feature own-schema selective engine is approved as an implementation design, not implemented. Do not train project models, implement eBPF, dual models or extra infrastructure now. Keep archived ML tests disabled for revised-phase validation. Read docs/revised/NETWORK_TRAFFIC_ANALYSIS.md and docs/PROJECT_SPEC.md first.

- Check the current milestone in [progress](docs/PROGRESS.md) before expanding scope. Update progress and the feature matrix when a milestone changes. Record changes to architectural decisions in [decisions](docs/DECISIONS.md).
- Maintain one C++ implementation for flow aggregation, windows, feature ordering, units, and numeric conversion. Treat changes to model inputs or capture semantics as versioned compatibility changes. Run offline and live adapter parity tests before accepting a new input.
- Keep label sources, capture digests, join evidence, exclusions, and session assignments. Fit transformations using training sessions only. Keep ambiguous, unmatched, and incomplete data outside supervised training.
- Give queues, per-shard flow slots, reorder buffers, and export buffers explicit hard limits. Expose overflows, unknown loss, and degraded coverage. Keep detection passive.
- Use synthetic fixtures or pre-existing captures for parser and replay tests. Perform security testing only in authorized, isolated environments. Obtain explicit approval for privileged system changes, kernel attachments, or unnecessarily large dataset downloads in Phase 1.
- Keep raw captures, generated datasets, models, and local builds out of Git. Record benchmark commands, environment, input digests, and observed results. Leave unmeasured items marked pending.
- Configure, build, and run CTest using the commands in [README.md](README.md). Update fixtures and acceptance criteria when behavior changes.

- Phase 3 dataset generation must consume C++ feature and packet-event exports. Maintain the feature whitelist and frozen grouping policy. Treat synthetic estimator results solely as software tests. Check the real-data feasibility gate in docs/DATASET_QUALITY.md before advancing networking milestones.

- The v2 real-data test is consumed. Read docs/ML_FEASIBILITY.md before changing models or features. Preserve the frozen protocol and reports, require new untouched groups for subsequent selection, and keep Phase4 closed.
