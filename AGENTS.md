# Working on SENTINEL

Active scope is the revised laptop-first model-compression project, Phase2 raw dataset selection, on revised/phase-2-dataset-selection. The user authorizes documenting the all28 laptop observation, comparing raw capture sources and acquiring/verifying small authentic paired samples, with no training. Read docs/revised/RAW_DATASET_SELECTION.md, LAPTOP_LIVE_RESULTS.md and docs/PROJECT_SPEC.md. IoT-23 v1 is a construction-pilot recommendation only; group/class/IPv6 support is insufficient for training. Native DIAD compatibility stays on hold. Keep original branches, consumed tests/results, cached raw artifacts and Git bundle preserved. Do not add features, train models, implement eBPF/dual models or introduce unrelated infrastructure. Archived ML tests remain disabled; the stdlib-only v2 pilot test belongs to current CI. Earlier phase numbers/gates below refer to preserved historical work.

- Check the current milestone in [progress](docs/PROGRESS.md) before expanding scope. Update progress and the feature matrix when a milestone changes. Record changes to architectural decisions in [decisions](docs/DECISIONS.md).
- Maintain one C++ implementation for flow aggregation, windows, feature ordering, units, and numeric conversion. Treat changes to model inputs or capture semantics as versioned compatibility changes. Run offline and live adapter parity tests before accepting a new input.
- Keep label sources, capture digests, join evidence, exclusions, and session assignments. Fit transformations using training sessions only. Keep ambiguous, unmatched, and incomplete data outside supervised training.
- Give queues, per-shard flow slots, reorder buffers, and export buffers explicit hard limits. Expose overflows, unknown loss, and degraded coverage. Keep detection passive.
- Use synthetic fixtures or pre-existing captures for parser and replay tests. Perform security testing only in authorized, isolated environments. Obtain explicit approval for privileged system changes, kernel attachments, or unnecessarily large dataset downloads in Phase 1.
- Keep raw captures, generated datasets, models, and local builds out of Git. Record benchmark commands, environment, input digests, and observed results. Leave unmeasured items marked pending.
- Configure, build, and run CTest using the commands in [README.md](README.md). Update fixtures and acceptance criteria when behavior changes.

- Phase 3 dataset generation must consume C++ feature and packet-event exports. Maintain the feature whitelist and frozen grouping policy. Treat synthetic estimator results solely as software tests. Check the real-data feasibility gate in docs/DATASET_QUALITY.md before advancing networking milestones.

- The v2 real-data test is consumed. Read docs/ML_FEASIBILITY.md before changing models or features. Preserve the frozen protocol and reports, require new untouched groups for subsequent selection, and keep Phase4 closed.
