# Heimdall-CLI Release Readiness Checklist

This checklist determines release readiness directly from recorded evidence, test reports, and provenance manifests.
Evidence for every checklist item must stem from verifiable artifacts, never from ungrounded assumptions.

---

## 1. Reproducibility & Provenance
- [x] Evaluation artifacts are generated with Schema v3 and contain valid SHA-256 digests.
- [x] Provenance manifest generator is operational (`scripts/generate_provenance_manifest.py`).
- [x] Checkpoint hashes in `provenance/manifest_*.json` match physical files.
- [x] Dataset schemas and version hashes match `configs/dataset_hashes.yaml`.
- [x] Worktree cleanliness policy is enforced (`write_artifact` downgrades to `draft` if dirty).

## 2. Test Execution & Clean Environment
- [x] Canonical runner `scripts/hx` exposes `test-unit`, `test-integration`, `release-check`, and `clean-env-report`.
- [x] The complete portable unit, API, and consistency suite runs through `scripts/hx test-unit`; platform-specific forensic integration tests are excluded and recorded separately.
- [x] Clean environment report generated in `docs/clean_env_test_report.md`.
- [x] Skipped tests are recorded separately and not counted as passes.
- [x] Missing optional binaries (`vol`) or hardware are disclosed explicitly.

## 3. Evidence Quality & Tier Separation
- [x] Evidence tiers are explicitly designated: `benchmark`, `synthetic`, `mocked`, `assumed`, `real_telemetry`.
- [x] Each module in `run_release_validation.py` maintains its own distinct `evidence_tier`.
- [x] No multi-tier measurements are combined into an aggregate score without an explicit disclaimer.
- [x] Synthetic experiments (e.g. CVE triage baseline) are clearly identified as non-production measurements.

## 4. Documentation & Research Paper Reconciliation
- [x] Quantitative claims are mapped to result artifacts in `configs/doc_claim_registry.yaml`.
- [x] Refuted claims (e.g. historic LSTM FPR < 9.5%) are disclaimed with actual measurements (FPR = 1.0).
- [x] Unverified capabilities (temporal generalization, 45-second live pipeline) are flagged with explicit disclaimers.
- [x] Consistency gates (`tests/evaluation/test_ci_gates.py`) verify documented metrics against source artifacts.

## 5. Runtime & Operational Safety
- [x] Standalone runtime launcher `Heimdall-CLI.sh` remains functional and unmodified.
- [x] Launcher smoke tests pass in `--check --no-wazuh --offline` mode.
- [x] Evaluation commands (`scripts/hx`) do not start external daemon services.
- [x] Outbound log redaction passes security tests (`tests/security/test_log_redaction.py`).
- [x] GitHub Actions remains completely disabled (no CI workflow files present).
- [x] Docker publishing remains disabled.

## 6. Final Release Status
- [x] Standard validation check completed (`scripts/hx release-check`).
- [x] Release blockers documented:
  - Missing real operational telemetry dataset with timestamps for LSTM temporal evaluation.
  - Production-verified ground-truth triage labels required before publishing live triage accuracy.
  - Full-pipeline latency and human workload savings are simulations, not field-observed metrics.

