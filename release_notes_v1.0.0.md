# Release v1.0.0 — Heimdall-CLI

> **Claim status notice (issue #107).** This release note originally presented
> several quantitative results that cannot be reproduced from the artifacts in
> this repository. The claims are retained below for history, each annotated
> with its current verification status and the artifact that measures it.
> Where a claim is marked **unverified**, do not cite it.
>
> Regenerate every number referenced here with:
>
> ```bash
> python scripts/run_release_validation.py --config configs/release_validation.yaml
> ```
>
> Machine-readable source of truth:
> [`results/system_authoritative_report.json`](results/system_authoritative_report.json).
> Scope-qualified summary: [`docs/release_validation_report.md`](docs/release_validation_report.md).

## Final Integration Test & Performance Benchmarks

Milestone M6 wired the pipeline end to end: live alert ingestion → triage →
forensics → report.

### Acceptance criteria, with verification status

| Original claim | Status | Evidence |
|---|---|---|
| Simulate a 3-stage attack (scan → exploit → persist) on a lab VM | **Synthetic, not a lab VM** | A synthetic 3-stage dataset was run through ingestion. No lab-VM capture is checked in. |
| Pipeline produces a report in ~45 seconds | **Unverified** | The measured trace is a *mock* pipeline (fixture packet, real CNN + SHAP, deterministic verdict adapter). It excludes LLM triage, network I/O, analyst time and forensic work, so it cannot substantiate a wall-clock figure. See `modules.end_to_end` (`claim_verified: false`). |
| FPR below 9.5% | **Not reproduced** | The authoritative LSTM benchmark measures FPR **1.0** at the shipped threshold over 22,525 windows — the model labels every window an attack. See [`docs/lstm_evaluation.md`](docs/lstm_evaluation.md) and [`results/lstm/authoritative_result.json`](results/lstm/authoritative_result.json). |
| Analyst review time drops from ~45 min to < 3 min per alert | **Unverified** | `modules.analyst_workflow` is an *assumption-driven simulation* over declared per-verdict durations. **No human timings were collected.** `claim_verified: false`. |
| Llama-3.2 / Antares-350M HallucinationGuard reduces FPR | **Inaccurate** | The configured triage model is `phi4-mini` (see `.env.example`). The FPR figure above is not reproduced either. |
| Screen capture demo artefact | Delivered outside the repository | `e2e_demo_screencast.mp4` ships in the delivery zip, not in version control. |

### What *is* measured and reproducible

| Area | Artifact | Scope |
|---|---|---|
| LSTM detection | [`results/lstm/authoritative_result.json`](results/lstm/authoritative_result.json) | Benchmark on the full held-out NSL-KDD `KDDTest+` corpus (22,525 windows). Benchmark-only; no temporal or deployment generalization. |
| XAI stability / faithfulness | [`results/xai_eval.json`](results/xai_eval.json), `modules.xai` | SHAP on deterministic synthetic flows, and SHAP/LIME on repository fixtures. Smoke evidence only. |
| Triage | [`results/triage_eval_baseline.json`](results/triage_eval_baseline.json), `modules.triage` | Baseline against **synthetic** labels. Not production accuracy; the release roll-up reports triage as `not_evaluable` for exactly this reason. |
| End-to-end latency | `modules.end_to_end` | Mock-path trace, scope as above. |
| Analyst workflow | `modules.analyst_workflow` | Arithmetic over assumed durations, not observation. |

### Deliverables

* **Codebase & scripts:** `src/` and `scripts/`.
* **Demonstration artifacts:** [`results/e2e_demo_state.json`](results/e2e_demo_state.json), [`results/forensics_case_study.md`](results/forensics_case_study.md).
* **Documentation:** [`README.md`](README.md), [`docs/install.md`](docs/install.md), [`docs/lstm_evaluation.md`](docs/lstm_evaluation.md).

Tagged `v1.0.0`.
