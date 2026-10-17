# LLM triage evaluation and evidence validation

This document covers issue #135: how Heimdall's LLM triage is evaluated, how
its structured output and IOCs are validated, and what happens when the LLM,
the ML detectors and the hallucination guard disagree or fail.

> **Status of results.** No LLM inference has been run against benchmark v2
> yet, so **no LLM triage performance is claimed** anywhere in this
> repository. The only measured numbers below are the offline baselines.
> LLM numbers must come from `results/triage_v2/<run_id>/metrics.json`
> produced by `scripts/eval_triage_v2.py` or
> `notebooks/colab/04_triage_benchmark_eval.ipynb`.

## 1. Audit of the v1 benchmark

`fixtures/datasets/triage_eval_100.json` (100 alerts) uses exactly four rule
IDs, each mapping to a single expected label:

| rule_id | expected label | alerts |
|---|---|---|
| 5501 | benign | 30 |
| 5712 | escalate | 30 |
| 5300 | monitor | 20 |
| 1002 | insufficient_data | 20 |

A lookup on `rule_id` alone scores 100%. The v1 result in
`results/triage_eval_baseline.json` (precision 0.375, recall 1.0 for
`escalate`) therefore says nothing about generalisable triage quality, and v1
must not be presented as evidence of LLM effectiveness. It remains a smoke
fixture for the pipeline (`scripts/eval_triage.py`).
`tests/evaluation/triage/test_benchmark_v2.py::test_v1_benchmark_is_trivially_separable`
pins this finding.

## 2. Benchmark v2

Built deterministically by `scripts/build_triage_benchmark.py` from
`src/evaluation/triage/benchmark.py` into
`fixtures/datasets/triage_benchmark_v2/` (`dev.json`, `heldout.json`,
`manifest.json`).

**Scenario families** (each variant instantiated twice with different seeded
entities; both instances stay in one split):

| Split | Families |
|---|---|
| dev (62 cases) | `ssh_auth`, `web_attack`, `malware_execution`, `dns_anomaly`, `admin_tool_lookalike` |
| held-out (48 cases) | `privilege_escalation`, `data_exfiltration`, `lateral_movement`, `multi_event_context`, `conflicting_evidence` |

Label counts — dev: benign 16, monitor 16, escalate 16, insufficient_data 14;
held-out: benign 12, monitor 10, escalate 12, insufficient_data 14.

Coverage (scenario tags): benign events that look like attacks
(`lookalike`), confirmed malicious, ambiguous, insufficient evidence, partial
telemetry, conflicting ML and LLM evidence (`ml_result` shipped with the
case), unknown rule IDs, previously unseen indicator combinations, and
multi-event cases where related alerts change the verdict (the
`multi_event_context` family shows the *same* alert as monitor, escalate,
benign or insufficient_data depending on context).

Within a family the same rule IDs and levels appear under different labels;
a rule-ID lookup fitted on dev is right on fewer than half of the held-out
cases (tested).

### Labeling criteria (defined before any model is evaluated)

Labels are produced by `src/evaluation/triage/playbook.py` from
author-written **scenario facts** (`activity`, `outcome`, `authorized`,
`evidence`) that are never shown to any system:

| Rule | Facts | Label |
|---|---|---|
| R1 | evidence = missing | insufficient_data |
| R2 | malicious, outcome succeeded | escalate |
| R3 | malicious, outcome unknown | escalate (compromise cannot be ruled out) |
| R4 | malicious, outcome blocked | monitor |
| R5 | benign, documented authorisation | benign |
| R6 | benign, no effect, sufficient evidence | benign |
| R7 | undetermined, partial evidence | insufficient_data |
| R8 | undetermined | monitor |
| R9 | benign otherwise | monitor |

No rule reads a model output, so expected labels cannot depend on the LLM.

**Independent labeling.** No second person has labeled the benchmark yet;
this limitation is recorded in `manifest.json` (`independent_labeling`).
When a teammate labels a subset, save
`{"labeler": "...", "labels": {"<case_id>": "<label>"}}` and run
`python scripts/build_triage_benchmark.py --kappa <file>` to record Cohen's
kappa in the manifest.

### Manifest and freeze

`manifest.json` stores the benchmark version (2.0.0), playbook version,
seed (1351), every scenario id with its label and rule, and the SHA-256 of
both split files. The held-out split is **frozen**:
`load_split` refuses a held-out file whose hash differs, and the builder
refuses to overwrite it without `--unfreeze` (which is how a new benchmark
version is created, deliberately).

## 3. Baselines

Implemented in `src/evaluation/triage/baselines.py`; all run on the
identical cases the LLM sees.

* **majority** — most frequent dev label (ties broken by label order: benign).
* **rule** — documented rule information only (`RULE_CATALOGUE` level:
  ≥12 escalate, 7–11 monitor, ≤6 benign; unknown rule or no log/entity →
  insufficient_data). It cannot read free text such as change tickets — the
  families were designed so that rule level and correct verdict diverge.
* **ml** — detector result only (`ml_result`, present for 6% of dev and 17%
  of held-out cases); abstains as insufficient_data otherwise. Its low
  numbers reflect coverage, not detector quality: it is only comparable on
  the cases where it has an input, which the coverage figure makes explicit.
* **llm** — `AlertTriager` + the fail-safe decision policy (also reported
  raw, as `llm_raw`).

Measured baseline results (artefacts in `results/triage_v2/baselines/`,
95% CI from 1,000 bootstrap resamples of scenario variants):

| System | Split | Accuracy | Macro-F1 (95% CI) | Escalate recall | FPR | Unsafe-benign rate |
|---|---|---|---|---|---|---|
| majority | dev | 0.258 | 0.103 (0.057–0.148) | 0.000 | 0.000 | 1.000 |
| rule | dev | 0.258 | 0.199 (0.080–0.321) | 0.250 | 0.375 | 0.217 |
| ml | dev | 0.290 | 0.208 (0.069–0.347) | 0.125 | 0.000 | 0.000 |
| majority | held-out | 0.250 | 0.100 (0.038–0.147) | 0.000 | 0.000 | 1.000 |
| rule | held-out | 0.375 | 0.365 (0.173–0.550) | 0.167 | 0.500 | 0.056 |
| ml | held-out | 0.250 | 0.111 (0.042–0.167) | 0.000 | 0.167 | 0.111 |

## 4. Metrics

`src/evaluation/triage/metrics.py`:

* per-class confusion matrix, precision, recall, F1; accuracy; macro-F1;
* **binary metrics** — "escalate now?": positive truth = `escalate`,
  negative truth = `benign`; cases expected `monitor` or
  `insufficient_data` are excluded from the binary denominators; only an
  `escalate` prediction is positive. FPR = benign predicted escalate / benign;
  FNR = escalate not predicted escalate / escalate;
* **unsafe-benign rate** — share of not-benign cases predicted benign (the
  error the binary view hides);
* **schema-valid output rate** — triage calls that produced a valid
  `TriageResult` (after format retries) / triage calls;
* **IOC-grounding rate** — supported IOCs / all IOCs the model returned;
  unsupported and inferred counts are reported alongside;
* latency p50 / p95 (seconds per case, including retries);
* percentile bootstrap CIs resampling **scenario variants** (instances of a
  variant are near-duplicates).

## 5. Structured output and IOC validation

* Every LLM response is parsed and validated against `TriageResult`;
  unexpected top-level or per-IOC fields, blank reasoning steps, empty
  `reasoning_steps`, non-finite or out-of-range confidence, unknown verdicts
  and invalid IOC `basis` values are rejected and trigger the format retry.
  An unknown verdict never defaults to benign.
* The output contract (prompt `triage` v1.2.0) separates **findings**
  (statements with `evidence_refs`), **assumptions** and **hypotheses**.
  Findings whose references do not resolve to a supplied evidence source are
  demoted to assumptions.
* `src/reasoning/ioc_grounding.py` is now the single grounding
  implementation used by both `AlertTriager` and `HallucinationGuard`
  (they previously had separate copies and could disagree; the triager also
  silently dropped hallucinated IOCs before the guard could see them).
  Each IOC is classified:
  * `supported` — value occurs as a whole token in the evidence;
    `evidence_refs` names where (`alert.source_ip`, `log_entries[2]`, ...);
  * `inferred` — the model declared `basis: "inferred"`; kept in
    `inferred_iocs`, never in `extracted_iocs`;
  * `unsupported` — claimed as observed but absent: a hallucination.
  `extracted_iocs` holds only supported IOCs; `ioc_assessments` keeps all
  of them for the guard and the audit trail. Whole-token matching fixes the
  old substring check, which accepted `10.0.0.5` because `10.0.0.50` was
  present.

## 6. Disagreement and failure behaviour

`src/reasoning/decision_policy.py` combines LLM, ML and guard evidence into
`state["triage_decision"]`; `route_after_reason` never skips forensics for
a decision that `needs_review` or whose final verdict is not benign.

| Case | Behaviour |
|---|---|
| ML benign, LLM escalate | escalate, needs review |
| ML malicious, LLM benign | escalate, needs review; monitor if the secondary validator independently sides with the LLM (≥0.8) — never benign |
| Missing ML output | LLM verdict stands, flagged uncorroborated |
| Missing LLM output | insufficient_data, needs review |
| Unsupported IOC | needs review; benign downgraded to monitor |
| Invalid JSON / Pydantic failure | insufficient_data after format retries; reason node recorded as `error` |
| Model timeout (`LLMTimeoutError`) | insufficient_data; reason node `skipped` |
| Model unavailable | insufficient_data; reason node `skipped` |
| Secondary-validator disagreement | can only raise severity (agrees_with_ml → escalate) |
| ConflictStore write failure | conflict kept and routed; `audit_persisted=false`, `audit_error` set, error logged |
| Guard raises | verdict kept, needs review, error recorded |

Every conflict or hallucinated IOC is still persisted with the full prompt
and response (`ConflictRecord.triage_prompt` / `triage_response`); tests
cover both the persisted and the failed-write paths.

## 7. Running the evaluation

Offline (unit tests and baselines need no model or API key):

```bash
python scripts/build_triage_benchmark.py --check
python scripts/eval_triage_v2.py --system all-baselines --split dev
```

LLM (local Ollama or Colab):

```bash
python scripts/eval_triage_v2.py --system llm --split dev --model phi4-mini --temperature 0 --seed 0
# only once prompts are final:
python scripts/eval_triage_v2.py --system llm --split heldout --model phi4-mini --temperature 0 --seed 0 --confirm-heldout
```

`--prompts-dir` evaluates an alternate prompt directory for development
experiments. Each run writes `run_config.json` (backend, host, model id and
digest, prompt id/version/SHA-256, retry prompt hash, generation options,
seed, git commit, library versions, benchmark hashes, runtime),
`predictions.jsonl` and `metrics.json`.

## 8. Known limitations

* The benchmark is synthetic and authored by one person; scenario realism and
  label validity have not been independently reviewed (kappa not measured).
* 110 cases / 66 variants: confidence intervals are wide.
* `ml_result` values are scenario-authored detector outputs, not live CNN/LSTM
  predictions (live alerts cannot be mapped onto the detectors; see issue #134).
* Temperature 0 and a fixed seed make Ollama runs repeatable on the same
  hardware/model digest, not bit-identical across machines.
* No LLM results exist yet; no improvement over v1 or over the baselines is
  claimed.
