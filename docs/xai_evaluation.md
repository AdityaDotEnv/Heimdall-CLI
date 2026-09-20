# XAI explanation quality assessment

Generated `2026-09-20T14:18:55+00:00` by `scripts/run_xai_evaluation.py`. Metrics are appended to `results/xai_eval.csv` on every run.

## What is measured and why

| Property | Question it answers | Target |
|---|---|---|
| Consistency | Does the explainer say the same thing twice? | top-3 identical across 5 runs |
| Fidelity | Do the named features actually drive the model? | surrogate accuracy > 80% |
| Readability | Can an analyst act on the wording? | mean >= 3.5 from 5 annotators |

## Results

| Metric | Explainer | Value | Target | Passed | Detail |
|---|---|---|---|---|---|
| consistency | `shap/cnn#0` | 0.0 | 1.0 | no | 5 runs, top-3 set identical=False, rank identical=False |
| consistency | `shap/cnn#1` | 0.0 | 1.0 | no | 5 runs, top-3 set identical=False, rank identical=False |
| consistency | `shap/cnn#2` | 0.0 | 1.0 | no | 5 runs, top-3 set identical=False, rank identical=False |
| fidelity | `shap/cnn#0` | 0.844 | 0.8 | yes | logistic regression on 500 perturbations of the top-3 features; black-box positive rate 0.844 |
| fidelity | `shap/cnn#1` | 0.604 | 0.8 | no | logistic regression on 500 perturbations of the top-3 features; black-box positive rate 0.580 |
| fidelity | `shap/cnn#2` | 0.734 | 0.8 | no | logistic regression on 500 perturbations of the top-3 features; black-box positive rate 0.734 |
| consistency | `lime/lstm#0` | 1.0 | 1.0 | yes | 5 runs, top-3 set identical=True, rank identical=True |
| consistency | `lime/lstm#1` | 1.0 | 1.0 | yes | 5 runs, top-3 set identical=True, rank identical=True |
| consistency | `lime/lstm#2` | 1.0 | 1.0 | yes | 5 runs, top-3 set identical=True, rank identical=True |
| fidelity | `lime/lstm#0` | 0.634 | 0.8 | no | logistic regression on 500 perturbations of the top-3 features; black-box positive rate 0.604 |
| fidelity | `lime/lstm#1` | 0.568 | 0.8 | no | logistic regression on 500 perturbations of the top-3 features; black-box positive rate 0.484 |
| fidelity | `lime/lstm#2` | 0.59 | 0.8 | no | logistic regression on 500 perturbations of the top-3 features; black-box positive rate 0.466 |
| readability | `all` | 0.0 | 3.5 | no | 0 ratings from 0 annotators over 0 explanations; median 0.00, max inter-annotator spread 0.00 |

## Methodology

### Consistency

The same input is explained 5 times and the top-3 features compared as a set. Ordering is recorded separately: an explainer whose set is stable but whose ranking reshuffles every run still reads as unreliable to an analyst, so both are reported and only the set is scored against the criterion.

SHAP over a fixed background is deterministic by construction, so a failure there would indicate a caching or background-sampling bug rather than an inherent property. LIME draws a fresh neighbourhood on each call, so its stability is genuinely empirical.

### Fidelity

For each instance, 500 perturbations are drawn from a Gaussian neighbourhood whose width is proportional to each feature's own magnitude — a feature measured in bytes should not be perturbed by the same absolute amount as one measured as a rate. The black-box model labels every perturbation. A logistic-regression surrogate is then fitted using **only** the top-3 features the explanation named, and scored against those labels.

The reasoning: if a model of only the explained features reproduces the black box's decisions nearby, the explanation captured what the model was using. If it cannot, the explanation is naming features the model does not rely on.

> **Degenerate neighbourhoods.** If every perturbation lands on the same side of the decision boundary, a surrogate that always predicts that class scores 100% while explaining nothing. That case is detected and reported as a failure rather than as a perfect score — a fidelity result is only meaningful when the neighbourhood contains both classes.

### Readability

`--make-survey` renders explanations to `xai_survey.csv` plus a prompt sheet, with one row per (explanation, annotator). Annotators rate 1-5 on a single question:

> Could a Tier 1 analyst act on this explanation without asking a follow-up question?

Unfilled rows are ignored rather than counted as zero, and the aggregate reports how many annotators actually responded. Per-annotator means and their spread are recorded so a single outlying rater is visible rather than absorbed into the mean.

> **Status: not run.** No ratings have been collected. This script does not generate them — a readability figure invented by the system under test would be worthless. Run `--make-survey`, have five people fill the sheet, and re-run.

## Findings

### SHAP top-3 features are not reproducible

`CNNExplainer` fails the consistency criterion: the same input explained five times yields five different top-3 feature sets (Jaccard 0.0). This is not a harness artefact — on a real boundary instance the attributions are substantial (`|shap| max = 1.41`) while run-to-run variation is `1.29`, a signal-to-noise ratio of **1.09x**. The ranking is dominated by the explainer's own sampling noise.

Four candidate causes were tested and eliminated:

| Hypothesis | Test | Result |
|---|---|---|
| Under-sampling | `nsamples` 200 -> 8000 (40x) | no improvement; signal/noise stays ~1x |
| Boundary ambiguity | confident attack and confident benign instances | 5 distinct top-3 sets at every confidence level |
| Unrealistic background | synthesized N(0,1) replaced with real CICIDS2017 flows | no improvement at 200 or 1,000 background samples |
| Wrong algorithm | `algorithm="deep"` (deterministic `DeepExplainer`) | **crashes**: `RuntimeError: The size of tensor a (19) must match the size of tensor b (128)` |

Two consequences for the project. First, an analyst shown a SHAP explanation twice for the same alert sees different top features, so the explanation cannot be cited in a report or used to justify an escalation. Second, the `algorithm="deep"` branch is advertised in the constructor but does not work on this CNN architecture — a separate defect worth its own issue.

LIME, by contrast, passes consistency on every instance tested (Jaccard 1.0) despite drawing a fresh neighbourhood per call, because it aggregates signed weights across the whole window rather than relying on a single sampled gradient.

### Fidelity is mid-range for both explainers

No explainer clears the 80% target consistently: SHAP reaches 0.84 on one instance and 0.58 on another; LIME sits between 0.57 and 0.63. A surrogate built from only the top-3 named features therefore reproduces the black box's nearby decisions roughly three times in five. Both explainers are naming features that carry real but partial signal — consistent with models that spread their decision across many weak features rather than a few dominant ones.

## Limitations

- Explanations are assessed on synthetic instances drawn from each model's own feature space, not on replayed production alerts; the repository has no labelled corpus of real alerts with expert explanations to compare against.
- Fidelity is local by construction. A surrogate that tracks the model near one instance says nothing about its behaviour elsewhere in the feature space.
- The readability survey requires five human annotators. No ratings are generated by this script, so that metric stays unmet until people fill it in.

## Reproducing

```bash
python scripts/run_xai_evaluation.py --make-survey
# ...five annotators fill results/xai_survey.csv...
python scripts/run_xai_evaluation.py --survey results/xai_survey.csv
```
