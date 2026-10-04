# LLM triage evaluation (phi4-mini)

- Generated: 2026-10-04T06:20:59.665186+00:00
- Model: `phi4-mini`
- Dataset: `fixtures/datasets/triage_eval_20.json` (20 alerts)
- Labels: **synthetic hand-labelled** — baseline/demo, not production ground truth.
- Positive class: `escalate`

## Metrics

| metric | value |
| --- | --- |
| precision | 90.91% |
| recall | 100.00% |
| f1 | 95.24% |
| accuracy | 95.00% |

Confusion: TP=10 FP=1 FN=0 TN=9. Errors: 0.

## Per-alert outcomes

| alert | ground truth | predicted | outcome |
| --- | --- | --- | --- |
| eval-01 | escalate | escalate | TP |
| eval-02 | benign | monitor | TN |
| eval-03 | escalate | escalate | TP |
| eval-04 | benign | monitor | TN |
| eval-05 | escalate | escalate | TP |
| eval-06 | benign | monitor | TN |
| eval-07 | escalate | escalate | TP |
| eval-08 | monitor | monitor | TN |
| eval-09 | escalate | escalate | TP |
| eval-10 | benign | benign | TN |
| eval-11 | monitor | monitor | TN |
| eval-12 | escalate | escalate | TP |
| eval-13 | benign | monitor | TN |
| eval-14 | escalate | escalate | TP |
| eval-15 | benign | monitor | TN |
| eval-16 | escalate | escalate | TP |
| eval-17 | monitor | escalate | FP |
| eval-18 | escalate | escalate | TP |
| eval-19 | benign | monitor | TN |
| eval-20 | escalate | escalate | TP |
