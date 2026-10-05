# CNN evaluation with baseline (CICIDS2017)

- Generated: 2026-10-04T05:52:34.997391+00:00
- Test rows: 424,182 (attack rate 19.68%)

## Model vs majority-class baseline

| metric | CNN (recorded) | majority-class baseline |
| --- | --- | --- |
| accuracy | 99.80% | 80.32% |
| precision | 99.38% | 0.00% |
| recall | 99.59% | 0.00% |
| f1 | 99.48% | 0.00% |

The majority-class baseline (always predict class 0) reaches 80.32% accuracy purely from the base rate, so the CNN's headline accuracy should be read as the gain over this, not in isolation.

## Methodology limitations (open)

- Single random 70/15/15 split at one seed; no cross-validation.
- No multi-run variance (std) reported.
- Binary task only; no per-attack-class (DoS/Probe/R2L/U2R/...) breakdown.

## Recommended next steps

- Retrain over >=5 seeds and report mean +/- std for each metric.
- Keep multiclass labels through preprocessing to produce a per-attack confusion matrix.
- Report the gain over the majority-class baseline, not accuracy alone.
