# LSTM evaluation report — SUPERSEDED

This legacy report is **obsolete**. It records results from a different
evaluation procedure, including a test-window count that cannot be reproduced
from the data checked into this repository, and it lacks dataset and checkpoint
provenance. Do not cite its values or its PASS statement.

The single authoritative LSTM result is
[`results/lstm/authoritative_result.json`](lstm/authoritative_result.json),
documented in [`docs/lstm_evaluation.md`](../docs/lstm_evaluation.md).

Regenerate it with:

```bash
python scripts/eval_lstm.py --config configs/lstm_eval.yaml
```

The current evaluation is **benchmark-only**: 22,525 windows over the full
held-out NSL-KDD `KDDTest+` corpus. It does not establish temporal or
deployment generalization.
