"""Triage evaluation framework (issue #135).

* :mod:`.playbook`   -- labeling criteria, defined independently of any model
* :mod:`.benchmark`  -- versioned benchmark v2: scenario families, splits, manifest, freeze
* :mod:`.baselines`  -- majority-class, rule-based and ML-only baselines
* :mod:`.metrics`    -- per-class and binary metrics, schema/IOC rates, latency, bootstrap CIs
* :mod:`.runner`     -- evaluation runner (baselines offline; LLM via Ollama/Colab)

See docs/triage_evaluation.md.
"""
