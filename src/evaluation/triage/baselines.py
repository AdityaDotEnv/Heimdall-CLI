"""Baselines for triage benchmark v2 (issue #135).

All baselines see exactly the inputs the LLM sees (alert, related alerts,
log lines) or a documented subset of them -- never the scenario facts or
the expected label.  They run on the identical held-out cases.

``majority``
    Predicts the most frequent label of the *development* split.  No inputs.
``rule``
    Uses only documented rule information (``RULE_CATALOGUE`` level) and
    whether the alert carries a usable log line / entity.  Level >= 12 ->
    escalate, 7-11 -> monitor, <= 6 -> benign; unknown rule IDs or an alert
    with neither log line nor entities -> insufficient_data.  It cannot read
    free-text context such as change tickets, which is exactly where the
    families were designed to diverge from rule level.
``ml``
    Uses only ``ml_result`` (a detector classification shipped with the
    case, present for a minority of cases): attack/anomaly -> escalate,
    benign -> benign, absent -> insufficient_data.  Its coverage is reported
    with its metrics; on cases without a detector result it abstains.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Sequence

from .benchmark import RULE_CATALOGUE
from .playbook import LABELS


def majority_label(dev_cases: Sequence[dict[str, Any]]) -> str:
    counts = Counter(c["expected_label"] for c in dev_cases)
    best = max(counts.values())
    return next(lab for lab in LABELS if counts.get(lab) == best)


def predict_majority(case: dict[str, Any], label: str) -> str:
    return label


def predict_rule(case: dict[str, Any]) -> str:
    alert = case["alert"]
    entry = RULE_CATALOGUE.get(str(alert.get("rule_id")))
    has_log = bool((alert.get("raw_log") or "").strip())
    has_entity = any(alert.get(k) for k in ("source_ip", "dest_ip", "user", "agent_id", "agent_name"))
    if entry is None or not (has_log or has_entity):
        return "insufficient_data"
    level = int(entry["level"])
    if level >= 12:
        return "escalate"
    if level >= 7:
        return "monitor"
    return "benign"


def predict_ml(case: dict[str, Any]) -> str:
    ml = case.get("ml_result")
    if not ml:
        return "insufficient_data"
    return "benign" if str(ml.get("predicted_class", "")).lower() == "benign" else "escalate"


BASELINES = ("majority", "rule", "ml")
