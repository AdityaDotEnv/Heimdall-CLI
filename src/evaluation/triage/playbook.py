"""Playbook-based labeling criteria for triage benchmark v2 (issue #135).

Labels are derived from **scenario facts** written by the scenario author --
what actually happened -- by the ordered rules below.  The facts are never
shown to any system under evaluation, and no rule looks at a model output,
so expected labels cannot depend on the LLM's own predictions.

Facts
-----
``activity``    malicious | benign | undetermined -- the ground truth of the behaviour
``outcome``     succeeded | blocked | none | unknown -- did malicious activity achieve anything
``authorized``  true | false | null -- is there documented authorisation (change ticket,
                maintenance window, scanner allow-list) visible in the evidence
``evidence``    sufficient | partial | missing -- can an analyst decide from the
                supplied alert, context and logs alone

Rules (first match wins)
------------------------
R1  evidence = missing                                  -> insufficient_data
R2  activity = malicious, outcome = succeeded            -> escalate
R3  activity = malicious, outcome = unknown              -> escalate   (compromise cannot be ruled out)
R4  activity = malicious, outcome = blocked              -> monitor    (attempt stopped; track the source)
R5  activity = benign, authorized = true                 -> benign
R6  activity = benign, outcome = none, evidence = sufficient -> benign
R7  activity = undetermined, evidence = partial          -> insufficient_data
R8  activity = undetermined                              -> monitor
R9  activity = benign (otherwise)                        -> monitor    (harmless but unexplained)
"""

from __future__ import annotations

from typing import Any, Literal

PLAYBOOK_VERSION = "1.0.0"
LABELS = ("benign", "monitor", "escalate", "insufficient_data")

Activity = Literal["malicious", "benign", "undetermined"]
Outcome = Literal["succeeded", "blocked", "none", "unknown"]
Evidence = Literal["sufficient", "partial", "missing"]

_VALID = {
    "activity": {"malicious", "benign", "undetermined"},
    "outcome": {"succeeded", "blocked", "none", "unknown"},
    "authorized": {True, False, None},
    "evidence": {"sufficient", "partial", "missing"},
}


def validate_facts(facts: dict[str, Any]) -> None:
    missing = set(_VALID) - set(facts)
    if missing:
        raise ValueError(f"scenario facts missing {sorted(missing)}")
    for key, allowed in _VALID.items():
        if facts[key] not in allowed:
            raise ValueError(f"facts[{key!r}]={facts[key]!r} not in {sorted(map(str, allowed))}")


def label(facts: dict[str, Any]) -> tuple[str, str]:
    """Return ``(label, rule_id)`` for a set of scenario facts."""
    validate_facts(facts)
    activity, outcome, authorized, evidence = (
        facts["activity"], facts["outcome"], facts["authorized"], facts["evidence"],
    )
    if evidence == "missing":
        return "insufficient_data", "R1"
    if activity == "malicious":
        if outcome == "succeeded":
            return "escalate", "R2"
        if outcome == "unknown":
            return "escalate", "R3"
        if outcome == "blocked":
            return "monitor", "R4"
    if activity == "benign":
        if authorized is True:
            return "benign", "R5"
        if outcome == "none" and evidence == "sufficient":
            return "benign", "R6"
        return "monitor", "R9"
    if activity == "undetermined":
        if evidence == "partial":
            return "insufficient_data", "R7"
        return "monitor", "R8"
    # malicious + outcome "none" is contradictory facts: refuse rather than guess.
    raise ValueError(f"facts do not match any playbook rule: {facts}")


def cohens_kappa(labels_a: list[str], labels_b: list[str]) -> float:
    """Cohen's kappa between two independent labelings of the same cases."""
    if len(labels_a) != len(labels_b) or not labels_a:
        raise ValueError("label lists must be non-empty and of equal length")
    n = len(labels_a)
    categories = sorted(set(labels_a) | set(labels_b))
    observed = sum(1 for a, b in zip(labels_a, labels_b) if a == b) / n
    expected = sum((labels_a.count(c) / n) * (labels_b.count(c) / n) for c in categories)
    if expected == 1.0:
        return 1.0
    return (observed - expected) / (1.0 - expected)
