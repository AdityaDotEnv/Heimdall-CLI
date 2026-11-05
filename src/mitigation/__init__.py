"""Framework-guided mitigation recommendations (issue #158, QoL#7).

A verdict without a next step is half an answer. This package holds the
structured knowledge base that turns a finding into a recommended defensive
action, with its ATT&CK (and where genuinely applicable, OWASP) reference, its
operational cost, and whether a human must authorise it.

The LLM may *suggest* mitigations. Nothing it suggests is presented as a
recommendation unless it matches an entry here and the evidence supports it --
and a suggestion that looks like a shell command is rejected outright.
"""

from src.mitigation.knowledge_base import (
    MITIGATIONS,
    Mitigation,
    NextSteps,
    Recommendation,
    Priority,
    Reversibility,
    SuggestionReview,
    SuggestionStatus,
    lookup_mitigations,
    next_steps,
    recommend,
    review_suggestion,
)

__all__ = [
    "MITIGATIONS",
    "Mitigation",
    "NextSteps",
    "Recommendation",
    "Priority",
    "Reversibility",
    "SuggestionReview",
    "SuggestionStatus",
    "lookup_mitigations",
    "next_steps",
    "recommend",
    "review_suggestion",
]
