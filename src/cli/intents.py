"""Map a plain-English question to one of the four things the agent can do.

Classification is rule-based first and only asks a model when the rules are
genuinely undecided.  Two reasons: an analyst typing the same question twice
should get the same behaviour, and the snapshot test in the acceptance
criteria is only meaningful if the mapping is deterministic.  A model that
reclassified ``list alerts`` differently on a retry would make the REPL feel
broken in a way that is very hard to debug.

Scoring is by matched phrase weight rather than by first match, because the
intents overlap in vocabulary: "summarise the forensics report" contains
signals for three of the four.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

logger = logging.getLogger(__name__)


class Intent(str, Enum):
    """What the analyst is asking for."""

    EXPLAIN_ALERT = "explain_alert"
    LIST_ALERTS = "list_alerts"
    RUN_FORENSICS = "run_forensics"
    SUMMARISE_REPORT = "summarise_report"
    LIST_PENDING = "list_pending"
    APPROVE_ACTION = "approve_action"
    REJECT_ACTION = "reject_action"
    SHOW_AUDIT = "show_audit"
    UNKNOWN = "unknown"


# Phrases that signal each intent, with a weight. Multi-word phrases score
# higher than single words because they are far less likely to be incidental:
# "report" alone appears in half the questions an analyst asks.
_SIGNALS: dict[Intent, tuple[tuple[str, float], ...]] = {
    Intent.EXPLAIN_ALERT: (
        ("why was", 3.0), ("why did", 3.0), ("why is", 3.0), ("explain", 2.5),
        ("what made", 2.5), ("what caused", 2.5), ("reason for", 2.5),
        ("how come", 2.5), ("justify", 2.0), ("flagged", 1.5), ("triggered", 1.5),
        ("rationale", 2.0), ("which features", 2.5), ("what features", 2.5),
    ),
    Intent.LIST_ALERTS: (
        ("list", 2.5), ("show me all", 3.0), ("show all", 3.0), ("how many", 2.5),
        ("what alerts", 3.0), ("which alerts", 3.0), ("recent alerts", 3.0),
        ("open alerts", 3.0), ("count", 1.5), ("display", 1.5), ("any alerts", 3.0),
        ("alerts from", 2.5), ("alerts today", 2.5),
    ),
    Intent.RUN_FORENSICS: (
        ("run forensics", 4.0), ("forensic", 2.0), ("memory image", 3.0),
        ("disk image", 3.0), ("investigate", 2.5), ("analyse the", 1.5),
        ("analyze the", 1.5), ("volatility", 3.0), ("acquire", 2.0),
        ("deep dive", 2.5), ("dig into", 2.5), ("dump", 1.5),
    ),
    Intent.SUMMARISE_REPORT: (
        ("summarise", 3.0), ("summarize", 3.0), ("summary", 2.5), ("tl;dr", 3.0),
        ("brief me", 3.0), ("overview", 2.0), ("what happened", 2.5),
        ("write up", 2.5), ("the report", 2.0), ("findings", 2.0),
        ("recap", 2.5), ("conclusion", 2.0),
    ),
    # Response-gate intents (issue #117). "waiting for approval" and friends
    # score high because an analyst asking this is asking a precise question.
    Intent.LIST_PENDING: (
        ("pending approval", 4.0), ("waiting for approval", 4.0), ("needs approval", 4.0),
        ("awaiting approval", 4.0), ("pending actions", 3.5), ("what needs my", 3.0),
        ("anything to approve", 3.5), ("approval queue", 3.5), ("pending", 2.0),
    ),
    Intent.APPROVE_ACTION: (
        ("approve", 3.0), ("go ahead with", 3.0), ("authorise", 3.0), ("authorize", 3.0),
        ("yes do it", 3.0), ("confirm the action", 3.5), ("allow the", 2.5),
        ("sign off", 3.0),
    ),
    Intent.REJECT_ACTION: (
        ("reject", 3.0), ("deny", 3.0), ("do not", 2.5), ("don't isolate", 3.5),
        ("cancel the action", 3.5), ("refuse", 3.0), ("decline", 3.0),
        ("not approved", 3.0),
    ),
    Intent.SHOW_AUDIT: (
        ("audit", 2.5), ("audit trail", 4.0), ("decision log", 3.5),
        ("who approved", 4.0), ("who rejected", 4.0), ("decision history", 3.5),
        ("what was decided", 3.5),
    ),
}

# A question must beat this to be classified at all; below it the REPL asks
# rather than guessing, since acting on a misread intent is worse than a
# clarifying question.
MIN_SCORE = 2.0

# How far ahead of the runner-up the winner must be to be trusted without a
# model's opinion. Two intents within this margin is exactly the ambiguity an
# LLM is useful for.
DECISIVE_MARGIN = 1.0

# The prefix must be inside the capture group, or "alert-001" yields "001"
# and a handler looks up the wrong thing. A separator is required so that
# "analysis" and "the alert triggered" do not read as identifiers.
_ALERT_ID = re.compile(r"\b((?:alert|a)[-_][0-9a-z]+|\d{3,})\b", re.IGNORECASE)
_PATH = re.compile(r"(?:^|\s)((?:/|\./|~/)[^\s]+|[A-Za-z]:\\[^\s]+)")


@dataclass
class IntentMatch:
    """A classification, with enough detail to explain itself."""

    intent: Intent
    confidence: float
    scores: dict[str, float] = field(default_factory=dict)
    entities: dict[str, str] = field(default_factory=dict)
    source: str = "rules"

    @property
    def decisive(self) -> bool:
        ordered = sorted(self.scores.values(), reverse=True)
        runner_up = ordered[1] if len(ordered) > 1 else 0.0
        return bool(ordered) and (ordered[0] - runner_up) >= DECISIVE_MARGIN

    def as_dict(self) -> dict[str, Any]:
        return {
            "intent": self.intent.value,
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "entities": dict(self.entities),
        }


class IntentClassifier(Protocol):
    """An optional model consulted only when the rules are undecided."""

    def generate(self, prompt: str, model: str, **kwargs: Any) -> Any: ...


CLASSIFY_PROMPT = """Classify this SOC analyst's question into exactly one intent.

Question: {question}

Intents:
  explain_alert     - why a specific alert fired, or what drove a decision
  list_alerts       - show, count or filter alerts
  run_forensics     - start memory or disk forensic analysis
  summarise_report  - summarise an investigation's findings

Respond with JSON: {{"intent": "<one of the four>"}}"""


def extract_entities(question: str) -> dict[str, str]:
    """Pull out the concrete things a handler will need.

    Kept deliberately narrow -- an alert id and a file path -- because a
    handler that acts on a loosely-guessed entity is worse than one that asks.
    """
    entities: dict[str, str] = {}
    if match := _ALERT_ID.search(question):
        entities["alert_id"] = match.group(1)
    if match := _PATH.search(question):
        entities["path"] = match.group(1)
    return entities


def score_intents(question: str) -> dict[Intent, float]:
    """Total the matched phrase weights for every intent."""
    text = question.lower().strip()
    scores: dict[Intent, float] = {}
    for intent, signals in _SIGNALS.items():
        scores[intent] = sum(weight for phrase, weight in signals if phrase in text)
    return scores


def parse_intent(
    question: str,
    *,
    llm_client: IntentClassifier | None = None,
    model: str = "phi4-mini",
) -> IntentMatch:
    """Classify a question, consulting a model only when the rules are close.

    The model is never allowed to override a decisive rule match -- it is a
    tie-breaker, not an authority -- so behaviour stays reproducible for every
    question the rules already answer confidently.
    """
    if not question or not question.strip():
        return IntentMatch(Intent.UNKNOWN, 0.0, {}, {}, "empty")

    raw = score_intents(question)
    scores = {intent.value: value for intent, value in raw.items()}
    entities = extract_entities(question)

    best = max(raw, key=lambda intent: raw[intent])
    best_score = raw[best]
    ordered = sorted(raw.values(), reverse=True)
    margin = ordered[0] - (ordered[1] if len(ordered) > 1 else 0.0)

    if best_score < MIN_SCORE:
        match = IntentMatch(Intent.UNKNOWN, 0.0, scores, entities, "rules")
    else:
        # Confidence is the winner's share of all matched weight, so a question
        # that lights up three intents reads as less certain than one that
        # lights up only its own.
        total = sum(raw.values()) or 1.0
        match = IntentMatch(best, best_score / total, scores, entities, "rules")

    undecided = match.intent is Intent.UNKNOWN or margin < DECISIVE_MARGIN
    if undecided and llm_client is not None:
        if resolved := _ask_model(question, llm_client, model):
            return IntentMatch(resolved, max(match.confidence, 0.5), scores, entities, "llm")
    return match


def _ask_model(question: str, client: IntentClassifier, model: str) -> Intent | None:
    """Ask the model to break a tie, returning None rather than raising."""
    import json

    try:
        result = client.generate(CLASSIFY_PROMPT.format(question=question), model=model, json_format=True)
        text = (getattr(result, "text", "") or "").strip()
        try:
            payload = json.loads(text)
            name = payload.get("intent") if isinstance(payload, dict) else None
        except json.JSONDecodeError:
            name = text
        for intent in Intent:
            if intent is not Intent.UNKNOWN and intent.value == str(name).strip().lower():
                return intent
    except Exception as exc:
        # An unreachable model must leave the REPL usable on the rules alone.
        logger.warning("intent classification via LLM failed: %s", exc)
    return None
