"""Terminal chat interface: plain-English questions about alerts and investigations."""

from .intents import (
    DECISIVE_MARGIN,
    MIN_SCORE,
    Intent,
    IntentMatch,
    extract_entities,
    parse_intent,
    score_intents,
)
from .repl import BANNER, HELP_TEXT, ChatREPL, CommandResult, default_handlers
from .session import HISTORY_TURNS, Conversation, Turn

__all__ = [
    "BANNER",
    "ChatREPL",
    "CommandResult",
    "Conversation",
    "DECISIVE_MARGIN",
    "HELP_TEXT",
    "HISTORY_TURNS",
    "Intent",
    "IntentMatch",
    "MIN_SCORE",
    "Turn",
    "default_handlers",
    "extract_entities",
    "parse_intent",
    "score_intents",
]
