"""Conversation state for the analyst chat session.

Only the last few turns are kept.  That is a deliberate limit rather than a
storage concern: a long tail of earlier questions drags the model toward
whatever was being discussed twenty minutes ago, and an analyst who has moved
on to a different alert wants the new one answered.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# The acceptance criteria fix this; named so the limit is visible where it
# matters rather than as a bare number in a constructor.
HISTORY_TURNS = 5


@dataclass
class Turn:
    """One exchange: what the analyst asked and what the agent answered."""

    question: str
    answer: str
    intent: str = "unknown"
    at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def as_dict(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "answer": self.answer,
            "intent": self.intent,
            "at": self.at.isoformat(),
        }


class Conversation:
    """A bounded rolling window of turns, used as LLM context."""

    def __init__(self, max_turns: int = HISTORY_TURNS) -> None:
        if max_turns < 1:
            raise ValueError("max_turns must be at least 1")
        self.max_turns = max_turns
        self._turns: deque[Turn] = deque(maxlen=max_turns)

    def __len__(self) -> int:
        return len(self._turns)

    @property
    def turns(self) -> list[Turn]:
        """Oldest first, so the transcript reads in the order it happened."""
        return list(self._turns)

    def add(self, question: str, answer: str, intent: str = "unknown") -> Turn:
        """Record an exchange, evicting the oldest once the window is full."""
        turn = Turn(question=question, answer=answer, intent=intent)
        self._turns.append(turn)
        return turn

    def clear(self) -> None:
        """Forget everything. What /clear does."""
        self._turns.clear()

    def as_context(self, *, max_chars: int = 2000) -> str:
        """Render the window as prompt context, newest turns prioritised.

        Truncation drops whole turns from the *oldest* end rather than cutting
        a turn in half: a half-quoted question is worse context than one fewer
        exchange, because the model answers the fragment it can see.
        """
        if not self._turns:
            return ""

        blocks: list[str] = []
        used = 0
        for turn in reversed(self._turns):
            block = f"Analyst: {turn.question}\nAgent: {turn.answer}"
            if used + len(block) > max_chars and blocks:
                break
            blocks.append(block)
            used += len(block)
        return "\n\n".join(reversed(blocks))

    def last_intent(self) -> str | None:
        """The previous turn's intent, for resolving follow-ups like 'and that one?'."""
        return self._turns[-1].intent if self._turns else None
