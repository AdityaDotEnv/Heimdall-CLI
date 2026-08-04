from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from .models import LogEvent


class LogCollector(ABC):
    """Interface every log collector (journalctl, osquery, replay, ...) must implement.

    Subclasses implement `stream` as an async generator (a function using
    `yield`), which satisfies this abstract signature.
    """

    name: str

    @abstractmethod
    def stream(self) -> AsyncIterator[LogEvent]:
        """Yield LogEvent objects. May run indefinitely until cancelled."""
        raise NotImplementedError
