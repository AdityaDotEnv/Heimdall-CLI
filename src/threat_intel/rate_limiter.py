"""Outbound rate limiting for TI providers.

Free-tier TI APIs (AbuseIPDB, URLScan, OTX) all enforce per-minute request
caps. This is a plain sliding-window limiter — good enough for a single
analyst box making a handful of enrichment calls per alert; not meant to
coordinate across multiple processes.
"""

from __future__ import annotations

import time
from collections import deque


class RateLimiter:
    """Sliding-window limiter: at most `max_calls` calls per `period_seconds`.

    `wait()` blocks (via time.sleep) until a call is permitted. One instance
    should be shared per outbound source, not per indicator.
    """

    def __init__(self, max_calls: int, period_seconds: float = 60.0, sleep_fn=time.sleep, time_fn=time.monotonic) -> None:
        if max_calls <= 0:
            raise ValueError("max_calls must be positive")
        self.max_calls = max_calls
        self.period_seconds = period_seconds
        self._calls: deque[float] = deque()
        self._sleep = sleep_fn
        self._now = time_fn

    def _prune(self) -> None:
        cutoff = self._now() - self.period_seconds
        while self._calls and self._calls[0] <= cutoff:
            self._calls.popleft()

    def wait(self) -> None:
        """Block until a call slot is free, then reserve it."""
        while True:
            self._prune()
            if len(self._calls) < self.max_calls:
                self._calls.append(self._now())
                return
            sleep_for = self._calls[0] + self.period_seconds - self._now()
            if sleep_for > 0:
                self._sleep(sleep_for)

    def backoff_sleep(self, attempt: int, retry_after: float | None = None) -> None:
        """Sleep for a 429 retry. Honours a server-supplied Retry-After if
        given, otherwise falls back to exponential backoff (1s, 2s, 4s, ...).
        """
        delay = retry_after if retry_after is not None else float(2**attempt)
        self._sleep(delay)
