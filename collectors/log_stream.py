from __future__ import annotations

import asyncio
import logging
from typing import AsyncIterator

from .base import LogCollector
from .models import LogEvent

logger = logging.getLogger(__name__)


class LogStream:
    """Fans multiple LogCollector streams into a single unified async iterator.

    Usage:
        stream = LogStream([JournalctlCollector(...), OsqueryCollector(...)])
        async for event in stream.events():
            ...
        await stream.stop()
    """

    def __init__(self, collectors: list[LogCollector]) -> None:
        if not collectors:
            raise ValueError("LogStream requires at least one collector")
        self.collectors = collectors
        self._queue: asyncio.Queue[LogEvent] = asyncio.Queue()
        self._tasks: list[asyncio.Task] = []
        self._stopped = asyncio.Event()

    async def _pump(self, collector: LogCollector) -> None:
        try:
            async for event in collector.stream():
                await self._queue.put(event)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("collector %s crashed", collector.name)

    async def events(self) -> AsyncIterator[LogEvent]:
        self._tasks = [asyncio.create_task(self._pump(c)) for c in self.collectors]
        try:
            while not self._stopped.is_set():
                get_task = asyncio.create_task(self._queue.get())
                stop_task = asyncio.create_task(self._stopped.wait())
                done, pending = await asyncio.wait(
                    {get_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
                )
                for task in pending:
                    task.cancel()
                if get_task in done:
                    yield get_task.result()
                else:
                    break
        finally:
            await self.stop()

    async def stop(self) -> None:
        self._stopped.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
