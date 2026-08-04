from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import AsyncIterator, Optional

from .base import LogCollector
from .models import LogEvent

logger = logging.getLogger(__name__)


class ReplayCollector(LogCollector):
    """Feeds LogEvent objects from a static JSONL file.

    Intended for testing LogStream and downstream consumers without a live
    journald or osquery instance. Each line in the file must be a JSON
    object matching the LogEvent schema.

    speed controls playback pacing:
      - speed=0 (default): emit events back-to-back, no delay
      - speed=1: replay at the pace implied by consecutive event timestamps
      - speed=2: replay twice as fast as recorded, etc.
    """

    name = "replay"

    def __init__(self, file_path: Path | str, speed: float = 0.0) -> None:
        self.file_path = Path(file_path)
        self.speed = speed

    async def stream(self) -> AsyncIterator[LogEvent]:
        if not self.file_path.exists():
            raise FileNotFoundError(f"replay file not found: {self.file_path}")

        previous_ts: Optional[float] = None
        with self.file_path.open("r", encoding="utf-8") as fh:
            for line_number, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    event = LogEvent.model_validate(data)
                except Exception:
                    logger.warning("replay: skipping malformed line %d", line_number)
                    continue

                if self.speed > 0 and previous_ts is not None:
                    delta = event.timestamp.timestamp() - previous_ts
                    if delta > 0:
                        await asyncio.sleep(delta / self.speed)
                previous_ts = event.timestamp.timestamp()

                yield event
