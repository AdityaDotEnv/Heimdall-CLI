from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Optional

from .base import LogCollector
from .models import LogEvent, LogSource

logger = logging.getLogger(__name__)

_PRIORITY_TO_SEVERITY = {
    "0": "emergency",
    "1": "alert",
    "2": "critical",
    "3": "error",
    "4": "warning",
    "5": "notice",
    "6": "info",
    "7": "debug",
}


class JournalctlCollector(LogCollector):
    """Tails `journalctl -f -o json` and emits LogEvent objects.

    Persists the journal cursor to disk (mirrors the `.wazuh_alert_offset`
    pattern used by the alert ingestion pipeline) so a restart resumes from
    where it left off instead of re-emitting journal history.

    Note: requires journald. Under WSL2, systemd/journald is not enabled by
    default — it must be turned on via `[boot] systemd=true` in
    /etc/wsl.conf (WSL >= 0.67) before this collector will work.
    """

    name = "journalctl"

    def __init__(
        self,
        host: str,
        cursor_file: Path | str = ".journalctl_cursor",
        journalctl_bin: str = "journalctl",
        extra_args: Optional[list[str]] = None,
    ) -> None:
        self.host = host
        self.cursor_file = Path(cursor_file)
        self.journalctl_bin = journalctl_bin
        self.extra_args = extra_args or []

    def _load_cursor(self) -> Optional[str]:
        if self.cursor_file.exists():
            cursor = self.cursor_file.read_text().strip()
            return cursor or None
        return None

    def _save_cursor(self, cursor: str) -> None:
        self.cursor_file.write_text(cursor)

    def _build_command(self) -> list[str]:
        cmd = [self.journalctl_bin, "-f", "-o", "json", "--no-pager"]
        cursor = self._load_cursor()
        if cursor:
            cmd += ["--after-cursor", cursor]
        else:
            # First run: don't dump the entire journal history.
            cmd += ["-n", "0"]
        cmd += self.extra_args
        return cmd

    @staticmethod
    def _severity_from_priority(priority: Optional[str]) -> Optional[str]:
        if priority is None:
            return None
        return _PRIORITY_TO_SEVERITY.get(str(priority))

    def _parse_line(self, line: str) -> Optional[LogEvent]:
        line = line.strip()
        if not line:
            return None
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            logger.warning("journalctl: skipping unparseable line")
            return None

        cursor = data.get("__CURSOR")
        if cursor:
            self._save_cursor(cursor)

        usec = data.get("__REALTIME_TIMESTAMP")
        if usec:
            timestamp = datetime.fromtimestamp(int(usec) / 1_000_000, tz=timezone.utc)
        else:
            timestamp = datetime.now(timezone.utc)

        message = data.get("MESSAGE", "")
        if isinstance(message, list):
            # journald returns byte arrays for non-UTF8 messages.
            message = bytes(message).decode("utf-8", errors="replace")

        return LogEvent(
            source=LogSource.JOURNALCTL,
            host=self.host,
            timestamp=timestamp,
            event_type=data.get("SYSLOG_IDENTIFIER", "syslog"),
            message=str(message),
            severity=self._severity_from_priority(data.get("PRIORITY")),
            raw=data,
        )

    async def stream(self) -> AsyncIterator[LogEvent]:
        cmd = self._build_command()
        logger.info("journalctl: starting %s", " ".join(cmd))
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert process.stdout is not None
        try:
            while True:
                raw_line = await process.stdout.readline()
                if not raw_line:
                    break
                event = self._parse_line(raw_line.decode("utf-8", errors="replace"))
                if event is not None:
                    yield event
        finally:
            if process.returncode is None:
                process.terminate()
                await process.wait()
