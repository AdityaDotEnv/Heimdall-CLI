from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import AsyncIterator, Optional

from .base import LogCollector
from .models import LogEvent, LogSource

logger = logging.getLogger(__name__)

# Deliberately uses `osqueryi --json <sql>` per tick rather than running
# osqueryd as a long-lived extension/daemon, to keep this light on the
# 8GB dev machine. Trade-off: slightly higher per-poll overhead, no
# persistent daemon to manage.
DEFAULT_QUERIES: dict[str, str] = {
    "process": (
        "SELECT pid, name, path, cmdline, parent, uid, start_time "
        "FROM processes;"
    ),
    "network": (
        "SELECT pid, family, protocol, local_address, local_port, "
        "remote_address, remote_port, state FROM process_open_sockets "
        "WHERE remote_port != 0;"
    ),
}


class OsqueryCollector(LogCollector):
    """Polls osquery (via `osqueryi --json`) on a fixed interval.

    Runs the process and network tables by default; pass `queries` to
    override or extend with additional osquery SQL.
    """

    name = "osquery"

    def __init__(
        self,
        host: str,
        interval_seconds: float = 30.0,
        osqueryi_bin: str = "osqueryi",
        queries: Optional[dict[str, str]] = None,
    ) -> None:
        self.host = host
        self.interval_seconds = interval_seconds
        self.osqueryi_bin = osqueryi_bin
        self.queries = queries or DEFAULT_QUERIES

    async def _run_query(self, sql: str) -> list[dict]:
        try:
            process = await asyncio.create_subprocess_exec(
                self.osqueryi_bin,
                "--json",
                sql,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            logger.error(
                "osquery: '%s' not found on PATH — is osquery installed? "
                "(sudo apt install osquery, then confirm with `osqueryi --version`)",
                self.osqueryi_bin,
            )
            raise

        stdout, stderr = await process.communicate()
        if process.returncode != 0:
            logger.warning(
                "osquery query failed (%s): %s",
                sql[:60],
                stderr.decode(errors="replace").strip(),
            )
            return []
        try:
            return json.loads(stdout.decode(errors="replace") or "[]")
        except json.JSONDecodeError:
            logger.warning("osquery: could not parse JSON output")
            return []

    def _row_to_event(self, event_type: str, row: dict) -> LogEvent:
        if event_type == "network":
            message = (
                f"{row.get('local_address')}:{row.get('local_port')} -> "
                f"{row.get('remote_address')}:{row.get('remote_port')} "
                f"({row.get('protocol')})"
            )
        else:
            message = (
                f"pid={row.get('pid')} name={row.get('name')} "
                f"cmdline={row.get('cmdline')}"
            )

        return LogEvent(
            source=LogSource.OSQUERY,
            host=self.host,
            timestamp=datetime.now(timezone.utc),
            event_type=event_type,
            message=message,
            raw=row,
        )

    async def stream(self) -> AsyncIterator[LogEvent]:
        while True:
            for event_type, sql in self.queries.items():
                rows = await self._run_query(sql)
                for row in rows:
                    yield self._row_to_event(event_type, row)
            await asyncio.sleep(self.interval_seconds)
