"""Event output backends.

Handles writing generated events to various destinations:
  - File (Wazuh alerts.json-compatible JSONL appended to a path)
  - Syslog (UDP/TCP to Wazuh's syslog listener on 514/1514)
  - Stdout (for piping / debugging)

Each writer tracks success/failure counts for observability.
"""

from __future__ import annotations

import json
import logging
import socket
import sys
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class WriteResult:
    __slots__ = ("ok", "error")

    def __init__(self, ok: bool = True, error: str = ""):
        self.ok = ok
        self.error = error


class EventWriter(ABC):
    """Base class for event output backends."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.written = 0
        self.failed = 0

    @abstractmethod
    def write(self, event: dict[str, Any]) -> WriteResult:
        ...

    @abstractmethod
    def flush(self) -> None:
        ...

    @abstractmethod
    def close(self) -> None:
        ...

    def write_batch(self, events: list[dict[str, Any]]) -> int:
        """Write multiple events. Returns count of successful writes."""
        ok_count = 0
        for ev in events:
            result = self.write(ev)
            with self._lock:
                if result.ok:
                    self.written += 1
                    ok_count += 1
                else:
                    self.failed += 1
        self.flush()
        return ok_count

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"written": self.written, "failed": self.failed}


class FileWriter(EventWriter):
    """Append JSONL events to a file (the Wazuh alerts.json path or any file).

    Supports backpressure: if the output file exceeds max_file_bytes, writes
    block until the file is consumed/truncated or the backpressure timeout
    expires.
    """

    def __init__(
        self,
        path: str | Path,
        max_file_bytes: int = 500 * 1024 * 1024,  # 500 MB default
        backpressure_poll_seconds: float = 1.0,
        backpressure_timeout: float = 60.0,
    ) -> None:
        super().__init__()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a", encoding="utf-8")
        self.max_file_bytes = max_file_bytes
        self._bp_poll = backpressure_poll_seconds
        self._bp_timeout = backpressure_timeout

    def _backpressure_wait(self) -> bool:
        """Block if file too large. Returns True if resumed, False if timed out."""
        if self.max_file_bytes <= 0:
            return True
        deadline = time.monotonic() + self._bp_timeout
        while self.path.exists() and self.path.stat().st_size > self.max_file_bytes:
            if time.monotonic() > deadline:
                logger.warning("Backpressure timeout on %s — file exceeds %d bytes",
                               self.path, self.max_file_bytes)
                return False
            time.sleep(self._bp_poll)
        return True

    def write(self, event: dict[str, Any]) -> WriteResult:
        try:
            if not self._backpressure_wait():
                return WriteResult(ok=False, error="backpressure-timeout")
            line = json.dumps(event, default=str) + "\n"
            self._fh.write(line)
            return WriteResult()
        except Exception as e:
            return WriteResult(ok=False, error=str(e))

    def flush(self) -> None:
        try:
            self._fh.flush()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


class SyslogWriter(EventWriter):
    """Send events as syslog messages to Wazuh's syslog listener.

    Default target: 127.0.0.1:1514 (Wazuh syslog collector port).
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 1514,
        protocol: str = "udp",
        facility: int = 1,  # user
        severity_level: int = 6,  # informational
    ) -> None:
        super().__init__()
        self.host = host
        self.port = port
        self.protocol = protocol.lower()
        self._facility = facility
        self._severity = severity_level

        if self.protocol == "tcp":
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.settimeout(5.0)
            self._sock.connect((self.host, self.port))
        else:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.settimeout(5.0)

    def write(self, event: dict[str, Any]) -> WriteResult:
        try:
            # RFC 5424-ish syslog message wrapping JSON payload.
            pri = (self._facility * 8) + self._severity
            ts = event.get("timestamp", "")
            hostname = event.get("agent", {}).get("name", "sim-host")
            payload = json.dumps(event, default=str)
            msg = f"<{pri}>1 {ts} {hostname} heimdall-sim - - - {payload}"
            data = msg.encode("utf-8")

            if self.protocol == "tcp":
                self._sock.sendall(data + b"\n")
            else:
                self._sock.sendto(data, (self.host, self.port))
            return WriteResult()
        except Exception as e:
            return WriteResult(ok=False, error=str(e))

    def flush(self) -> None:
        pass

    def close(self) -> None:
        try:
            self._sock.close()
        except Exception:
            pass


class StdoutWriter(EventWriter):
    """Write events to stdout as JSONL — useful for piping and debugging."""

    def write(self, event: dict[str, Any]) -> WriteResult:
        try:
            sys.stdout.write(json.dumps(event, default=str) + "\n")
            return WriteResult()
        except Exception as e:
            return WriteResult(ok=False, error=str(e))

    def flush(self) -> None:
        sys.stdout.flush()

    def close(self) -> None:
        pass


class MultiWriter(EventWriter):
    """Fan-out: write to multiple backends simultaneously."""

    def __init__(self, writers: list[EventWriter]) -> None:
        super().__init__()
        self._writers = writers

    def write(self, event: dict[str, Any]) -> WriteResult:
        results = [w.write(event) for w in self._writers]
        failed = [r for r in results if not r.ok]
        if failed:
            return WriteResult(ok=False, error="; ".join(r.error for r in failed))
        return WriteResult()

    def flush(self) -> None:
        for w in self._writers:
            w.flush()

    def close(self) -> None:
        for w in self._writers:
            w.close()

    def stats(self) -> dict[str, int]:
        combined = {"written": 0, "failed": 0}
        for w in self._writers:
            s = w.stats()
            combined["written"] = max(combined["written"], s["written"])
            combined["failed"] = max(combined["failed"], s["failed"])
        return combined


def build_writer(
    output_type: str,
    output_path: str = "",
    syslog_host: str = "127.0.0.1",
    syslog_port: int = 1514,
    syslog_protocol: str = "udp",
) -> EventWriter:
    """Factory: create the appropriate writer from config."""
    otype = output_type.lower()
    if otype == "file":
        if not output_path:
            raise ValueError("--output-path required for file writer")
        return FileWriter(output_path)
    elif otype == "syslog":
        return SyslogWriter(host=syslog_host, port=syslog_port, protocol=syslog_protocol)
    elif otype == "stdout":
        return StdoutWriter()
    elif otype == "both":
        writers = []
        if output_path:
            writers.append(FileWriter(output_path))
        writers.append(SyslogWriter(host=syslog_host, port=syslog_port, protocol=syslog_protocol))
        if not writers:
            raise ValueError("'both' mode requires at least --output-path")
        return MultiWriter(writers)
    else:
        raise ValueError(f"Unknown output type: {otype}. Use file|syslog|stdout|both")
