"""Response cache for the threat intelligence layer.

Two backends, same interface — mirrors the SQLite/Postgres split in
src/wazuh/storage.py. SQLite is the zero-config default (good for the
single-analyst-box deployment this project targets); Redis is opt-in via
TI_CACHE_BACKEND=redis for multi-process / shared-cache setups.
"""

from __future__ import annotations

import json
import sqlite3
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Optional


class TICache(ABC):
    """Get/set cache for TI provider responses, keyed by an opaque string
    (typically "<source>:<indicator_type>:<indicator>"), with TTL in seconds.
    """

    @abstractmethod
    def get(self, key: str) -> Optional[dict]:
        """Return the cached value, or None if missing/expired."""

    @abstractmethod
    def set(self, key: str, value: dict, ttl_seconds: int) -> None:
        """Store value, expiring it after ttl_seconds."""

    def close(self) -> None:  # pragma: no cover - not all backends need this
        pass


class SqliteTICache(TICache):
    """Zero-config cache backend. Expired rows are lazily cleaned up on read;
    a stale row present at read time is treated as a miss.
    """

    def __init__(self, db_path: str = "./ti_cache.db") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS ti_cache ("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at REAL NOT NULL)"
        )
        self._conn.commit()

    def get(self, key: str) -> Optional[dict]:
        cur = self._conn.execute("SELECT value, expires_at FROM ti_cache WHERE key = ?", (key,))
        row = cur.fetchone()
        if row is None:
            return None
        value, expires_at = row
        if expires_at < time.time():
            self._conn.execute("DELETE FROM ti_cache WHERE key = ?", (key,))
            self._conn.commit()
            return None
        return json.loads(value)

    def set(self, key: str, value: dict, ttl_seconds: int) -> None:
        expires_at = time.time() + ttl_seconds
        self._conn.execute(
            "INSERT INTO ti_cache (key, value, expires_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at",
            (key, json.dumps(value), expires_at),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


class RedisTICache(TICache):
    """Redis-backed cache. `redis` is an optional dependency — only imported
    if this backend is actually selected, so a plain SQLite setup never
    needs it installed.
    """

    def __init__(self, redis_url: str = "redis://localhost:6379/0") -> None:
        try:
            import redis  # type: ignore
        except ImportError as exc:  # pragma: no cover - exercised only without the extra installed
            raise RuntimeError(
                "TI_CACHE_BACKEND=redis requires the 'redis' package. Install it with "
                "`pip install redis`, or set TI_CACHE_BACKEND=sqlite."
            ) from exc
        self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def get(self, key: str) -> Optional[dict]:
        raw = self._client.get(key)
        if raw is None:
            return None
        return json.loads(raw)

    def set(self, key: str, value: dict, ttl_seconds: int) -> None:
        self._client.set(key, json.dumps(value), ex=max(1, ttl_seconds))

    def close(self) -> None:
        self._client.close()


def get_cache(backend: str, *, sqlite_path: str = "./ti_cache.db", redis_url: str = "redis://localhost:6379/0") -> TICache:
    """Factory mirroring the AlertStore DSN-driven construction pattern."""
    backend = (backend or "sqlite").lower()
    if backend == "redis":
        return RedisTICache(redis_url)
    if backend == "sqlite":
        return SqliteTICache(sqlite_path)
    raise ValueError(f"Unknown TI_CACHE_BACKEND: {backend!r} (expected 'sqlite' or 'redis')")


def cache_key(source: str, indicator_type: str, indicator: str) -> str:
    return f"{source}:{indicator_type}:{indicator}"
