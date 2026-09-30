"""Thin HTTP clients for each TI provider.

Each source implements whichever of query_ip / query_url / query_hash it
actually supports (providers that don't support an indicator type raise
NotImplementedError — TIClient treats that as "skip this source", not an
error). Each source owns its own response -> (verdict, score) normalisation
since every provider's scoring scheme is different.
"""

from __future__ import annotations

from typing import Any, Optional

import requests

from src.models.threat_intel import Verdict
from src.security.log_redaction import redact_secrets


class TIRequestError(Exception):
    """Raised for any non-2xx response other than 429 (handled separately
    by the caller for retry-with-backoff)."""

    def __init__(self, source: str, status_code: int, message: str) -> None:
        self.source = source
        self.status_code = status_code
        # `message` is the third-party provider's own response body (see
        # `_request` below) — redact defensively in case a provider ever
        # echoes a malformed API key back in an error response. This
        # message flows straight into TIClient's `logger.warning(...)`.
        super().__init__(f"{source}: HTTP {status_code} - {redact_secrets(message)}")


class TIRateLimited(Exception):
    """Raised specifically for HTTP 429, so the caller can back off and retry."""

    def __init__(self, source: str, retry_after: Optional[float]) -> None:
        self.source = source
        self.retry_after = retry_after
        super().__init__(f"{source}: rate limited (429)")


def _request(session: requests.Session, source: str, method: str, url: str, timeout: float, **kwargs) -> dict:
    resp = session.request(method, url, timeout=timeout, **kwargs)
    if resp.status_code == 429:
        retry_after_header = resp.headers.get("Retry-After")
        retry_after = float(retry_after_header) if retry_after_header else None
        raise TIRateLimited(source, retry_after)
    if not resp.ok:
        raise TIRequestError(source, resp.status_code, resp.text[:200])
    return resp.json()


class AbuseIPDBSource:
    """IP reputation only — AbuseIPDB doesn't index URLs or file hashes."""

    name = "abuseipdb"
    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str) -> None:
        self.api_key = api_key

    def query_ip(self, ip: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        raw = _request(
            session,
            self.name,
            "GET",
            f"{self.BASE_URL}/check",
            timeout,
            headers={"Key": self.api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
        )
        return raw

    def query_url(self, url: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        raise NotImplementedError("AbuseIPDB does not support URL lookups")

    def query_hash(self, file_hash: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        raise NotImplementedError("AbuseIPDB does not support hash lookups")

    @staticmethod
    def normalize(raw: dict[str, Any]) -> tuple[Verdict, float]:
        score = float((raw.get("data") or {}).get("abuseConfidenceScore", 0))
        if score >= 75:
            return Verdict.MALICIOUS, score
        if score >= 25:
            return Verdict.SUSPICIOUS, score
        return Verdict.BENIGN, score


class URLScanSource:
    """URL reputation via urlscan.io's search endpoint (queries prior scans,
    doesn't submit a new one — no waiting on a live scan to complete)."""

    name = "urlscan"
    BASE_URL = "https://urlscan.io/api/v1"

    def __init__(self, api_key: str) -> None:
        self.api_key = api_key

    def query_ip(self, ip: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        raise NotImplementedError("URLScan.io is queried by URL/domain, not raw IP, in this client")

    def query_url(self, url: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        headers = {"API-Key": self.api_key} if self.api_key else {}
        raw = _request(
            session,
            self.name,
            "GET",
            f"{self.BASE_URL}/search/",
            timeout,
            headers=headers,
            params={"q": f'page.url:"{url}"'},
        )
        return raw

    def query_hash(self, file_hash: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        raise NotImplementedError("URLScan.io does not support file hash lookups")

    @staticmethod
    def normalize(raw: dict[str, Any]) -> tuple[Verdict, float]:
        results = raw.get("results") or []
        if not results:
            return Verdict.UNKNOWN, 0.0
        verdicts = (results[0].get("verdicts") or {}).get("overall", {})
        malicious = bool(verdicts.get("malicious", False))
        score = float(verdicts.get("score", 0) or 0)
        if malicious:
            return Verdict.MALICIOUS, max(score, 75.0)
        if score > 0:
            return Verdict.SUSPICIOUS, score
        return Verdict.BENIGN, score


class OTXSource:
    """AlienVault OTX — supports IP, URL, and file hash indicators. Verdict
    is derived from how many community "pulses" (threat reports) reference
    the indicator."""

    name = "otx"
    BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, api_key: str) -> None:
        self.api_key = api_key

    def _headers(self) -> dict[str, str]:
        return {"X-OTX-API-KEY": self.api_key}

    def query_ip(self, ip: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        return _request(
            session, self.name, "GET", f"{self.BASE_URL}/IPv4/{ip}/general", timeout, headers=self._headers()
        )

    def query_url(self, url: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        # OTX indexes hostnames rather than full URLs for the "url" indicator type.
        from urllib.parse import urlparse

        hostname = urlparse(url).netloc or url
        return _request(
            session, self.name, "GET", f"{self.BASE_URL}/hostname/{hostname}/general", timeout, headers=self._headers()
        )

    def query_hash(self, file_hash: str, session: requests.Session, timeout: float) -> dict[str, Any]:
        return _request(
            session, self.name, "GET", f"{self.BASE_URL}/file/{file_hash}/general", timeout, headers=self._headers()
        )

    @staticmethod
    def normalize(raw: dict[str, Any]) -> tuple[Verdict, float]:
        pulse_count = int((raw.get("pulse_info") or {}).get("count", 0))
        if pulse_count == 0:
            return Verdict.UNKNOWN, 0.0
        # Heuristic: more independent pulses referencing an indicator -> higher
        # confidence it's genuinely malicious rather than an isolated report.
        score = min(100.0, 20.0 + pulse_count * 10.0)
        if pulse_count >= 3:
            return Verdict.MALICIOUS, score
        return Verdict.SUSPICIOUS, score
