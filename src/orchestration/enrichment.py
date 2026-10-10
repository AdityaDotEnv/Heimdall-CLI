"""Threat-intelligence enrichment for the investigation pipeline (issue #105).

Indicators are pulled off the alert, looked up through `TIClient` -- which
already handles caching and per-source rate limiting -- and returned alongside
whatever went wrong. Problems are returned rather than raised: threat
intelligence is a third-party network dependency, and an unreachable provider
must never cost the analyst the detection, explanation and forensic work that
does not depend on it.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any

from src.models.alert import Alert

logger = logging.getLogger(__name__)

# Conservative patterns. Over-matching costs an API call and a rate-limit slot
# against a provider, so a miss is cheaper than a false hit.
URL_PATTERN = re.compile(r"\bhttps?://[^\s\"'<>\\]{4,2048}", re.IGNORECASE)
HASH_PATTERN = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

DEFAULT_MAX_INDICATORS = 10


def is_public_ip(value: str) -> bool:
    """True for a routable address worth asking a provider about.

    Private, loopback, link-local, multicast and reserved ranges are skipped:
    no external feed knows anything about 10.0.0.5, so querying wastes a
    rate-limit slot and leaks internal addressing to a third party.
    """
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _search_text(alert: Alert) -> str:
    """Free text on the alert that may carry indicators."""
    parts: list[str] = []
    if alert.raw_log:
        parts.append(alert.raw_log)
    if alert.full_log:
        # str() rather than a recursive walk: full_log shapes vary by decoder,
        # and the patterns below are anchored enough to work on a flat dump.
        parts.append(str(alert.full_log))
    if alert.rule_description:
        parts.append(alert.rule_description)
    return "\n".join(parts)


def extract_indicators(alert: Alert, max_indicators: int = DEFAULT_MAX_INDICATORS) -> list[tuple[str, str]]:
    """Indicators worth enriching, as ``(kind, value)`` pairs.

    Ordered by confidence: the alert's own structured IP fields first, then
    anything recovered from free text. Deduplicated, and capped so a single
    noisy log line cannot exhaust a provider's rate limit.
    """
    found: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(kind: str, value: str) -> None:
        value = value.strip().rstrip(".,;)\"'")
        if not value or value in seen:
            return
        seen.add(value)
        found.append((kind, value))

    for candidate in (alert.source_ip, alert.dest_ip):
        if candidate and is_public_ip(candidate):
            add("ip", candidate)

    text = _search_text(alert)
    if text:
        for url in URL_PATTERN.findall(text):
            add("url", url)
        for digest in HASH_PATTERN.findall(text):
            add("hash", digest)
        for ip in IPV4_PATTERN.findall(text):
            if is_public_ip(ip):
                add("ip", ip)

    return found[:max_indicators]


class EnrichmentAgent:
    """Looks up alert indicators against the configured TI providers.

    Responsibility: turn an alert into threat-intelligence context, and fail
    softly. `available` is False when no client is configured, which the node
    reports as an explicit skip rather than an error.
    """

    name = "enrichment"

    def __init__(
        self,
        ti_client: Any = None,
        max_indicators: int = DEFAULT_MAX_INDICATORS,
    ) -> None:
        self.ti_client = ti_client
        self.max_indicators = max_indicators

    @property
    def available(self) -> bool:
        return self.ti_client is not None

    def _lookup(self, kind: str, value: str) -> Any:
        if kind == "ip":
            return self.ti_client.enrich_ip(value)
        if kind == "url":
            return self.ti_client.enrich_url(value)
        if kind == "hash":
            return self.ti_client.enrich_hash(value)
        raise ValueError(f"unsupported indicator kind: {kind}")

    def run(self, alert: Alert) -> tuple[dict[str, Any], list[str]]:
        """Enrich an alert's indicators, returning ``(enrichment, problems)``.

        One provider failing never discards the indicators that succeeded, and
        nothing raised here reaches the graph.
        """
        indicators = extract_indicators(alert, self.max_indicators)
        if not indicators:
            return {}, []

        results: list[dict[str, Any]] = []
        problems: list[str] = []
        cache_hits = 0

        for kind, value in indicators:
            try:
                result = self._lookup(kind, value)
            except Exception as exc:
                # Includes TIRateLimited and TIRequestError. Recorded, never raised.
                problems.append(f"{kind} {value}: {type(exc).__name__}: {exc}")
                continue
            payload = result.model_dump(mode="json") if hasattr(result, "model_dump") else dict(result)
            if payload.get("cache_hit"):
                cache_hits += 1
            results.append(payload)

        if not results:
            return {}, problems

        malicious = [
            entry
            for entry in results
            if str(entry.get("verdict", "")).lower() in {"malicious", "suspicious"}
        ]
        enrichment: dict[str, Any] = {
            "indicators": results,
            "indicator_count": len(results),
            "indicators_requested": len(indicators),
            "cache_hits": cache_hits,
            "malicious_count": len(malicious),
            "max_score": max((float(entry.get("score", 0.0)) for entry in results), default=0.0),
            "flagged_indicators": [entry["indicator"] for entry in malicious],
        }
        if problems:
            enrichment["problems"] = problems
        return enrichment, problems
