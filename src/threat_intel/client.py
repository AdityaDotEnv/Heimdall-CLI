"""TIClient — orchestrates the threat intelligence enrichment layer.

Queries the configured sources for a given indicator, respecting cache and
per-source rate limits, and aggregates the results into a single
ThreatIntelResult. See DESIGN.md: this is the only intentional
outbound-to-third-party call the system makes, and TI_ENABLED=false
disables it entirely (enrich_* then return an UNKNOWN result with no
network calls made).
"""

from __future__ import annotations

import logging
from typing import Optional

import requests

from src.config.settings import Settings, get_settings
from src.models.threat_intel import IndicatorType, SourceResult, ThreatIntelResult, Verdict
from src.threat_intel.cache import TICache, cache_key, get_cache
from src.threat_intel.rate_limiter import RateLimiter
from src.threat_intel.sources import AbuseIPDBSource, OTXSource, TIRateLimited, TIRequestError, URLScanSource

logger = logging.getLogger(__name__)

# Which sources are queried for each indicator type. AbuseIPDB/URLScan are
# each single-purpose; OTX covers all three.
_SOURCES_FOR = {
    IndicatorType.IP: ("abuseipdb", "otx"),
    IndicatorType.URL: ("urlscan", "otx"),
    IndicatorType.HASH: ("otx",),
}


class TIClient:
    """Coordinates enrichment across AbuseIPDB, URLScan.io, and AlienVault OTX."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        cache: Optional[TICache] = None,
        session: Optional[requests.Session] = None,
        rate_limiters: Optional[dict[str, RateLimiter]] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.session = session or requests.Session()
        self.cache = cache or get_cache(
            self.settings.ti_cache_backend,
            sqlite_path=self.settings.ti_cache_sqlite_path,
            redis_url=self.settings.redis_url,
        )

        self._sources = {
            "abuseipdb": AbuseIPDBSource(self.settings.abuseipdb_api_key),
            "urlscan": URLScanSource(self.settings.urlscan_api_key),
            "otx": OTXSource(self.settings.otx_api_key),
        }
        self._rate_limiters = rate_limiters or {
            name: RateLimiter(max_calls=self.settings.ti_rate_limit_per_minute, period_seconds=60.0)
            for name in self._sources
        }

    def close(self) -> None:
        self.cache.close()
        self.session.close()

    # -- public API -----------------------------------------------------

    def enrich_ip(self, ip: str) -> ThreatIntelResult:
        return self._enrich(ip, IndicatorType.IP)

    def enrich_url(self, url: str) -> ThreatIntelResult:
        return self._enrich(url, IndicatorType.URL)

    def enrich_hash(self, file_hash: str) -> ThreatIntelResult:
        return self._enrich(file_hash, IndicatorType.HASH)

    # -- internals --------------------------------------------------------

    def _enrich(self, indicator: str, indicator_type: IndicatorType) -> ThreatIntelResult:
        if not self.settings.ti_enabled:
            return ThreatIntelResult(indicator=indicator, indicator_type=indicator_type, verdict=Verdict.UNKNOWN)

        source_names = _SOURCES_FOR[indicator_type]
        results: list[SourceResult] = []
        any_cache_hit = False

        for source_name in source_names:
            source = self._sources[source_name]
            method_name = f"query_{indicator_type.value}"
            method = getattr(source, method_name)

            key = cache_key(source_name, indicator_type.value, indicator)
            cached = self.cache.get(key)
            if cached is not None:
                results.append(SourceResult.model_validate(cached))
                any_cache_hit = True
                continue

            result = self._query_source(source, source_name, method, indicator)
            if result is not None:
                results.append(result)
                self.cache.set(key, result.model_dump(mode="json"), self.settings.ti_cache_ttl_seconds)

        return self._aggregate(indicator, indicator_type, results, cache_hit=any_cache_hit)

    def _query_source(self, source, source_name: str, method, indicator: str) -> Optional[SourceResult]:
        api_key = getattr(source, "api_key", "")
        if not api_key:
            logger.info("threat_intel: skipping %s (no API key configured)", source_name)
            return SourceResult(source=source_name, verdict=Verdict.UNKNOWN, error="no API key configured")

        rate_limiter = self._rate_limiters[source_name]
        max_retries = self.settings.ti_max_retries

        for attempt in range(max_retries + 1):
            rate_limiter.wait()
            try:
                raw = method(indicator, self.session, self.settings.ti_request_timeout)
                verdict, score = source.normalize(raw)
                return SourceResult(source=source_name, verdict=verdict, score=score, raw=raw)
            except NotImplementedError:
                return None
            except TIRateLimited as exc:
                if attempt >= max_retries:
                    logger.warning("threat_intel: %s rate-limited, giving up after %d retries", source_name, attempt)
                    return SourceResult(source=source_name, verdict=Verdict.UNKNOWN, error="rate limited")
                logger.info("threat_intel: %s rate-limited, backing off (attempt %d)", source_name, attempt + 1)
                rate_limiter.backoff_sleep(attempt, exc.retry_after)
            except TIRequestError as exc:
                logger.warning("threat_intel: %s query failed: %s", source_name, exc)
                return SourceResult(source=source_name, verdict=Verdict.UNKNOWN, error=str(exc))
            except requests.RequestException as exc:
                logger.warning("threat_intel: %s connection error: %s", source_name, exc)
                return SourceResult(source=source_name, verdict=Verdict.UNKNOWN, error=str(exc))
        return None

    @staticmethod
    def _aggregate(
        indicator: str, indicator_type: IndicatorType, sources: list[SourceResult], cache_hit: bool
    ) -> ThreatIntelResult:
        scored = [s for s in sources if s.score is not None and s.error is None]
        if not scored:
            verdict = Verdict.UNKNOWN
            score = 0.0
        else:
            # Worst-case (max) verdict across sources: any single provider
            # flagging an indicator as malicious should not be diluted by
            # others reporting "benign"/"unknown".
            score = max(s.score for s in scored)
            if any(s.verdict == Verdict.MALICIOUS for s in scored):
                verdict = Verdict.MALICIOUS
            elif any(s.verdict == Verdict.SUSPICIOUS for s in scored):
                verdict = Verdict.SUSPICIOUS
            elif any(s.verdict == Verdict.BENIGN for s in scored):
                verdict = Verdict.BENIGN
            else:
                verdict = Verdict.UNKNOWN

        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            verdict=verdict,
            score=score,
            sources=sources,
            cache_hit=cache_hit,
        )
