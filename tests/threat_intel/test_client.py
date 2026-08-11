import pytest
import responses

from src.config.settings import Settings
from src.models.threat_intel import IndicatorType, Verdict
from src.threat_intel.cache import SqliteTICache
from src.threat_intel.client import TIClient
from src.threat_intel.rate_limiter import RateLimiter


def make_settings(**overrides) -> Settings:
    defaults = dict(
        WAZUH_API_URL="https://wazuh.test:55000",
        WAZUH_API_USER="u",
        WAZUH_API_PASSWORD="p",
        POSTGRES_DSN="sqlite:///:memory:",
        TI_ENABLED=True,
        ABUSEIPDB_API_KEY="fake-abuseipdb-key",
        URLSCAN_API_KEY="fake-urlscan-key",
        OTX_API_KEY="fake-otx-key",
        TI_CACHE_BACKEND="sqlite",
        TI_RATE_LIMIT_PER_MINUTE=1000,
        TI_MAX_RETRIES=2,
        TI_REQUEST_TIMEOUT=5.0,
    )
    defaults.update(overrides)
    return Settings(**defaults)


def make_client(tmp_path, **setting_overrides) -> TIClient:
    settings = make_settings(**setting_overrides)
    cache = SqliteTICache(str(tmp_path / "ti.db"))
    # generous limiter in tests unless a test overrides it explicitly
    limiters = {name: RateLimiter(max_calls=1000, period_seconds=60.0) for name in ("abuseipdb", "urlscan", "otx")}
    return TIClient(settings=settings, cache=cache, rate_limiters=limiters)


def _mock_abuseipdb(score=90):
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"data": {"abuseConfidenceScore": score}},
        status=200,
    )


def _mock_otx_ip(count=5):
    responses.add(
        responses.GET,
        "https://otx.alienvault.com/api/v1/indicators/IPv4/1.2.3.4/general",
        json={"pulse_info": {"count": count}},
        status=200,
    )


@responses.activate
def test_enrich_ip_aggregates_multiple_sources(tmp_path):
    _mock_abuseipdb(score=90)
    _mock_otx_ip(count=5)
    client = make_client(tmp_path)

    result = client.enrich_ip("1.2.3.4")

    assert result.indicator == "1.2.3.4"
    assert result.indicator_type == IndicatorType.IP
    assert result.verdict == Verdict.MALICIOUS
    assert result.score == 90.0
    assert {s.source for s in result.sources} == {"abuseipdb", "otx"}
    assert result.cache_hit is False


@responses.activate
def test_enrich_ip_caches_second_call(tmp_path):
    _mock_abuseipdb(score=90)
    _mock_otx_ip(count=5)
    client = make_client(tmp_path)

    client.enrich_ip("1.2.3.4")
    # only one mock registered per URL; a second HTTP call would raise
    # responses.ConnectionError, so this proves the cache was used.
    result = client.enrich_ip("1.2.3.4")

    assert result.cache_hit is True
    assert result.verdict == Verdict.MALICIOUS


@responses.activate
def test_enrich_url_queries_urlscan_and_otx(tmp_path):
    responses.add(
        responses.GET,
        "https://urlscan.io/api/v1/search/",
        json={"results": [{"verdicts": {"overall": {"malicious": False, "score": 0}}}]},
        status=200,
    )
    responses.add(
        responses.GET,
        "https://otx.alienvault.com/api/v1/indicators/hostname/evil.example/general",
        json={"pulse_info": {"count": 0}},
        status=200,
    )
    client = make_client(tmp_path)

    result = client.enrich_url("http://evil.example/path")

    assert result.indicator_type == IndicatorType.URL
    assert {s.source for s in result.sources} == {"urlscan", "otx"}


@responses.activate
def test_enrich_hash_only_queries_otx(tmp_path):
    responses.add(
        responses.GET,
        "https://otx.alienvault.com/api/v1/indicators/file/deadbeef/general",
        json={"pulse_info": {"count": 2}},
        status=200,
    )
    client = make_client(tmp_path)

    result = client.enrich_hash("deadbeef")

    assert result.indicator_type == IndicatorType.HASH
    assert [s.source for s in result.sources] == ["otx"]
    assert result.verdict == Verdict.SUSPICIOUS


def test_enrich_returns_unknown_without_network_when_disabled(tmp_path):
    client = make_client(tmp_path, TI_ENABLED=False)
    result = client.enrich_ip("1.2.3.4")
    assert result.verdict == Verdict.UNKNOWN
    assert result.sources == []


def test_enrich_skips_source_missing_api_key(tmp_path):
    client = make_client(tmp_path, OTX_API_KEY="")
    with responses.RequestsMock() as rsps:
        _mock_abuseipdb_on(rsps, score=10)
        result = client.enrich_ip("1.2.3.4")

    otx_result = next(s for s in result.sources if s.source == "otx")
    assert otx_result.verdict == Verdict.UNKNOWN
    assert otx_result.error == "no API key configured"


def _mock_abuseipdb_on(rsps, score=90):
    rsps.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"data": {"abuseConfidenceScore": score}},
        status=200,
    )


@responses.activate
def test_enrich_ip_handles_4xx_from_one_source_gracefully(tmp_path):
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"errors": [{"detail": "bad key"}]},
        status=401,
    )
    _mock_otx_ip(count=0)
    client = make_client(tmp_path)

    result = client.enrich_ip("1.2.3.4")

    abuseipdb_result = next(s for s in result.sources if s.source == "abuseipdb")
    assert abuseipdb_result.verdict == Verdict.UNKNOWN
    assert abuseipdb_result.error is not None
    # overall result still returned rather than raising
    assert result.verdict == Verdict.UNKNOWN


@responses.activate
def test_enrich_ip_retries_on_429_then_succeeds(tmp_path):
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"errors": [{"detail": "rate limited"}]},
        status=429,
        headers={"Retry-After": "0"},
    )
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"data": {"abuseConfidenceScore": 50}},
        status=200,
    )
    _mock_otx_ip(count=0)
    client = make_client(tmp_path)

    result = client.enrich_ip("1.2.3.4")

    abuseipdb_result = next(s for s in result.sources if s.source == "abuseipdb")
    assert abuseipdb_result.verdict == Verdict.SUSPICIOUS
    assert abuseipdb_result.score == 50.0


@responses.activate
def test_enrich_ip_gives_up_after_max_retries_on_persistent_429(tmp_path):
    for _ in range(5):
        responses.add(
            responses.GET,
            "https://api.abuseipdb.com/api/v2/check",
            json={"errors": [{"detail": "rate limited"}]},
            status=429,
            headers={"Retry-After": "0"},
        )
    _mock_otx_ip(count=0)
    client = make_client(tmp_path, TI_MAX_RETRIES=1)

    result = client.enrich_ip("1.2.3.4")

    abuseipdb_result = next(s for s in result.sources if s.source == "abuseipdb")
    assert abuseipdb_result.verdict == Verdict.UNKNOWN
    assert abuseipdb_result.error == "rate limited"
