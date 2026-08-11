import pytest
import requests
import responses

from src.models.threat_intel import Verdict
from src.threat_intel.sources import (
    AbuseIPDBSource,
    OTXSource,
    TIRateLimited,
    TIRequestError,
    URLScanSource,
)


@pytest.fixture
def session():
    return requests.Session()


# -- AbuseIPDB -----------------------------------------------------------


@responses.activate
def test_abuseipdb_query_ip_returns_raw(session):
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"data": {"ipAddress": "1.2.3.4", "abuseConfidenceScore": 90}},
        status=200,
    )
    source = AbuseIPDBSource(api_key="fake-key")
    raw = source.query_ip("1.2.3.4", session, timeout=5.0)
    assert raw["data"]["abuseConfidenceScore"] == 90


def test_abuseipdb_normalize_thresholds():
    assert AbuseIPDBSource.normalize({"data": {"abuseConfidenceScore": 90}}) == (Verdict.MALICIOUS, 90.0)
    assert AbuseIPDBSource.normalize({"data": {"abuseConfidenceScore": 40}}) == (Verdict.SUSPICIOUS, 40.0)
    assert AbuseIPDBSource.normalize({"data": {"abuseConfidenceScore": 0}}) == (Verdict.BENIGN, 0.0)


def test_abuseipdb_does_not_support_url_or_hash(session):
    source = AbuseIPDBSource(api_key="fake-key")
    with pytest.raises(NotImplementedError):
        source.query_url("http://evil.example", session, timeout=5.0)
    with pytest.raises(NotImplementedError):
        source.query_hash("deadbeef", session, timeout=5.0)


@responses.activate
def test_abuseipdb_raises_on_4xx(session):
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"errors": [{"detail": "bad key"}]},
        status=401,
    )
    source = AbuseIPDBSource(api_key="bad-key")
    with pytest.raises(TIRequestError):
        source.query_ip("1.2.3.4", session, timeout=5.0)


@responses.activate
def test_abuseipdb_raises_rate_limited_with_retry_after(session):
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"errors": [{"detail": "rate limited"}]},
        status=429,
        headers={"Retry-After": "12"},
    )
    source = AbuseIPDBSource(api_key="fake-key")
    with pytest.raises(TIRateLimited) as exc_info:
        source.query_ip("1.2.3.4", session, timeout=5.0)
    assert exc_info.value.retry_after == 12.0


# -- URLScan ---------------------------------------------------------------


@responses.activate
def test_urlscan_query_url_returns_raw(session):
    responses.add(
        responses.GET,
        "https://urlscan.io/api/v1/search/",
        json={"results": [{"verdicts": {"overall": {"malicious": True, "score": 80}}}]},
        status=200,
    )
    source = URLScanSource(api_key="fake-key")
    raw = source.query_url("http://evil.example/path", session, timeout=5.0)
    assert raw["results"][0]["verdicts"]["overall"]["malicious"] is True


def test_urlscan_normalize_no_results_is_unknown():
    assert URLScanSource.normalize({"results": []}) == (Verdict.UNKNOWN, 0.0)


def test_urlscan_normalize_malicious():
    raw = {"results": [{"verdicts": {"overall": {"malicious": True, "score": 60}}}]}
    verdict, score = URLScanSource.normalize(raw)
    assert verdict == Verdict.MALICIOUS
    assert score >= 60


def test_urlscan_does_not_support_ip_or_hash(session):
    source = URLScanSource(api_key="fake-key")
    with pytest.raises(NotImplementedError):
        source.query_ip("1.2.3.4", session, timeout=5.0)
    with pytest.raises(NotImplementedError):
        source.query_hash("deadbeef", session, timeout=5.0)


# -- OTX ---------------------------------------------------------------------


@responses.activate
def test_otx_query_ip(session):
    responses.add(
        responses.GET,
        "https://otx.alienvault.com/api/v1/indicators/IPv4/1.2.3.4/general",
        json={"pulse_info": {"count": 5}},
        status=200,
    )
    source = OTXSource(api_key="fake-key")
    raw = source.query_ip("1.2.3.4", session, timeout=5.0)
    assert raw["pulse_info"]["count"] == 5


@responses.activate
def test_otx_query_url_uses_hostname(session):
    responses.add(
        responses.GET,
        "https://otx.alienvault.com/api/v1/indicators/hostname/evil.example/general",
        json={"pulse_info": {"count": 1}},
        status=200,
    )
    source = OTXSource(api_key="fake-key")
    raw = source.query_url("http://evil.example/some/path", session, timeout=5.0)
    assert raw["pulse_info"]["count"] == 1


@responses.activate
def test_otx_query_hash(session):
    responses.add(
        responses.GET,
        "https://otx.alienvault.com/api/v1/indicators/file/deadbeef/general",
        json={"pulse_info": {"count": 0}},
        status=200,
    )
    source = OTXSource(api_key="fake-key")
    raw = source.query_hash("deadbeef", session, timeout=5.0)
    assert raw["pulse_info"]["count"] == 0


def test_otx_normalize_thresholds():
    assert OTXSource.normalize({"pulse_info": {"count": 0}}) == (Verdict.UNKNOWN, 0.0)
    assert OTXSource.normalize({"pulse_info": {"count": 1}})[0] == Verdict.SUSPICIOUS
    assert OTXSource.normalize({"pulse_info": {"count": 5}})[0] == Verdict.MALICIOUS
