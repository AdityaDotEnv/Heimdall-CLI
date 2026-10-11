import pytest

# freezegun is declared in requirements.txt but may be absent in stripped
# environments.  importorskip gives a clear SKIP reason rather than a
# collection-killing ImportError that prevents every other test in the suite
# from running.  When freezegun is installed all tests in this file run normally.
freezegun = pytest.importorskip("freezegun", reason="freezegun not installed (pip install freezegun)")


from src.threat_intel.cache import RedisTICache, SqliteTICache, cache_key, get_cache


def test_cache_key_format():
    assert cache_key("abuseipdb", "ip", "1.2.3.4") == "abuseipdb:ip:1.2.3.4"


def test_sqlite_cache_set_and_get(tmp_path):
    cache = SqliteTICache(str(tmp_path / "ti.db"))
    cache.set("k1", {"verdict": "malicious"}, ttl_seconds=60)
    assert cache.get("k1") == {"verdict": "malicious"}
    cache.close()


def test_sqlite_cache_miss_returns_none(tmp_path):
    cache = SqliteTICache(str(tmp_path / "ti.db"))
    assert cache.get("does-not-exist") is None


def test_sqlite_cache_expires_after_ttl(tmp_path):
    with freezegun.freeze_time("2026-01-01 00:00:00") as frozen:
        cache = SqliteTICache(str(tmp_path / "ti.db"))
        cache.set("k1", {"verdict": "benign"}, ttl_seconds=10)
        assert cache.get("k1") == {"verdict": "benign"}

        frozen.tick(delta=11)
        assert cache.get("k1") is None


def test_sqlite_cache_overwrites_existing_key(tmp_path):
    cache = SqliteTICache(str(tmp_path / "ti.db"))
    cache.set("k1", {"verdict": "benign"}, ttl_seconds=60)
    cache.set("k1", {"verdict": "malicious"}, ttl_seconds=60)
    assert cache.get("k1") == {"verdict": "malicious"}


def test_get_cache_factory_sqlite(tmp_path):
    cache = get_cache("sqlite", sqlite_path=str(tmp_path / "ti.db"))
    assert isinstance(cache, SqliteTICache)


def test_get_cache_factory_unknown_backend_raises():
    with pytest.raises(ValueError):
        get_cache("memcached")


def test_redis_cache_requires_redis_package(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "redis":
            raise ImportError("no redis installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="requires the 'redis' package"):
        RedisTICache("redis://localhost:6379/0")
