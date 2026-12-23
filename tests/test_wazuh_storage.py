from datetime import datetime, timezone

import pytest

from src.models import Alert, Severity
from src.wazuh.storage import AlertStore


def make_alert(alert_id: str) -> Alert:
    return Alert(
        id=alert_id,
        ts=datetime.now(timezone.utc),
        severity=Severity.MEDIUM,
        raw_log="test log line",
    )


def test_save_all_inserts_new_alerts(tmp_path):
    db_path = tmp_path / "test.db"
    store = AlertStore(dsn=f"sqlite:///{db_path}")

    alerts = [make_alert(f"a-{i}") for i in range(10)]
    inserted = store.save_all(alerts)

    assert inserted == 10
    assert store.count() == 10


def test_save_all_dedupes_by_id(tmp_path):
    db_path = tmp_path / "test.db"
    store = AlertStore(dsn=f"sqlite:///{db_path}")

    alerts = [make_alert("dup-1"), make_alert("dup-1"), make_alert("unique-1")]
    inserted = store.save_all(alerts)

    # First "dup-1" wins; second is skipped in the same batch by ID-exists check.
    assert store.count() == 2

    # Re-saving the same alerts again should insert nothing new.
    inserted_again = store.save_all(alerts)
    assert inserted_again == 0
    assert store.count() == 2


def test_save_all_records_ingested_at(tmp_path):
    db_path = tmp_path / "test.db"
    store = AlertStore(dsn=f"sqlite:///{db_path}")

    store.save_all([make_alert("with-ts")])
    record = store.get("with-ts")

    assert record is not None
    assert record.ingested_at is not None


# ── Driver import order ─────────────────────────────────────────────────────


def test_postgres_driver_is_loaded_when_storage_is_imported():
    """Guards an import-order crash, not a feature.

    ``psycopg2-binary`` vendors its own OpenSSL and TensorFlow statically links
    a conflicting one; whichever loads first wins the symbols and the loser
    segfaults the interpreter with no traceback. The inference service loads
    its Keras model lazily at startup, so with the driver left to SQLAlchemy's
    first connect, the first dashboard query against Postgres killed the whole
    process. Importing storage must be enough to settle the order.
    """
    import sys

    import src.wazuh.storage  # noqa: F401  (the import under test)

    psycopg2 = pytest.importorskip("psycopg2", reason="SQLite-only install")
    assert "psycopg2" in sys.modules
    assert psycopg2 is sys.modules["psycopg2"]


def test_storage_imports_without_the_postgres_driver(monkeypatch):
    """A SQLite-only install has no psycopg2, and must still import."""
    import builtins
    import importlib
    import sys

    real_import = builtins.__import__

    def refuse_psycopg2(name, *args, **kwargs):
        if name == "psycopg2":
            raise ImportError("no psycopg2 in this environment")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse_psycopg2)
    monkeypatch.delitem(sys.modules, "psycopg2", raising=False)
    monkeypatch.delitem(sys.modules, "src.wazuh.storage", raising=False)

    module = importlib.import_module("src.wazuh.storage")
    assert module.AlertStore is not None
