from datetime import datetime, timezone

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
