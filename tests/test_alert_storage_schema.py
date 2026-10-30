"""Relational alert storage and migration off the JSON payload blob.

The alerts table is the evidence a reviewer inspects, so these tests care
about two things: that every normalised field is a real, queryable column,
and that upgrading an existing database loses nothing.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import inspect

from src.models import Alert, Severity
from src.wazuh.storage import AlertRecord, AlertStore

UTC = timezone.utc


def make_alert(alert_id: str = "a1", **overrides) -> Alert:
    base = dict(
        id=alert_id,
        ts=datetime(2026, 3, 14, 9, 0, tzinfo=UTC),
        severity=Severity.HIGH,
        severity_raw=10,
        rule_id="5712",
        rule_description="sshd: brute force",
        agent_id="001",
        agent_name="web-01",
        source_ip="45.33.32.156",
        dest_ip="10.0.0.5",
        user="root",
        decoder="sshd",
        location="/var/log/auth.log",
        mitre_tactics=["TA0006"],
        mitre_techniques=["T1110.001"],
        raw_log="Accepted password for root",
        full_log={"rule": {"id": "5712"}, "agent": {"name": "web-01"}},
        source="wazuh",
    )
    base.update(overrides)
    return Alert(**base)


@pytest.fixture
def store(tmp_path):
    return AlertStore(dsn=f"sqlite:///{tmp_path / 'alerts.db'}")


# --------------------------------------------------------------------------- #
# Schema shape                                                                 #
# --------------------------------------------------------------------------- #


class TestRelationalSchema:
    def test_every_normalised_field_is_its_own_column(self, store):
        columns = {c["name"] for c in inspect(store.engine).get_columns("alerts")}
        assert {
            "id", "ts", "ingested_at", "severity", "severity_raw", "source",
            "rule_id", "rule_description", "agent_id", "agent_name",
            "source_ip", "dest_ip", "username", "decoder", "location",
            "mitre_tactics", "mitre_techniques", "raw_log", "raw_event",
        } <= columns

    def test_a_fresh_database_has_no_payload_blob(self, store):
        columns = {c["name"] for c in inspect(store.engine).get_columns("alerts")}
        assert "payload" not in columns

    def test_the_queryable_fields_are_indexed(self, store):
        """These exist to be filtered on; an unindexed column is a full scan."""
        indexed = {
            col
            for index in inspect(store.engine).get_indexes("alerts")
            for col in index["column_names"]
        }
        assert {"source_ip", "username", "agent_name", "severity", "ts"} <= indexed

    def test_fields_are_readable_with_plain_sql(self, store, tmp_path):
        """The point of the change: no JSON extraction to inspect the table."""
        store.save_all([make_alert()])
        con = sqlite3.connect(tmp_path / "alerts.db")
        row = con.execute(
            "SELECT source_ip, username, rule_id FROM alerts WHERE id='a1'"
        ).fetchone()
        assert row == ("45.33.32.156", "root", "5712")


# --------------------------------------------------------------------------- #
# Round trip                                                                   #
# --------------------------------------------------------------------------- #


class TestRoundTrip:
    def test_an_alert_survives_a_save_and_load_unchanged(self, store):
        original = make_alert()
        store.save_all([original])
        loaded = store.recent(limit=1)[0]
        assert loaded.model_dump(mode="json") == original.model_dump(mode="json")

    def test_the_raw_source_event_is_preserved_for_provenance(self, store):
        store.save_all([make_alert()])
        assert store.get("a1").to_alert().full_log == {
            "rule": {"id": "5712"},
            "agent": {"name": "web-01"},
        }

    def test_mitre_lists_survive_the_delimited_column(self, store):
        store.save_all([make_alert(mitre_tactics=["TA0006", "TA0008"])])
        assert store.recent(limit=1)[0].mitre_tactics == ["TA0006", "TA0008"]

    def test_absent_optional_fields_stay_absent(self, store):
        store.save_all([
            Alert(id="bare", ts=datetime.now(UTC), severity=Severity.LOW, source="wazuh")
        ])
        loaded = store.recent(limit=1)[0]
        assert loaded.source_ip is None
        assert loaded.mitre_tactics == []

    def test_the_payload_property_still_serves_existing_callers(self, store):
        """Six call sites read `.payload`; it is now derived from columns."""
        store.save_all([make_alert()])
        payload = store.get("a1").payload
        assert payload["source_ip"] == "45.33.32.156"
        assert payload["user"] == "root"
        assert Alert.model_validate(payload).id == "a1"


# --------------------------------------------------------------------------- #
# Querying                                                                     #
# --------------------------------------------------------------------------- #


class TestFindRelated:
    def _spread(self, store, count=12):
        """Alerts far enough apart to exercise the recency window."""
        base = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)
        store.save_all([
            make_alert(f"noise-{i}", ts=base + timedelta(minutes=i),
                       source_ip="1.1.1.1", user="nobody", agent_name="other")
            for i in range(count)
        ])
        store.save_all([
            make_alert("old-match", ts=base - timedelta(days=1), source_ip="45.33.32.156")
        ])

    def test_it_matches_on_source_ip(self, store):
        store.save_all([make_alert("a1"), make_alert("a2", source_ip="9.9.9.9")])
        found = store.find_related(source_ip="45.33.32.156")
        assert [a.id for a in found] == ["a1"]

    def test_it_matches_on_user_or_host_too(self, store):
        store.save_all([make_alert("a1")])
        assert store.find_related(user="root")
        assert store.find_related(host="web-01")
        assert store.find_related(host="001")

    def test_an_older_match_is_not_lost_behind_recent_noise(self, store):
        """The Python-side scan missed matches once the window filled up."""
        self._spread(store)
        found = store.find_related(source_ip="45.33.32.156", scan_limit=5)
        assert "old-match" in [a.id for a in found]

    def test_the_excluded_alert_is_not_returned(self, store):
        store.save_all([make_alert("a1"), make_alert("a2")])
        found = store.find_related(source_ip="45.33.32.156", exclude_alert_id="a1")
        assert [a.id for a in found] == ["a2"]

    def test_before_bounds_the_search(self, store):
        store.save_all([make_alert("a1")])
        cutoff = datetime(2026, 3, 14, 8, 0, tzinfo=UTC)
        assert store.find_related(source_ip="45.33.32.156", before=cutoff) == []

    def test_no_keys_matches_nothing(self, store):
        store.save_all([make_alert()])
        assert store.find_related() == []


# --------------------------------------------------------------------------- #
# Migration                                                                    #
# --------------------------------------------------------------------------- #


class TestMigrationFromPayloadBlob:
    """Upgrading an existing database must not lose a field."""

    def _legacy_db(self, path, alerts):
        """Write a database in the old five-column + payload shape."""
        con = sqlite3.connect(path)
        con.execute(
            "CREATE TABLE alerts (id VARCHAR NOT NULL, ts DATETIME NOT NULL, "
            "ingested_at DATETIME NOT NULL, severity VARCHAR NOT NULL, "
            "source VARCHAR NOT NULL, payload JSON NOT NULL, PRIMARY KEY (id))"
        )
        for alert in alerts:
            con.execute(
                "INSERT INTO alerts VALUES (?,?,?,?,?,?)",
                (
                    alert.id,
                    alert.ts.isoformat(),
                    alert.ingested_at.isoformat(),
                    alert.severity.value,
                    alert.source,
                    json.dumps(alert.model_dump(mode="json")),
                ),
            )
        con.commit()
        con.close()

    def test_existing_rows_are_migrated_not_dropped(self, tmp_path):
        path = tmp_path / "legacy.db"
        self._legacy_db(path, [make_alert("a1"), make_alert("a2", source_ip="9.9.9.9")])

        store = AlertStore(dsn=f"sqlite:///{path}")

        assert store.count() == 2

    def test_every_field_survives_the_migration(self, tmp_path):
        path = tmp_path / "legacy.db"
        original = make_alert()
        self._legacy_db(path, [original])

        store = AlertStore(dsn=f"sqlite:///{path}")
        migrated = store.get("a1").to_alert()

        assert migrated.model_dump(mode="json") == original.model_dump(mode="json")

    def test_the_blob_is_gone_afterwards(self, tmp_path):
        path = tmp_path / "legacy.db"
        self._legacy_db(path, [make_alert()])

        store = AlertStore(dsn=f"sqlite:///{path}")

        columns = {c["name"] for c in inspect(store.engine).get_columns("alerts")}
        assert "payload" not in columns

    def test_migrated_rows_are_queryable_by_column(self, tmp_path):
        path = tmp_path / "legacy.db"
        self._legacy_db(path, [make_alert()])

        store = AlertStore(dsn=f"sqlite:///{path}")

        assert [a.id for a in store.find_related(source_ip="45.33.32.156")] == ["a1"]

    def test_migration_is_idempotent(self, tmp_path):
        """Opening the store twice must not re-run or corrupt anything."""
        path = tmp_path / "legacy.db"
        self._legacy_db(path, [make_alert()])

        AlertStore(dsn=f"sqlite:///{path}")
        store = AlertStore(dsn=f"sqlite:///{path}")

        assert store.count() == 1
        assert store.get("a1").to_alert().source_ip == "45.33.32.156"

    def test_an_unreadable_payload_does_not_abort_the_migration(self, tmp_path):
        """One bad row must not cost the operator the rest of the table."""
        path = tmp_path / "legacy.db"
        self._legacy_db(path, [make_alert("good")])
        con = sqlite3.connect(path)
        con.execute(
            "INSERT INTO alerts VALUES (?,?,?,?,?,?)",
            ("bad", "2026-03-14T09:00:00+00:00", "2026-03-14T09:00:00+00:00",
             "low", "wazuh", "{not json"),
        )
        con.commit()
        con.close()

        store = AlertStore(dsn=f"sqlite:///{path}")

        assert store.count() == 2
        assert store.get("good").to_alert().source_ip == "45.33.32.156"

    def test_a_fresh_database_needs_no_migration(self, tmp_path):
        store = AlertStore(dsn=f"sqlite:///{tmp_path / 'new.db'}")
        store.save_all([make_alert()])
        assert store.count() == 1


class TestTimestampHandling:
    """SQLite has no timezone type; the store must not lose the offset.

    Reading from the old JSON blob hid this, because the ISO string carried
    its own offset. Reading from a DateTime column does not, and a naive
    timestamp compared as UTC is silently hours wrong -- which would corrupt
    the MTTD/MTTR measurements built on these values.
    """

    def test_a_utc_timestamp_round_trips_aware(self, store):
        store.save_all([make_alert()])
        loaded = store.recent(limit=1)[0]
        assert loaded.ts.tzinfo is not None
        assert loaded.ts == datetime(2026, 3, 14, 9, 0, tzinfo=UTC)

    def test_a_non_utc_timestamp_is_normalised_not_truncated(self, store):
        """+05:30 wall time must not come back as if it were UTC."""
        ist = timezone(timedelta(hours=5, minutes=30))
        store.save_all([make_alert(ts=datetime(2026, 3, 14, 14, 30, tzinfo=ist))])

        loaded = store.recent(limit=1)[0]

        assert loaded.ts == datetime(2026, 3, 14, 9, 0, tzinfo=UTC)

    def test_timestamps_from_different_zones_order_correctly(self, store):
        ist = timezone(timedelta(hours=5, minutes=30))
        # 09:00Z is the later instant, despite the smaller wall-clock number.
        store.save_all([
            make_alert("earlier", ts=datetime(2026, 3, 14, 14, 0, tzinfo=ist)),   # 08:30Z
            make_alert("later", ts=datetime(2026, 3, 14, 9, 0, tzinfo=UTC)),      # 09:00Z
        ])
        assert [a.id for a in store.recent(limit=2)] == ["later", "earlier"]
