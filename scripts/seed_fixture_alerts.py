#!/usr/bin/env python3
"""
seed_fixture_alerts.py
----------------------
Loads alerts from fixtures/datasets/triage_eval_100.json into the local
SQLite AlertStore so that `investigate <id>` works in Heimdall-CLI.

Usage (from repo root, venv activated):
    python scripts/seed_fixture_alerts.py
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# Make sure repo root is on sys.path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.models.alert import Alert, Severity
from src.wazuh.storage import AlertStore

FIXTURE = ROOT / "fixtures" / "datasets" / "triage_eval_100.json"
DB_PATH = ROOT / "alerts.db"


def severity_from_str(s: str) -> Severity:
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "informational": Severity.INFO,
        "info": Severity.INFO,
    }
    return mapping.get((s or "low").lower(), Severity.LOW)


def load_fixture_alerts() -> list[Alert]:
    with open(FIXTURE) as f:
        data = json.load(f)

    raw_alerts = data["alerts"] if isinstance(data, dict) else data
    alerts: list[Alert] = []

    for item in raw_alerts:
        a = item.get("alert", item)

        ts_raw = a.get("ts") or a.get("timestamp") or a.get("@timestamp")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")) if ts_raw else datetime.now(timezone.utc)
        except Exception:
            ts = datetime.now(timezone.utc)

        alert = Alert(
            id=a["id"],
            ts=ts,
            severity=severity_from_str(a.get("severity", "low")),
            severity_raw=None,
            rule_id=a.get("rule_id"),
            rule_description=a.get("rule_description"),
            agent_id=a.get("agent_id"),
            agent_name=a.get("agent_name") or a.get("agent_id"),
            source_ip=a.get("source_ip"),
            dest_ip=a.get("dest_ip"),
            user=a.get("user"),
            mitre_tactics=a.get("mitre_tactics") or [],
            mitre_techniques=a.get("mitre_techniques") or [],
            raw_log=a.get("raw_log") or a.get("full_log"),
            source="fixture",
        )
        alerts.append(alert)

    return alerts


def main():
    print(f"Loading fixture:  {FIXTURE}")
    alerts = load_fixture_alerts()
    print(f"Found {len(alerts)} alerts in fixture.")

    store = AlertStore(dsn=f"sqlite:///{DB_PATH}")
    inserted = store.save_all(alerts)
    total = store.count()

    print(f"Inserted {inserted} new alerts  (skipped {len(alerts) - inserted} duplicates).")
    print(f"AlertStore now contains {total} total alerts.")
    print()
    print("Sample IDs you can investigate:")
    for a in alerts[:10]:
        print(f"  heimdall> investigate {a.id}   [{a.severity.value}] {a.rule_description}")


if __name__ == "__main__":
    main()
