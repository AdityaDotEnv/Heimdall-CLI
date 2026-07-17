# ingest_alerts.py — run this whenever you want to pull + persist new alerts
from src.config.settings import get_settings
from src.wazuh.client import AlertFileReader
from src.wazuh.storage import AlertStore

settings = get_settings()

reader = AlertFileReader(settings.wazuh_alerts_json_path)
store = AlertStore(dsn=settings.postgres_dsn)

alerts = reader.read_new_alerts()
inserted = store.save_all(alerts)
print(f"Read {len(alerts)} alerts from file, inserted {inserted} new ones into Postgres")