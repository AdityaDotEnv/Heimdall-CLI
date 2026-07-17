# test_live_wazuh.py
from src.config.settings import get_settings
from src.wazuh.client import AlertFileReader

settings = get_settings()
reader = AlertFileReader(settings.wazuh_alerts_json_path)

alerts = reader.read_new_alerts()
print(f"{len(alerts)} alerts")
for a in alerts[:3]:
    print(a.model_dump_json(indent=2))