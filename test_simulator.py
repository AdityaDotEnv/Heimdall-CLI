import sys
from pathlib import Path
sys.path.append('.')
from scripts.alert_simulator import generate_alert
from src.wazuh.client import WazuhAPIClient
alert = generate_alert("brute-force", "critical")
parsed = WazuhAPIClient._to_alert(alert)
print("Parsed correctly:", parsed.id)
