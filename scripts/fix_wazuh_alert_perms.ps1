# Wazuh's alerts.json rotates periodically and the new file doesn't inherit
# the loosened permissions needed for Windows-side cross-boundary reads.
# Run this after (re)starting the Wazuh manager, or on a schedule.

wsl -d Ubuntu -- sudo chmod o+rx /var/ossec
wsl -d Ubuntu -- sudo chmod o+rx /var/ossec/logs
wsl -d Ubuntu -- sudo chmod o+rx /var/ossec/logs/alerts
wsl -d Ubuntu -- sudo chmod o+r /var/ossec/logs/alerts/alerts.json

Write-Host "Wazuh alert file permissions refreshed."