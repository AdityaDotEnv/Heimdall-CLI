import json
from pathlib import Path

from src.models.alert import Alert
from src.reasoning.triage import AlertTriager

FIXTURE_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "datasets" / "triage_eval_100.json"

def test_triage_eval_fixture_has_enough_entries_and_valid_schema():
    assert FIXTURE_PATH.exists(), f"{FIXTURE_PATH} does not exist"
    
    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    assert "alerts" in data
    entries = data["alerts"]
    assert len(entries) >= 100, f"Expected >= 100 entries, got {len(entries)}"
    
    # Check schema validity for each alert
    for entry in entries:
        assert "alert" in entry
        assert "ground_truth_verdict" in entry
        
        alert_data = dict(entry["alert"])
        # Ensure Alert model can parse it (Alert._severity_from_str handles string to enum if needed)
        from scripts.eval_triage import _parse_alert
        alert = _parse_alert(alert_data)
        assert isinstance(alert, Alert)
        
        assert entry["ground_truth_verdict"] in ("escalate", "monitor", "benign", "insufficient_data")

def test_triage_eval_fixture_class_balance():
    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    entries = data["alerts"]
    counts = {"escalate": 0, "benign": 0, "monitor": 0, "insufficient_data": 0}
    for e in entries:
        counts[e["ground_truth_verdict"]] += 1
        
    assert counts["escalate"] >= 30
    assert counts["benign"] >= 30
    assert counts["monitor"] >= 20
    assert counts["insufficient_data"] >= 20
