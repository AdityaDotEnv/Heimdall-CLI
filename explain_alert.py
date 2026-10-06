import sys
import json
from src.detection.lstm_detector import LSTMDetector
from src.models.alert import Alert

def main(alert_id: str):
    print(f"Searching for target alert {alert_id} in /tmp/demo_alerts.json...")
    
    with open("/tmp/demo_alerts.json") as f:
        raw_events = [json.loads(line) for line in f]
        
    target_idx = None
    for i, event in enumerate(raw_events):
        if event.get("id") == alert_id:
            target_idx = i
            break
            
    if target_idx is None:
        print(f"Error: Alert {alert_id} not found.")
        sys.exit(1)
        
    target_event = raw_events[target_idx]
    src_ip = target_event.get("data", {}).get("srcip")
    print(f"Target alert found. Source IP: {src_ip}")
    
    # We need to map Wazuh events to Heimdall Alerts
    # The simplest way is to let ingest_alerts mapping do it, or we can just run 
    # the mapping here manually. Wait, Heimdall's wazuh_to_alert function does this.
    from src.wazuh.client import WazuhClient
    
    # Get all events from the same source IP up to the target
    sequence = []
    for event in raw_events[:target_idx+1]:
        if event.get("data", {}).get("srcip") == src_ip:
            sequence.append(WazuhClient._to_alert(event))
            
    print(f"Found sequence of {len(sequence)} related alerts for source IP {src_ip}")

    print("\nRunning LSTM Detection with Explainability (LIME)...")
    detector = LSTMDetector()
    try:
        classification = detector.predict_from_alerts(sequence, explain=True)
    except ValueError as e:
        print(f"\nError running prediction: {e}")
        print("Note: The LSTM detector requires exactly 20 alerts from the same source to form a complete window.")
        sys.exit(1)

    print("\n--- ML Classification ---")
    print(f"Predicted Class: {classification.predicted_class}")
    print(f"Confidence: {classification.confidence:.2f}")

    print("\n--- ML Explanation ---")
    print(classification.explanation)
    print("\nTop Contributing Features:")
    for attr in classification.feature_attributions:
        print(f"  {attr.feature_name}: {attr.attribution:+.4f}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python explain_alert.py <alert_id>")
        sys.exit(1)
    main(sys.argv[1])
