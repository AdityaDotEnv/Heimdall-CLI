import json
import random
import uuid
from datetime import datetime, timedelta

def gen_escalate(i, ts):
    return {
        "alert": {
            "id": f"eval-esc-{i}",
            "ts": ts.isoformat() + "Z",
            "severity": "critical",
            "rule_id": "5712",
            "rule_description": "sshd: brute force attack detected",
            "source_ip": f"198.51.100.{i}",
            "dest_ip": "10.0.0.5",
            "user": "root",
            "agent_id": "db-01",
            "mitre_tactics": ["TA0006"],
            "mitre_techniques": ["T1110.001"],
            "raw_log": f"Failed password for root from 198.51.100.{i} port 22 ssh2 (50 attempts)"
        },
        "related_alerts": [],
        "ground_truth_verdict": "escalate",
        "rationale": "Multiple failed attempts indicate active brute force."
    }

def gen_benign(i, ts):
    return {
        "alert": {
            "id": f"eval-ben-{i}",
            "ts": ts.isoformat() + "Z",
            "severity": "low",
            "rule_id": "5501",
            "rule_description": "pam: session opened for user root",
            "source_ip": "10.0.0.50",
            "dest_ip": "10.0.0.5",
            "user": "root",
            "agent_id": "db-01",
            "mitre_tactics": [],
            "mitre_techniques": [],
            "raw_log": "pam_unix(sshd:session): session opened for user root by (uid=0)"
        },
        "related_alerts": [],
        "ground_truth_verdict": "benign",
        "rationale": "Normal administrative login from internal jump host."
    }

def gen_monitor(i, ts):
    return {
        "alert": {
            "id": f"eval-mon-{i}",
            "ts": ts.isoformat() + "Z",
            "severity": "medium",
            "rule_id": "5300",
            "rule_description": "Multiple failed logins from internal IP",
            "source_ip": f"10.0.0.{100+i}",
            "dest_ip": "10.0.0.5",
            "user": "admin",
            "agent_id": "db-01",
            "mitre_tactics": ["TA0006"],
            "mitre_techniques": ["T1110.001"],
            "raw_log": "Failed password for admin from 10.0.0.100 port 22"
        },
        "related_alerts": [],
        "ground_truth_verdict": "monitor",
        "rationale": "Internal user typo or misconfiguration, needs watching but not critical."
    }

def gen_insufficient(i, ts):
    return {
        "alert": {
            "id": f"eval-ins-{i}",
            "ts": ts.isoformat() + "Z",
            "severity": "high",
            "rule_id": "1002",
            "rule_description": "Unknown or custom application error",
            "source_ip": "0.0.0.0",
            "dest_ip": "0.0.0.0",
            "user": "unknown",
            "agent_id": "app-01",
            "mitre_tactics": [],
            "mitre_techniques": [],
            "raw_log": "ERROR [main] Unknown exception occurred"
        },
        "related_alerts": [],
        "ground_truth_verdict": "insufficient_data",
        "rationale": "Lacks IP, user context, and clear attack indicator."
    }

def main():
    alerts = []
    base_ts = datetime(2026, 7, 1, 8, 0, 0)
    for i in range(30):
        alerts.append(gen_escalate(i, base_ts + timedelta(minutes=i)))
    for i in range(30):
        alerts.append(gen_benign(i, base_ts + timedelta(minutes=30+i)))
    for i in range(20):
        alerts.append(gen_monitor(i, base_ts + timedelta(minutes=60+i)))
    for i in range(20):
        alerts.append(gen_insufficient(i, base_ts + timedelta(minutes=80+i)))
    
    random.seed(42)
    random.shuffle(alerts)
    
    data = {
        "_meta": {
            "description": "100 constructed alerts for evaluating the CoT triage pipeline.",
            "label_type": "SYNTHETIC — constructed from realistic CVE/attack patterns and known Wazuh decoders. Ground truth is derived from manual assignment against standard SOC playbooks.",
            "evaluation_definition": {
                "positive_class": "escalate",
                "negative_classes": ["monitor", "benign", "insufficient_data"],
                "question": "Does the model correctly identify alerts that require escalation?"
            }
        },
        "alerts": alerts
    }
    
    with open("fixtures/datasets/triage_eval_100.json", "w") as f:
        json.dump(data, f, indent=2)

if __name__ == "__main__":
    main()
