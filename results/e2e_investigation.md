# End-to-end investigation record (gap 3)

- Generated: 2026-10-04T06:38:36.754897+00:00
- Investigation: inv-a335564b95fb
- Pipeline: ingest -> detect -> explain -> reason (+guard) -> [forensics] -> report, run over real components with phi4-mini.
- Note: single-alert triage; detection uses a self-padded window (see docs/limitations.md).

## Result

- **Detection**: anomaly (confidence 0.9525781273841858)
- **LLM triage**: escalate (confidence 0.9)
- **Hallucination guard**: agreement (llm_malicious=True, ml_malicious=True, hallucinated_iocs=0)
- **Report**: fr-354464184b87 (iocs=1, events=1, confidence=0.1)

### Triage reasoning steps

- Alert involves a privileged account.
- MITRE ATT&CK techniques indicate privilege escalation.
- Multiple authentication failures followed by a successful login could indicate a compromised account.
- High-severity indicator due to the severity level being high.

### Per-node latency

| node | status | ms |
| --- | --- | --- |
| ingest | ok | 3.98 |
| detect | ok | 3034.324 |
| explain | skipped | 0.003 |
| reason | ok | 85197.81 |
| forensics | skipped | 0.003 |
| report | ok | 0.25 |
