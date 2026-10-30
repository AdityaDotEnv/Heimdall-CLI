# Enterprise Network Event Generator

Configurable synthetic telemetry generator for Heimdall-CLI. Simulates a large
organisational network producing realistic security events in Wazuh-compatible
format.

Demonstrates the complete pipeline:
**Synthetic Events → Wazuh Detection → Heimdall Ingestion → ML Classification → XAI → LLM Triage → Investigation Report**

## Quick Start

```bash
# From repo root, with venv activated:

# 1. Burst — generate 100 events to stdout (sanity check)
python -m scripts.enterprise_event_generator \
    --mode burst --burst-size 100 --output-type stdout --seed 42

# 2. Continuous — write to Wazuh alerts.json at 20 EPS for 5 minutes
python -m scripts.enterprise_event_generator \
    --mode continuous --eps 20 --duration 300 \
    --output-type file --output-path /var/ossec/logs/alerts/alerts.json

# 3. Scenario — run an APT intrusion scenario
python -m scripts.enterprise_event_generator \
    --mode scenario --scenarios apt-intrusion \
    --output-type file --output-path /tmp/sim_alerts.json

# 4. Replay — replay a saved file at 50 EPS
python -m scripts.enterprise_event_generator \
    --mode replay --replay-file /tmp/sim_alerts.json --eps 50
```

## Architecture

```
scripts/enterprise_event_generator/
├── __init__.py
├── __main__.py     # CLI entrypoint — argparse, signal handling, stats thread
├── network.py      # Simulated enterprise topology: hosts, users, subnets
├── events.py       # Wazuh-compatible event templates (7 benign + 9 malicious)
├── scenarios.py    # Multi-stage attack scenarios (APT, ransomware, insider, supply-chain)
├── writers.py      # Output backends: file, syslog, stdout, multi-writer
└── engine.py       # Core generation engine — continuous/burst/scenario/replay modes
```

### Network Model (`network.py`)

Builds a configurable enterprise topology:

| Entity | Examples |
|--------|----------|
| Workstations | Windows 10/11 endpoints in 10.1.0.0/16 |
| Laptops | Windows 11, macOS in 10.1.0.0/16 |
| Servers | App, DB, DNS, web, file, mail, auth in 10.2.0.0/24 or 172.16.0.0/24 |
| Admin endpoints | Jump hosts, admin workstations in 10.3.0.0/24 |
| Users | Employees, admins, service accounts with department assignments |
| External entities | Benign CDNs/APIs + known-malicious C2/exfil endpoints |

Host count configurable from 10 to thousands. User count defaults to 80% of hosts.
Topology is deterministic when seeded.

### Event Templates (`events.py`)

**Benign** (7 types):
- Authentication success (SSH/PAM)
- DNS queries (internal + external domains)
- HTTP requests (web server access logs)
- File access (read/write on file server)
- Scheduled tasks (cron/service accounts)
- Network connections (outbound to benign externals)
- Service start/stop (systemd)

**Malicious** (9 types):
- Brute-force authentication (burst of failed attempts)
- Port scanning (multi-host, common ports)
- Suspicious outbound connections (known-malicious IPs)
- Data exfiltration (chunked large transfers)
- Malware execution (download → execute → persistence)
- Privilege escalation (sudo/su abuse)
- Lateral movement (SSH hop across internal hosts)
- Policy violations (unauthorised software, USB, clear-text creds)
- DNS tunneling (high-entropy subdomain queries)

All events carry:
- Wazuh-compatible JSON structure (`rule`, `agent`, `data`, `decoder`, `location`, `full_log`)
- Realistic Wazuh rule IDs and levels
- MITRE ATT&CK tactic/technique mappings
- RFC-compliant timestamps
- Syslog-style `full_log` raw messages

### Attack Scenarios (`scenarios.py`)

| Scenario | Phases | Events |
|----------|--------|--------|
| `apt-intrusion` | Brute force → auth success → priv-esc → lateral movement → data exfil | ~40-50 |
| `ransomware` | Malware delivery → C2 callback → SMB spread → mass file encryption | ~12-20 |
| `insider-threat` | After-hours login → sensitive DB query → DNS tunneling | ~20-45 |
| `supply-chain` | Trojanised npm package → post-install C2 beacon → internal recon | ~12-15 |
| `phishing-credential` | Phish delivered → link opened → credentials harvested → impossible-travel login → priv use → lateral movement → staging → exfil | ~17-29 |

Scenarios produce **correlated** events: the same attacker IP, user, and host appear
across phases, enabling campaign correlation in Heimdall's analysis pipeline.

### Ground truth (`phishing-credential`)

This scenario is built to be **scored**, so every event carries an evaluation
label under `_ground_truth`:

```json
{"malicious": true, "stage": "credential-access", "scenario": "phishing-credential"}
```

The key is underscore-prefixed because it is *not* part of the Wazuh alert
schema — a consumer reading it as a SIEM field would be reading the answer
sheet. `strip_ground_truth(event)` returns a copy without it, for feeding a
detector fairly.

`ScenarioResult` exposes `.labels` (aligned with `.events` by index),
`.malicious_count` and `.benign_count`.

#### Benign lookalikes

The scenario deliberately mixes in **three events that look suspicious and are
not**:

| Event | Why it is benign |
|---|---|
| Marketing newsletter with an external link | Has a link, but no credential prompt |
| Login from a new country | Approved travel; key-based auth, no preceding phish |
| Self-service password change | Scheduled 90-day rotation, no attacker context |

Each carries a `note` justifying the label, so a reviewer can check the
labelling rather than take it on trust, and none carries an ATT&CK tag — a
benign event tagged with a technique would poison the evaluation.

**This is what makes a false-alarm rate measurable.** A scenario whose events
are all malicious cannot produce one; it can only report how often the system
agrees with itself.

```bash
# Scenario mode, reproducible
python -m scripts.enterprise_event_generator \
    --mode scenario --scenarios phishing-credential --seed 42 \
    --output-type file --output-path /tmp/phish.json

# Burst mode
python -m scripts.enterprise_event_generator \
    --mode burst --burst-size 500 --seed 42 --output-type stdout
```

The same `--seed` reproduces the same run. Stage *order* is stable across
seeds; the number of exfiltration events varies.

### Output Writers (`writers.py`)

| Writer | Target | Use Case |
|--------|--------|----------|
| `file` | JSONL file (e.g. Wazuh `alerts.json`) | Default; direct AlertFileReader ingestion |
| `syslog` | UDP/TCP to Wazuh syslog listener (1514) | Live Wazuh rule processing |
| `stdout` | Terminal | Piping, debugging |
| `both` | File + syslog simultaneously | Full-stack demo |

The file writer includes **backpressure**: blocks when the output file exceeds 500MB,
resuming when the downstream consumer catches up.

## Configuration Reference

| Flag | Default | Description |
|------|---------|-------------|
| `--mode` | (required) | `continuous`, `burst`, `scenario`, `replay` |
| `--hosts` | 50 | Number of simulated network hosts |
| `--users` | 80% of hosts | Number of simulated users |
| `--eps` | 10 | Target events per second |
| `--duration` | 0 (infinite) | Run duration in seconds |
| `--malicious-ratio` | 0.05 | Fraction of events that are malicious |
| `--scenario-interval` | 300 | Seconds between auto-injected scenarios (continuous mode) |
| `--burst-size` | 500 | Events per burst (burst mode) |
| `--scenarios` | all | Space-separated scenario names |
| `--replay-file` | | JSONL file to replay |
| `--output-type` | file | `file`, `syslog`, `stdout`, `both` |
| `--output-path` | `$WAZUH_ALERTS_JSON_PATH` or `/tmp/sim_alerts.json` | File output path |
| `--syslog-host` | 127.0.0.1 | Syslog target host |
| `--syslog-port` | 1514 | Syslog target port |
| `--syslog-protocol` | udp | `udp` or `tcp` |
| `--seed` | random | Integer seed for reproducibility |
| `--stats-interval` | 30 | Seconds between stats log lines |

## Wazuh Integration

### Direct file mode (recommended for development)

Write directly to the Wazuh alerts.json path. AlertFileReader picks up new lines
on its next poll cycle:

```bash
python -m scripts.enterprise_event_generator \
    --mode continuous --eps 20 \
    --output-type file \
    --output-path /var/ossec/logs/alerts/alerts.json
```

Then run ingestion:
```bash
PYTHONPATH=. python ingest_alerts.py
```

### Syslog mode (live Wazuh rule processing)

Send events to Wazuh's syslog listener so Wazuh rules fire against the
generated traffic and produce their own alerts:

```bash
python -m scripts.enterprise_event_generator \
    --mode continuous --eps 20 \
    --output-type syslog --syslog-port 1514
```

Requires Wazuh to be listening on the configured port with appropriate
decoders.

### Development/replay mode (no Wazuh required)

Generate events to a local file, then replay into Heimdall directly:

```bash
# Generate
python -m scripts.enterprise_event_generator \
    --mode scenario --scenarios apt-intrusion ransomware \
    --output-type file --output-path /tmp/demo_alerts.json

# Point AlertFileReader at it
WAZUH_ALERTS_JSON_PATH=/tmp/demo_alerts.json PYTHONPATH=. python ingest_alerts.py
```

## End-to-End Demo

Complete workflow from generation through Heimdall investigation:

```bash
# 1. Generate a mixed workload with attack scenarios
python -m scripts.enterprise_event_generator \
    --mode continuous --eps 50 --duration 120 \
    --malicious-ratio 0.08 --scenario-interval 30 \
    --hosts 100 --seed 42 \
    --output-type file --output-path /tmp/e2e_demo_alerts.json

# 2. Ingest into Heimdall (point at generated file)
WAZUH_ALERTS_JSON_PATH=/tmp/e2e_demo_alerts.json \
    PYTHONPATH=. python ingest_alerts.py

# 3. Run investigation on an ingested alert
PYTHONPATH=. python scripts/run_e2e_demo.py \
    --fixture /tmp/e2e_demo_alerts.json
```

## Observability

The generator logs periodic stats in continuous/replay modes:

```
STATS | generated=1500 written=1500 failed=0 eps=49.8 malicious=120 benign=1380 scenarios=2 elapsed=30s
```

Final summary printed on exit:

```
  FINAL STATISTICS
  events_generated: 6000
  events_written: 6000
  events_failed: 0
  benign_count: 5520
  malicious_count: 480
  scenarios_executed: 4
  elapsed_seconds: 120.03
  events_per_second: 49.99
  malicious_ratio: 0.08
```

## Resource Requirements

| Config | CPU | RAM | Disk |
|--------|-----|-----|------|
| 10 EPS, 50 hosts | minimal | ~20 MB | ~1 MB/min |
| 100 EPS, 200 hosts | 1 core | ~50 MB | ~10 MB/min |
| 500 EPS, 500 hosts | 1-2 cores | ~100 MB | ~50 MB/min |

The generator itself is lightweight; bottleneck is typically the downstream
consumer (Wazuh processing or disk I/O for large files).

## Safety

- All network addresses use RFC 5737 (198.51.100.0/24, 203.0.113.0/24) and
  private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
- External domains use `.example` TLD (IANA reserved).
- No real network traffic is generated. No connections to external systems.
- Attack scenarios are simulated log entries only — no actual exploitation code.
