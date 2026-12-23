# Heimdall-CLI — User Manual

> Terminal-based AI SOC agent. Triages Wazuh alerts, explains detections, runs forensic investigations — all local, no data leaves your network.

---

## Table of contents

1. [Starting the agent](#1-starting-the-agent)
2. [CLI commands and scripts](#2-cli-commands-and-scripts)
3. [Natural language interface (NLI)](#3-natural-language-interface-nli)
4. [Reading alert output](#4-reading-alert-output)
5. [Report format guide](#5-report-format-guide)
6. [Troubleshooting FAQ](#6-troubleshooting-faq)

---

## 1. Starting the agent

### Native (Linux / macOS)

```bash
source venv/bin/activate
python -m agent
```

The agent prints its configured endpoints, then opens the interactive prompt:

```
============================================================
Heimdall-CLI Agent - Starting Up...
============================================================
Environment: native
Wazuh API Endpoint: https://localhost:55000
Ollama Endpoint:    http://localhost:11434
Inference Endpoint: http://127.0.0.1:8000
============================================================
Agent running successfully. Press Ctrl+C to exit.

[soc-agent | 0 active alerts] >
```

### Via start-services script (recommended)

```bash
# Linux / macOS
./scripts/start_services.sh

# Windows — starts WSL2 Wazuh, fixes alert-file perms, then launches agent
.\scripts\start_services.ps1

# Point at a teammate's Ollama instead of local
.\scripts\start_services.ps1 -SkipOllama
```

### Dashboard launcher

```bash
./Heimdall-GUI.sh
# or hand off from the CLI launcher:
./Heimdall-CLI.sh --gui
```

---

## 2. CLI commands and scripts

All scripts run from the repo root with the venv active.

### 2.1 Environment check

```bash
python scripts/check_env.py
```

Verifies Python version, required binaries (`ollama`, `vol`), `.env` completeness, and Wazuh / Ollama reachability. Fix any `FAIL` before proceeding; `WARN` items are optional.

### 2.2 Alert ingestion (manual)

```bash
python ingest_alerts.py
```

One-shot: reads new alerts from `WAZUH_ALERTS_JSON_PATH` and writes them to Postgres. Re-run any time you want to flush pending alerts. The orchestration layer (M6) calls this automatically once wired.

### 2.3 Inference service

```bash
# Start on default port 8000
python scripts/run_inference_service.py

# Dev mode with hot-reload on a custom port
python scripts/run_inference_service.py --port 8001 --reload
```

| Endpoint | Method | Description |
|---|---|---|
| `/classify` | POST | Classify a `NetworkFlow` (CNN) or an `Alert` sequence (LSTM) |
| `/healthz` | GET | Model load status — `ok` or `degraded` |
| `/metrics` | GET | Inference count, avg/p50/p95/p99 latency, uptime |

**Classify a network flow (CNN, single-shot):**

```bash
curl -s -X POST localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"kind": "network_flow", "payload": {"src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "protocol": "tcp"}}'
```

**Classify an alert sequence (LSTM, 20-event window):**

```bash
# Send 20 alerts with the same sequence_key; classification returns on the 20th
for i in $(seq 1 20); do
  curl -s -X POST localhost:8000/classify \
    -H "Content-Type: application/json" \
    -d "{\"kind\": \"alert\", \"sequence_key\": \"host-1\", \"payload\": {\"id\":\"a$i\",\"ts\":\"2026-10-01T00:00:00Z\",\"severity\":\"medium\",\"source_ip\":\"10.0.0.1\",\"agent_id\":\"agent-1\",\"decoder\":\"tcp\"}}"
done
```

Requests 1–19 return `"status": "buffering"`. The 20th returns `"status": "classified"` with a full `ThreatClassification` object.

### 2.4 Threat intelligence lookup

```bash
# Single IP enrichment (needs real API keys in .env)
python scripts/ti_lookup.py --ip 203.0.113.42

# Domain
python scripts/ti_lookup.py --domain evil.example.com
```

Set `TI_ENABLED=false` in `.env` to disable all outbound TI calls.

### 2.5 Network capture

```bash
# Live capture for 30 seconds on interface lo
python scripts/run_network_capture.py --interface lo --duration 30

# Replay from a pcap file
python scripts/run_network_capture.py --pcap fixtures/sample.pcap
```

Requires `tshark` (`sudo apt install tshark`). Non-root live capture also needs:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which dumpcap))
```

### 2.6 Log collectors

```bash
python scripts/run_log_collectors.py
```

Collects from Wazuh alert file, `journalctl`, and osquery (if installed).

### 2.7 Explainability renderer

```bash
# Render a saved classification JSON (e.g. from POST /classify)
python scripts/render_explanation.py results/classification.json

# Pipe-friendly (no colour codes)
python scripts/render_explanation.py results/classification.json --no-color > report.txt

# From stdin
cat results/classification.json | python scripts/render_explanation.py -
```

### 2.8 Hallucination guard demo

```bash
# Requires phi4-mini and LLM_SECONDARY_VALIDATOR_MODEL both pulled
python scripts/demo_hallucination_guard.py

# Skip writing to demo_conflicts.db
python scripts/demo_hallucination_guard.py --no-store
```

### 2.9 Disk forensics

```bash
# Analyse an E01, raw, DD, or IMG image
python -m disk_forensics analyze evidence.E01 --output result.json

# Also recover deleted file content (streams to evidence.E01.recovered/)
python -m disk_forensics analyze evidence.E01 --recover-content --output result.json

# Tune memory / record limits
python -m disk_forensics analyze evidence.E01 \
  --entry-cap 100000 --max-memory-mb 512 --output result.json
```

Filesystem traversal uses 1 MiB chunks. Evidence lists cap at 500,000 records by default; surplus rows go to a `.forensics.jsonl` sidecar adjacent to `--output`.

### 2.10 Dataset preparation (contributors)

```bash
# Download (requires Kaggle CLI + credentials)
scripts/download_datasets.sh --dataset all     # or: cicids2017 / nslkdd / unswnb15

# Preprocess to data/processed/<dataset>/
python scripts/preprocess.py --dataset nslkdd    --input data/raw/nslkdd
python scripts/preprocess.py --dataset cicids2017 --input data/raw/cicids2017
python scripts/preprocess.py --dataset unswnb15   --input data/raw/unswnb15
```

---

## 3. Natural language interface (NLI)

The terminal prompt accepts plain-English queries. Recognised intents route to the appropriate pipeline component; free-form questions go to the LLM reasoning layer with the current alert context.

### Prompt format

```
[soc-agent | 3 active alerts] >
```

The context counter updates after each ingestion cycle.

### 3.1 Alert queries

| Query | What it does |
|---|---|
| `list alerts` | Recent alerts, newest-first |
| `list high severity alerts` | Filter by severity |
| `show alert <id>` | Full detail view for one alert |
| `what triggered alert <id>?` | Explanation panel — top features, narrative |
| `explain alert <id>` | Same as above |

**Example:**

```
[soc-agent | 5 active alerts] > list high severity alerts

┌─ Recent alerts (High) ────────────────────────────────────────┐
│  ID      Time                 Source          Rule             │
│  a-1042  2026-10-01 06:12:01  10.0.1.5        5710 (auth fail) │
│  a-1039  2026-10-01 05:55:44  192.168.1.45    5503 (recon)     │
└───────────────────────────────────────────────────────────────┘
```

### 3.2 Investigation queries

| Query | What it does |
|---|---|
| `investigate alert <id>` | Run the full 6-node pipeline on one alert |
| `run investigation on <host>` | Same, scoped to a source host |
| `investigate <id> with memory image <path>` | Include a memory dump |
| `investigate <id> with disk image <path>` | Include a disk image |
| `resume investigation <inv-id>` | Continue an interrupted investigation |
| `show investigation <inv-id>` | Current state / next pending node |

**Example:**

```
[soc-agent | 5 active alerts] > investigate alert a-1042

Analysing alert...
Running detection models...
Generating explanation...
Reasoning through alert...
Running memory forensics...
Generating report...

Investigation inv-3a7f complete. Report saved to results/inv-3a7f.json
```

### 3.3 Report queries

| Query | What it does |
|---|---|
| `show report <inv-id>` | Render stored report in terminal |
| `list reports` | All completed investigations |
| `export report <inv-id> <path>` | Write JSON to file |

### 3.4 Threat intelligence queries

| Query | What it does |
|---|---|
| `lookup ip <address>` | AbuseIPDB + OTX enrichment |
| `lookup domain <name>` | URLScan.io + OTX enrichment |
| `lookup ioc <value>` | Auto-detects type |

### 3.5 Campaign / correlation queries

| Query | What it does |
|---|---|
| `show campaigns` | Cross-alert attack campaigns detected |
| `show campaign <id>` | Alerts grouped into one campaign |
| `correlate alert <id>` | Find related alerts by source, timing, IOCs |

### 3.6 Diagnostic queries

| Query | What it does |
|---|---|
| `status` | Wazuh, Ollama, inference service reachability |
| `models` | Which LLMs are loaded and responsive |
| `metrics` | Inference latency stats from `/metrics` |
| `conflicts` | Hallucination guard audit log (flagged verdicts) |

---

## 4. Reading alert output

Alert output follows a fixed top-to-bottom hierarchy per DESIGN.md:

```
a-1042  2026-10-01 06:12:01  src: 10.0.1.5               ← (1) ID, timestamp, host
[High] [Escalate]                                         ← (2) severity + verdict badges
47 failed SSH logins from a known Tor exit node in 90s.   ← (3) plain-English summary
Detection confidence: 0.94                                ← (4) confidence score
  ↑ failed_auth_count   #########################  +0.84  ← (5) top 3 features
  ↑ src_is_tor_exit     ##################         +0.61
  ↓ same_srv_rate       #########                  -0.32

┌─ Triage verdict ────────────────────────────────────────────────┐
│ Escalate immediately. Pattern consistent with SSH brute-force   │   ← (6) verdict + reasoning
│ from Tor infrastructure. Recommend blocking 10.0.1.5 at the    │
│ perimeter and checking for lateral movement from this host.     │
│                                                                 │
│   Reasoning: Alert is relevant (rule 5710). No prior history.  │
│   46 correlated auth failures across 3 hosts in 5 min.         │
│   Extracted IOCs: IP 10.0.1.5 (Tor exit), user root.           │
└─────────────────────────────────────────────────────────────────┘

Forensics: triggered (memory scan running)                        ← (7) only if forensics ran
```

### Severity / verdict badges

| Badge | Colour | Meaning |
|---|---|---|
| `[Critical]` | bright red | Rule-level CRITICAL or malicious verdict |
| `[High]` | orange | HIGH severity or warning |
| `[Medium]` | yellow | MEDIUM severity or caution state |
| `[Benign]` | green | Confirmed safe |
| `[Escalate]` | bright red | LLM recommends immediate escalation |
| `[Monitor]` | orange | LLM recommends watching, not blocking |
| `[Conflict]` | orange | LLM and ML model disagree — review manually |
| `[Insufficient data]` | grey | Not enough events to classify |

### Feature attribution arrows

| Symbol | Meaning |
|---|---|
| `↑` | Feature increases malicious risk |
| `↓` | Feature decreases malicious risk (pushes toward benign) |

Bar length = magnitude of attribution. Value in parentheses is the raw feature value.

---

## 5. Report format guide

Completed investigations produce a JSON report at `results/<inv-id>.json`. The `show report` command renders it as terminal panels.

### 5.1 Top-level fields

```json
{
  "investigation_id": "inv-3a7f12b9a4e1",
  "alert":       { "..." },
  "detection":   { "..." },
  "explanation": { "..." },
  "triage":      { "..." },
  "forensics":   { "..." },
  "report":      { "..." },
  "timings":     [ "..." ],
  "errors":      [ "..." ],
  "skipped":     [ "..." ]
}
```

### 5.2 `detection` block

```json
{
  "id": "uuid",
  "alert_id": "a-1042",
  "model_family": "lstm_nslkdd",
  "model_version": "v1.0",
  "predicted_class": "anomaly",
  "confidence": 0.91,
  "class_probabilities": {"anomaly": 0.91, "benign": 0.09},
  "false_positive_likelihood": 0.09,
  "feature_attributions": [],
  "classified_at": "2026-10-01T06:12:04Z"
}
```

`model_family`: `cnn_cicids` (network flow) or `lstm_nslkdd` (alert sequence).  
`predicted_class`: `anomaly` / `benign` (LSTM) or a CICIDS attack category (CNN).

### 5.3 `explanation` block

```json
{
  "narrative": "Alert triggered primarily because of 47 failed auth attempts ...",
  "attributions": [
    {"feature": "failed_auth_count", "attribution":  0.84, "value": 47.0, "direction": "risk_increasing"},
    {"feature": "src_is_tor_exit",   "attribution":  0.61, "value":  1.0, "direction": "risk_increasing"},
    {"feature": "same_srv_rate",     "attribution": -0.32, "value":  0.12,"direction": "risk_decreasing"}
  ],
  "method": "lime"
}
```

`method`: `shap` for CNN, `lime` for LSTM.

### 5.4 `triage` block

```json
{
  "verdict": "escalate",
  "confidence": 0.88,
  "recommended_action": "Block 10.0.1.5 at perimeter. Check lateral movement.",
  "reasoning_trace": "Stage 1 (relevance): ...\nStage 2 (history): ...\nStage 3 (correlation): ...\nStage 4 (IOC extraction): ...",
  "iocs": [
    {"type": "ip",   "value": "10.0.1.5"},
    {"type": "user", "value": "root"}
  ],
  "hallucination_guard": {
    "status": "agreement",
    "hallucinated_iocs": [],
    "conflict_record_id": null
  }
}
```

`verdict`: `escalate` · `monitor` · `benign` · `insufficient_data`.  
`hallucination_guard.status`: `agreement` · `conflict` · `insufficient_data`.  
A `conflict` means LLM verdict and ML classification disagreed; `conflict_record_id` points to the audit record in the `triage_conflicts` Postgres table.

### 5.5 `forensics` block

```json
{
  "triggered": true,
  "skip_reason": null,
  "memory": {
    "processes": [],
    "network_connections": [],
    "injected_modules": []
  },
  "disk": {
    "timeline_entries": [],
    "recovered_files": []
  },
  "attack_timeline": [
    {"ts": "2026-10-01T06:11:55Z", "event": "SSH login attempt from 10.0.1.5"}
  ],
  "executive_summary": "The attacker established an SSH brute-force campaign ..."
}
```

If forensics was skipped (benign verdict with confidence ≥ 0.85), `triggered` is `false` and `skip_reason` explains why.

### 5.6 `timings` block

```json
[
  {"node": "ingest",    "status": "ok",      "started_at": "...", "duration_ms": 12.4,  "detail": ""},
  {"node": "detect",    "status": "ok",      "started_at": "...", "duration_ms": 162.7, "detail": ""},
  {"node": "explain",   "status": "ok",      "started_at": "...", "duration_ms": 840.2, "detail": ""},
  {"node": "reason",    "status": "ok",      "started_at": "...", "duration_ms": 12400, "detail": ""},
  {"node": "forensics", "status": "skipped", "started_at": "...", "duration_ms": 0,     "detail": "benign at 0.91"},
  {"node": "report",    "status": "ok",      "started_at": "...", "duration_ms": 230.1, "detail": ""}
]
```

Node `status`: `ok` · `skipped` · `error`.  
`errors[]` = layers that tried and failed.  
`skipped[]` = layers intentionally bypassed (e.g. forensics on a confident benign verdict).

---

## 6. Troubleshooting FAQ

### FAQ 1 — Agent exits or prompt shows "connection refused"

**Symptom:** Agent starts, prints endpoints, then dies or prompt shows a connection error.

**Cause:** One or more required services (Wazuh, Ollama, Postgres) is not running.

**Fix:**
```bash
python scripts/check_env.py   # identify which service is down

sudo systemctl start wazuh-manager   # Wazuh (Linux)
ollama serve &                       # Ollama
sudo systemctl start postgresql      # Postgres
```

On Windows, Wazuh runs in WSL2:
```powershell
wsl -d Ubuntu -e sudo systemctl start wazuh-manager
```

---

### FAQ 2 — `/classify` always returns `"status": "buffering"`, never classifies

**Cause (a):** Different `sequence_key` across requests — the buffer never fills for any one key.  
**Fix:** Use a fixed, consistent `sequence_key` (e.g. hostname or IP) across all 20 requests.

**Cause (b):** Inference service restarted between requests — in-memory buffer was lost.  
**Fix:** Send all 20 requests in one session. The M6 orchestration layer handles sequencing automatically.

**Cause (c):** LSTM model failed to load.  
**Fix:**
```bash
curl -s localhost:8000/healthz | python3 -m json.tool
# If lstm.loaded == false, confirm models/lstm/ exists with model artifacts
```

---

### FAQ 3 — Ollama timeout or `cisco-antares-350m` not found

**Cause (a):** Model not pulled yet.
```bash
ollama list   # check what is available

ollama pull phi4-mini   # primary (no gating)

# Antares-350M quick unblock (community GGUF, no HF gating wait)
ollama pull hf.co/DevQuasar/fdtn-ai.antares-350m-GGUF
ollama cp   hf.co/DevQuasar/fdtn-ai.antares-350m-GGUF cisco-antares-350m
# Then re-pull from official source once HF access approved — see docs/install.md §1b
```

**Cause (b):** Ollama daemon not running.
```bash
ollama serve &
```

**Cause (c):** `OLLAMA_HOST` points at an offline teammate's machine.  
**Fix:** Set `OLLAMA_HOST=http://localhost:11434` in `.env` for local inference.

---

### FAQ 4 — Wazuh alerts not ingested — `PermissionError` on `alerts.json`

**Cause (Linux):** Alert file and parent dirs locked to the `wazuh` user.
```bash
sudo chmod o+rx /var/ossec
sudo chmod o+rx /var/ossec/logs
sudo chmod o+rx /var/ossec/logs/alerts
sudo chmod o+r  /var/ossec/logs/alerts/alerts.json
```
> These permissions do not survive Wazuh log rotation. Re-run after each rotation.

**Cause (Windows / WSL2):** Cross-boundary UNC path loses permissions after file rotation.
```powershell
.\scripts\fix_wazuh_alert_perms.ps1
```

---

### FAQ 5 — `permission denied for schema public` on first Postgres run

**Cause:** Postgres 15+ revokes `CREATE` on `public` from non-owner roles by default. `AlertStore` and `ConflictStore` need explicit grants.

**Fix:** Connect to the `soc_agent` database (not `postgres`) and run:
```bash
psql -U postgres -h localhost -d soc_agent
```

```sql
GRANT ALL ON SCHEMA public TO soc_agent;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO soc_agent;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO soc_agent;
```

---

## Appendix: key environment variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `WAZUH_API_URL` | Yes | — | Wazuh manager REST API base URL |
| `WAZUH_API_USER` | Yes | — | Wazuh API username |
| `WAZUH_API_PASSWORD` | Yes | — | Wazuh API password |
| `WAZUH_ALERTS_JSON_PATH` | Yes | `/var/ossec/logs/alerts/alerts.json` | Path to Wazuh alert file |
| `WAZUH_VERIFY_TLS` | No | `true` | Verify Wazuh TLS certificate; set `REQUESTS_CA_BUNDLE` for a private CA. |
| `OLLAMA_HOST` | Yes | `http://localhost:11434` | Ollama base URL |
| `LLM_PRIMARY_MODEL` | Yes | `phi4-mini` | Primary triage LLM |
| `LLM_VALIDATOR_MODEL` | Yes | `cisco-antares-350m` | Vulnerability-localisation validator |
| `LLM_SECONDARY_VALIDATOR_MODEL` | No | `llama3.2` | Hallucination guard arbitrator |
| `LLM_SECONDARY_VALIDATION_ENABLED` | No | `true` | Enable secondary validation |
| `POSTGRES_DSN` | Yes | — | SQLAlchemy DSN for alert + audit storage |
| `TI_ENABLED` | No | `true` | Enable outbound TI enrichment |
| `ABUSEIPDB_API_KEY` | No | — | AbuseIPDB free-tier key |
| `OTX_API_KEY` | No | — | AlienVault OTX key |
| `URLSCAN_API_KEY` | No | — | URLScan.io key |
| `FORENSIC_EVIDENCE_DIR` | No | `./evidence` | Where memory/disk images are stored |
| `AGENT_ENV` | No | `native` | Runtime label set by `scripts/start_services.sh`. |
| `LOG_LEVEL` | No | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |
