# Heimdall-CLI Command Guidebook

Every command, from starting the system to shutting it down.

Heimdall has **three command surfaces**, and they do not overlap:

| Surface | What it is | Use it for |
|---|---|---|
| `./Heimdall-CLI.sh` | Operational launcher | Starting the analyst REPL |
| `heimdall>` prompt | The REPL itself (21 commands) | Doing the actual SOC work |
| `./scripts/hx` | Evaluation runner | Tests, benchmarks, release evidence |

---

## 1. Starting up

### `./Heimdall-CLI.sh`
Bootstraps the virtual environment, checks model checkpoints, starts Ollama if
needed, begins Wazuh ingestion, and opens the analyst prompt.

| Flag | Purpose |
|---|---|
| *(none)* | Normal interactive launch |
| `--check` | Validate the installation and exit. Run this first on a new machine. |
| `--no-wazuh` | Start without Wazuh ingestion (useful when the SIEM is down) |
| `--offline` | Never download anything at startup; fail if a dependency or model is missing. To disable threat-intel lookups, set `TI_ENABLED=false`. |
| `--gui` | Open the web dashboard instead of the REPL |
| `--help` | Usage summary |

```bash
./Heimdall-CLI.sh --check
```

### `./Heimdall-GUI.sh`
The dashboard on its own, without the REPL.

| Flag | Purpose |
|---|---|
| *(none)* | Start backend + serve the dashboard at http://127.0.0.1:8000 (or :5173 if `frontend/dist` has not been built) |
| `--check` | Validate GUI prerequisites and exit |
| `--api-only` | Start only the FastAPI backend (port 8000), no frontend |
| `--offline` | Never download anything at startup |

```bash
./Heimdall-GUI.sh
```

**Environment overrides** (these matter — a wrong one is why a dashboard can
show zero alerts while the database is full):

| Variable | Default | Effect |
|---|---|---|
| `POSTGRES_DSN` | from `.env` | Which alert store to read. Setting it to `sqlite:///alerts.db` points at a *different, probably empty* database than the configured Postgres. |
| `HEIMDALL_DEMO` | unset | `1` starts the REPL in demo mode. It does not affect the dashboard; for demo data there, use `POSTGRES_DSN=sqlite:///alerts-demo.db ./Heimdall-GUI.sh` |
| `HEIMDALL_API_HOST` / `HEIMDALL_API_PORT` | `127.0.0.1` / `8000` | Backend bind address |
| `HEIMDALL_GUI_PORT` | `5173` | Dashboard port |
| `HEIMDALL_API_BASE` | `http://127.0.0.1:8000` | Where the dev frontend proxies API calls |

---

## 2. The analyst prompt (`heimdall>`)

21 commands in five groups. `help` lists them; `help <command>` explains one.

### Alerts

**`alerts [count|all] [filters]`** — list stored alerts.

```
alerts [count|all] [--severity c,h] [--source wazuh] [--host h]
       [--user u] [--source-ip ip] [--rule id] [--since 1h] [--offset n]
```

Filters combine with AND. `--severity` takes a comma-separated list. `--since`
takes a duration (`30m`, `1h`, `7d`), compared in UTC. The header reports how
many alerts *matched*, not how many are on screen. `alerts all` has no limit.

```
alerts 100
alerts --severity critical,high --since 24h
alerts --host web-01 --offset 50
```

### Investigation

| Command | What it does |
|---|---|
| `explain <alertID> [--refresh]` | Plain-language reading of one alert. **Cheap** — no forensics, no investigation. Every line is labelled by provenance: `(observed)` read from the alert, `(derived)` a detector output, `(model)` a language model's judgement. `--refresh` ignores any stored investigation. |
| `investigate <alertID> [--memory p] [--disk p]` | The full graph: ingest → enrich → detect → explain → reason → forensics → respond → report. **Expensive** — spends model calls and may acquire evidence. `--memory` / `--disk` attach images for the forensics node. |
| `forensics <alertID>` | Show forensic findings already recorded. Acquires nothing new. |
| `report <alertID>` | Re-render the investigation report. |
| `respond <alertID> [--recommend] [--dry-run]` | Severity-driven response plan. **Executes nothing.** Critical/high get recommendations unprompted; medium needs `--recommend`; low produces none by design. Each carries its ATT&CK reference, supporting evidence, operational cost, and whether a human must authorise it. |

> `explain` before `investigate`. One is a question; the other is a commitment.

### System

| Command | What it does |
|---|---|
| `status` | Ingestion, database and enrichment detail — describes the running pipeline |
| `health` | One line per subsystem: ok / unavailable / not configured. This is the "is Heimdall broken?" command. |
| `models` | Configured models and whether they loaded |
| `sources` | Telemetry sources and how many alerts each delivered. Derived from stored data, so a configured source that delivered nothing is simply absent. |
| `watch [seconds]` (alias `monitor`) | Live ingestion feed until Ctrl+C. Ctrl+C returns to the prompt — it does **not** exit the app. |
| `ingest <file\|mock>` | Manually ingest from a file, or inject one mock alert |
| `pending` | Containment actions awaiting approval |
| `approve <request_id> [reason]` | Approve **and execute** a pending action |
| `reject <request_id> [reason]` | Refuse it; nothing executes |
| `audit [alertID\|verify]` | Decision trail. `audit verify` checks the tamper-evident hash chain. |

### Demonstration

| Command | What it does |
|---|---|
| `demo --list` | Every scenario with provenance, expected severity, dependencies, duration |
| `demo <name> [--live] [--seed n]` | Run one through the real pipeline in an **isolated** database. `--live` uses a real model instead of the deterministic stand-in. |
| `demo --reset` | Clear demo data. Cannot touch operational data. |
| `mode [normal]` | Show the operating mode, or return to normal |

Scenarios: `benign-activity`, `brute-force`, `phishing-credential`,
`multi-stage-attack`, `ransomware`, `forensic-investigation`,
`degraded-evidence`.

Demo mode is never entered implicitly. `demo <name>` enters it for that run and
leaves afterwards; nothing a demo writes reaches the operational store.

### Application

| Command | What it does |
|---|---|
| `help [command]` | List commands, or explain one |
| `version` | Version, Python, platform, commit |
| `quit` (alias `exit`) | **Shut down the agent and its background workers** |

Anything that is not a command is treated as a natural-language question and
sent to the SOC analyst model. A near-miss on a real command (`alert`,
`investigte`) gets a did-you-mean instead.

---

## 3. Shutting down

| Situation | Do this |
|---|---|
| In the REPL | `quit` or `exit` — stops background workers cleanly |
| In `watch` | Ctrl+C returns to the prompt, does not exit |
| Launcher in foreground | Ctrl+C; it tears down every process it started |
| Dashboard | Ctrl+C in its terminal |
| Stray servers | `kill $(lsof -t -i:8000 -i:5173)` |

Heimdall only ever signals processes it started itself.

---

## 4. Evaluation and evidence (`./scripts/hx`)

The validation surface. Never needed to *run* Heimdall — only to prove it works.

```bash
./scripts/hx --list          # all commands with prerequisites
./scripts/hx test-unit       # the usual one
```

| Command | Purpose | Needs |
|---|---|---|
| `test-unit` | Unit, API and consistency suite — no downloads, no GPU | Test deps |
| `test-integration` | Integration suite | Model checkpoints, system deps |
| `eval-lstm` | LSTM benchmark on NSL-KDD | `data/raw/nslkdd/KDDTest+.txt`, LSTM checkpoint |
| `eval-cnn` | CNN evaluation on CIC-IDS2017 with classical baselines | `data/processed/cicids2017/`, CNN checkpoint |
| `eval-triage` | LLM triage baseline | Ollama running with `phi4-mini` |
| `eval-xai` | SHAP / LIME explanation quality | Held-out datasets, checkpoints |
| `e2e` | End-to-end scenario evaluation | `configs/e2e_scenarios.yaml` |
| `release-check` | Evidence roll-up, provenance manifest, gate consistency | Artifacts in `results/` |
| `clean-env-report` | Clean-environment validation report | venv capability |

Global flags: `--strict` (fail on any failed prerequisite), `--config PATH`.

---

## 5. Quick reference

```bash
# first run on a new machine
./Heimdall-CLI.sh --check

# normal day
./Heimdall-CLI.sh
heimdall> health
heimdall> alerts --severity critical,high --since 24h
heimdall> explain <alertID>
heimdall> investigate <alertID>
heimdall> respond <alertID>
heimdall> pending
heimdall> approve <request_id> "confirmed by on-call"
heimdall> audit verify
heimdall> quit

# dashboard
./Heimdall-GUI.sh

# demo for an audience
heimdall> demo --list
heimdall> demo multi-stage-attack
heimdall> mode normal

# before a release
./scripts/hx test-unit
./scripts/hx release-check --strict
```

---

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Dashboard says "Backend unavailable" / 500 after `npm run dev` | `npm run dev` starts only the frontend | In a second terminal, from the project root: `./Heimdall-GUI.sh --api-only` |
| Dashboard shows 0 alerts, "System connected" | Reading a different database than ingestion writes to | Check the pill in the top right. If it says `sqlite · alerts.db` but your data is in Postgres, drop the `POSTGRES_DSN=sqlite://...` override. |
| `ollama serve` → `address already in use` | Ollama is already running | Nothing to fix. `curl 127.0.0.1:11434/api/tags` to confirm. |
| `bash: ../: Is a directory` | `../` typed instead of `cd ..` | `cd ..` |
| `lstm/cnn: status=insufficient_data` | Wazuh alerts carry no connection- or packet-level telemetry | Expected. Those models need dataset replay or tshark flows; alerts route to LLM triage instead. |
| Last 24h / 7d read 0 while total is large | Stored alerts are older than the window | Widen the chart window (7D/30D/90D) |
| Service dies with no traceback on a Postgres query | TensorFlow / psycopg2 OpenSSL conflict | Fixed — `src/wazuh/storage.py` loads the driver before TensorFlow. If it returns, check that import was not removed. |
| `LSTM threshold/checkpoint mismatch` warning | Served checkpoint is not the one `threshold.json` was calibrated for | Serve `lstm_threat_model_retrained.keras`, or recalibrate |
