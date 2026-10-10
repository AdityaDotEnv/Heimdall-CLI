# Heimdall-CLI as an application

Heimdall is launched with one command and hands you a SOC analyst prompt. You
should not need to know Python, Ollama, Wazuh, LangGraph or the module layout
to use it.

```bash
./Heimdall-CLI.sh
```

---

## 1. What the launcher does

```text
Launch → validate installation → Python env → dependencies → config
       → ML weights → LLM runtime → phi4-mini → Wazuh → REPL → graceful shutdown
```

On first run it creates the virtual environment, installs dependencies and
pulls the model. Afterwards those steps are no-ops and startup is fast.

| Flag | Effect |
|---|---|
| *(none)* | Bootstrap everything and open the analyst prompt |
| `--check` | Validate the installation and exit |
| `--no-wazuh` | Skip Wazuh (synthetic or offline use) |
| `--offline` | Never use the network; fail if something is missing |

Every process the launcher starts is recorded and torn down on exit —
`SIGTERM` first, `SIGKILL` only if a process ignores it. **It never signals a
process it did not start**, so an Ollama you were already running is left
alone.

### Startup output

```text
  [✓] Python environment (3.11.9)
  [✓] Python dependencies
  [✓] Configuration
  [✓] LSTM model weights
  [✓] CNN model weights
  [✓] LLM runtime
  [✓] SOC analyst model (phi4-mini)
  [✓] Natural-language SOC analyst
  [✓] Wazuh alert ingestion

HEIMDALL-CLI READY
```

A missing optional piece degrades to a warning and the application still
starts. A missing *required* piece stops startup and names the log file.

---

## 2. The SOC analyst

Anything that is not an explicit command is a question for the analyst:

```text
heimdall> what happened with the latest high severity alert?
  → list_alerts(severity='high', limit=1)

Heimdall:
alert-901 on web-server-02: 47 failed SSH logins from 45.33.32.156
against root. Observed: repeated authentication failures. Inferred:
consistent with a brute-force attempt.

heimdall> investigate it
  → investigate_alert(alert_id='alert-901')
```

Explicit commands (`help`, `status`, `ingest`, `investigate <id>`, `quit`) are
matched first; everything else is routed to the model.

### Architecture

```text
Analyst input
   │
   ├── explicit command → handled directly
   │
   └── natural language → SOCAnalystAgent
                              ├── bounded conversation context
                              ├── SOC analyst system prompt
                              ├── tool routing      (phi4-mini, JSON-constrained)
                              ├── Heimdall tools    (the only route to data)
                              └── grounded answer   (phi4-mini)
```

### Tools

| Tool | Requires |
|---|---|
| `list_alerts`, `get_alert`, `correlate_alert` | alert store |
| `investigate_alert` | alert store + investigation runner |
| `get_investigation`, `get_report` | always available |
| `lookup_ip`, `lookup_ioc` | threat-intel client |
| `get_system_status` | always available |
| `get_model_status` | detection nodes |
| `get_conflicts` | conflict store |

A tool is registered **only when the capability behind it exists**. A tool that
always fails invites the model to work around it.

The model never reaches a shell, the filesystem or the network. It chooses a
tool name and arguments; the registry decides what runs. Undeclared arguments
are dropped, unknown tool names are refused.

### Why it does not make things up

- Every claim about system state must come from a tool observation produced in
  the same turn.
- With no observations, the answering prompt explicitly forbids describing
  system state.
- A failed tool is reported as `FAILED` with its error, so the model cannot
  read a failure as "nothing is wrong".
- Observations are rendered as JSON, because a small model misreads
  single-quoted Python reprs as prose and then answers from assumption.
- `AgentReply.grounded` records whether any tool succeeded, so a claim with no
  evidence behind it is detectable rather than a matter of trust.

### Conversation context

The last five turns are kept and replayed, so follow-ups work:

```text
heimdall> investigate alert-901
heimdall> why?
heimdall> what did the model see?
```

The window is bounded deliberately: a long tail drags a small model toward
whatever was discussed twenty minutes ago.

---

## 3. What is bundled, and what is fetched

Being straightforward about this, because the distinction matters:

| Component | Status |
|---|---|
| Heimdall runtime, configuration, DB schema | **In the repository** |
| CNN weights (`models/cnn/`) | **In the repository** |
| LSTM weights (`models/lstm/`) | **In the repository**, via Git LFS |
| Python dependency set (`requirements.txt`) | **Pinned in the repository** |
| Python interpreter | Created on first launch from the host's Python 3.11+ |
| `phi4-mini` (~2.5 GB) | Pulled on first launch |
| Secondary validator model | Pulled on first launch when configured |
| Ollama runtime | Installed by the user; the launcher starts and checks it |
| Wazuh Manager | Installed separately; the launcher detects and health-checks it |

**Multi-gigabyte model weights and a Python interpreter are not committed to
git.** The launcher automates acquiring them so the *user experience* is one
command, but a clone is not a self-contained binary. Making it one would mean
a release artifact built by CI (see the release checklist below), not more
files in the repository.

### Wazuh packaging

Bundling Wazuh Manager was investigated and **not done**. It is a
multi-component server (manager, indexer, filebeat) with its own packaging,
service management and licensing, installed to `/var/ossec` with root
privileges. Vendoring it into this repository would be large, fragile and
redistribution-sensitive.

Heimdall instead integrates with an existing installation: the launcher
detects it, health-checks `alerts.json`, and ingestion starts automatically
when it is present. Without Wazuh, Heimdall runs normally and `ingest <file>`
replays captures. Installation steps are in [`docs/install.md`](install.md).

---

## 4. Offline operation

After the first launch, no Internet access is required for: `phi4-mini`
inference, ML inference, SHAP/LIME, natural-language SOC interaction, alert
processing, investigation orchestration, local Wazuh integration or report
generation.

External threat intelligence is the one optional online capability; it fails
to an explicit skip. `--offline` asserts this: the launcher refuses to fetch
anything and fails loudly if a component is missing.

---

## 5. Model provenance

| Model | Source | Role |
|---|---|---|
| `phi4-mini` | Ollama registry, pulled by tag | Primary conversational SOC analyst and triage reasoning |
| Secondary validator | Configured via `LLM_SECONDARY_VALIDATOR_MODEL` | HallucinationGuard cross-check |
| LSTM | Trained on NSL-KDD; see [`docs/lstm_evaluation.md`](lstm_evaluation.md) | Sequence anomaly detection |
| CNN | Trained on CICIDS2017; see `docs/notebooks/` | Network-flow classification |

Model weights are identified by SHA-256 in the evaluation artifacts. The
evaluated LSTM checkpoint hash is recorded in
`results/lstm/authoritative_result.json`, and the regression suite fails if
the checkpoint on disk differs from the one a result was produced with.

---

## 6. Release checklist

Before publishing a release, on a clean Linux machine:

```bash
git clone <repo> && cd Heimdall-CLI
git lfs install && git lfs pull
./Heimdall-CLI.sh --check
```

- [ ] `--check` reports every component green, or warns only for optional ones
- [ ] `./Heimdall-CLI.sh` opens the analyst prompt with no manual steps
- [ ] `help` lists commands and natural-language examples
- [ ] A natural-language question returns a tool-backed answer
- [ ] A question about a non-existent alert is refused, not invented
- [ ] `status` reports subsystem health and ingestion throughput
- [ ] `quit` exits cleanly and leaves no Heimdall child processes
      (`pgrep -P $$` is empty afterwards)
- [ ] `./Heimdall-CLI.sh --offline` succeeds on an already-installed host
- [ ] `python -m pytest -q` passes
- [ ] `python scripts/eval_lstm.py --config configs/lstm_eval.yaml` reproduces
      the committed artifact's classification metrics
- [ ] Model versions and hashes in this document match the shipped artifacts
