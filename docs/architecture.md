# Heimdall-CLI — Architecture

> System diagram and layer descriptions for contributors and reviewers.

---

## System diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         External sources                                │
│   Wazuh manager (alerts.json)   tshark (live/pcap)   journalctl/osquery│
└───────────────────────┬─────────────────┬──────────────────────────────┘
                        │                 │
                        ▼                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 1 — Data Collection (src/wazuh, src/network, collectors/)        │
│                                                                         │
│  AlertFileReader          NetworkCapture          LogCollectors         │
│  (inode+hash rotation)    (tshark → CICIDS flows) (journalctl, osquery) │
│           │                       │                        │           │
│           └──────────── TI Enrichment ────────────────────┘           │
│                  AbuseIPDB · URLScan.io · OTX (optional)               │
│                              │                                         │
│                         Alert object                                   │
│                         (normalised, enriched)                         │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                    stored → Postgres (AlertStore)
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 2 — Threat Detection  (src/detection, src/api)                  │
│                                                                         │
│  ┌──────────────────┐      ┌──────────────────┐                        │
│  │  CNN detector    │      │  LSTM detector   │                        │
│  │  (cnn_cicids)    │      │  (lstm_nslkdd)   │                        │
│  │  Network flows   │      │  20-event window │                        │
│  │  SHAP ← GradExp  │      │  LIME ← LimeTbl  │                        │
│  └──────────────────┘      └──────────────────┘                        │
│           │                        │                                   │
│           └────── POST /classify ──┘                                   │
│                  FastAPI inference service                              │
│                  (src/api/inference_service.py)                        │
│                        │                                               │
│                  ThreatClassification object                           │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 3 — Explainable AI  (src/xai)                                   │
│                                                                         │
│  CNNExplainer (SHAP GradientExplainer)                                 │
│  LSTMExplainer (LIME, flattened 20×41 window, signed-sum aggregation)  │
│  render.py  — colour-coded ASCII bar chart, narrative text             │
│                                                                         │
│  Output: list[FeatureAttribution] + plain-English narrative            │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 4 — LLM Reasoning  (src/reasoning)                              │
│                                                                         │
│  AlertTriager                                                           │
│  Kersten 4-stage chain-of-thought:                                     │
│    1. Relevance   2. History   3. Log correlation   4. IOC extraction  │
│                                                                         │
│  ┌──────────────────────┐  ┌────────────────────────────────────────┐  │
│  │  phi4-mini (primary) │  │  cisco-antares-350m (validator)        │  │
│  │  via LLMClient       │  │  vulnerability localisation only       │  │
│  │  (Ollama)            │  │  via AntaresClient (multi-turn loop)   │  │
│  └──────────────────────┘  └────────────────────────────────────────┘  │
│                                                                         │
│  HallucinationGuard                                                     │
│    · Verdict cross-check (LLM verdict vs CNN/LSTM predicted_class)     │
│    · IOC grounding check (each IOC against source alert text)          │
│    · Secondary validator arbitration (llama3.2 or configured model)    │
│    · ConflictStore → Postgres (triage_conflicts table)                  │
│                                                                         │
│  CampaignCorrelator — cross-alert pattern detection                    │
│                                                                         │
│  Output: TriageResult (verdict, confidence, action, IOCs, trace)       │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                           if verdict ≠ benign(≥0.85)
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 5 — Forensic Investigation  (src/forensics, disk_forensics.py)  │
│                                                                         │
│  Memory forensics: Volatility3 (vol)                                   │
│    · Running processes · Network connections                           │
│    · Injected code / unsigned modules                                  │
│                                                                         │
│  Disk forensics: pytsk3 + libewf / disk_forensics.py                   │
│    · Filesystem traversal (1 MiB chunks, 500k-record cap)              │
│    · Deleted file recovery · Timeline reconstruction                   │
│    · Evidence sidecar (.forensics.jsonl) for overflow                  │
│                                                                         │
│  Executive summary generated by LLM reasoning layer from raw findings  │
│                                                                         │
│  Output: ForensicReport (timeline, IOCs, summary, remediation steps)   │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 6 — Orchestration  (src/orchestration)                          │
│                                                                         │
│  LangGraph state machine                                               │
│    ingest → detect → explain → reason ──┬──→ forensics → report        │
│                                         └──→ report (benign skip)      │
│                                                                         │
│  Nodes: InvestigationNodes (ingest, detect, explain,                   │
│          reason, forensics, report)                                    │
│  State: InvestigationState (TypedDict, checkpointed)                   │
│  Checkpoint: SQLite (SqliteSaver) — investigations survive restart     │
│                                                                         │
│  CrewAI agent roles:                                                   │
│    DetectionAgent  · AnalysisAgent  · ForensicsAgent  · ReportingAgent │
│                                                                         │
│  interrupt_before: any node can pause for analyst review before        │
│  expensive steps (e.g. memory image parse)                             │
│                                                                         │
│  BENIGN_SKIP_CONFIDENCE = 0.85 — only explicit high-confidence benign  │
│  verdicts bypass forensics; missing/failed/low-confidence routes in    │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 7 — Natural Language Interface  (agent/)                        │
│                                                                         │
│  prompt_toolkit — interactive terminal REPL                            │
│  Rich — colour-coded panels, tables, progress spinners                 │
│                                                                         │
│  Intent routing:                                                        │
│    recognised query → pipeline component                               │
│    free-form question → LLM reasoning layer (with current alert ctx)   │
│                                                                         │
│  Design constraints (DESIGN.md):                                       │
│    · Fixed semantic colour palette (8 roles, never interchanged)       │
│    · Panels / tables / badges — no raw JSON, no stack traces           │
│    · 80-column minimum, 120-column ideal                               │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Layer descriptions

### Layer 1 — Data collection

**Modules:** `src/wazuh/`, `src/network/`, `collectors/`, `src/threat_intel/`

Ingests raw events, normalises them into `Alert` objects, and enriches them with threat intelligence before anything else sees them.

- **`AlertFileReader`** reads `alerts.json` directly (Wazuh writes every alert there regardless of whether its indexer is running). Tracks file rotation by inode *and* a hash of the leading 256 bytes — inode alone can be reused immediately on tmpfs after deletion.
- **`NetworkCapture`** wraps `tshark` to produce CICIDS2017-shaped flow records from live interfaces or pcap files.
- **TI enrichment** queries AbuseIPDB, URLScan.io, and OTX. Each source is optional — a missing API key is skipped, not a fatal error. Set `TI_ENABLED=false` to disable all outbound calls.

### Layer 2 — Threat detection

**Modules:** `src/detection/`, `src/api/`

Classifies whether an alert or network flow is a genuine threat.

- **CNN** (`cnn_cicids`) — operates on fixed-length CICIDS2017 network-flow feature vectors; pattern recognition across single flows. Trained on CICIDS2017.
- **LSTM** (`lstm_nslkdd`) — operates on sequences of 20 log events; captures temporal patterns. Trained on NSL-KDD. Buffers events per `sequence_key` in memory; returns `"buffering"` until the window fills.
- Both are served behind a single FastAPI endpoint (`POST /classify`) that routes by `kind`. Upstream layers receive a `ThreatClassification` object and do not know which model produced it.
- **Feature mapping** (`src/detection/feature_registry.py`, `src/detection/mapping.py`) — the single authoritative definition of both input schemas, and the adapters that map each telemetry source onto them. Every adapter returns a `MappingReport` (per-feature provenance, coverage, status `mapped`/`partial`/`unsupported`); only inputs the `MappingPolicy` permits reach a model, and only `mapped` inputs yield an authoritative verdict. Ordinary Wazuh alerts map onto neither schema and produce `detection.status = "insufficient_data"`. See [`input_schemas.md`](input_schemas.md).

### Layer 3 — Explainable AI

**Modules:** `src/xai/`

Turns model outputs into human-readable justifications.

- **SHAP** (`CNNExplainer`) — `GradientExplainer` for the CNN; globally consistent feature attributions; background dataset cached to disk.
- **LIME** (`LSTMExplainer`) — `LimeTabularExplainer` on the flattened 20×41 window; weights aggregated back to 41 base features by signed sum across timesteps; direction preserved.
- `render.py` produces colour-coded ASCII bar charts matching the DESIGN.md palette.

### Layer 4 — LLM reasoning

**Modules:** `src/reasoning/`

Synthesises detection + explanation output into a triage decision, replicating the Tier 1 analyst workflow.

- **`AlertTriager`** implements Kersten et al.'s four-stage triage (relevance → history → log correlation → IOC extraction) as a chain-of-thought prompt.
- **`LLMClient`** handles prompt-in / text-out calls to either model by name via Ollama. Supports retry, timeout, and token-usage logging.
- **`AntaresClient`** drives Antares-350M's own multi-turn terminal-agent loop (chat-template prompting, `<think>`/`<tool_call>` parsing, sandboxed shell execution, 15-call budget) — this is a narrowly scoped task (CWE → file localisation) distinct from general triage.
- **`HallucinationGuard`** cross-checks verdict against ML classification and re-grounds every extracted IOC against the source data. Conflicts trigger a third model (secondary validator) for arbitration and are persisted in `ConflictStore`.
- **`CampaignCorrelator`** groups related alerts into attack campaigns by source IP, timing, and IOC overlap.

### Layer 5 — Forensic investigation

**Modules:** `src/forensics/`, `disk_forensics.py`

Deep investigation triggered automatically when the reasoning layer produces a non-benign verdict above the configured threshold (default: skip forensics only on benign ≥ 0.85 confidence).

- **Memory forensics** via Volatility3: running processes, network connections, injected code, unsigned modules.
- **Disk forensics** via pytsk3 and libewf (`libewf-python` / `pyewf`) / `disk_forensics.py`: filesystem traversal, deleted file recovery, timeline reconstruction. Supports E01, raw, DD, IMG formats. Streams recovered content to avoid loading images into RAM. Configuration setting `autopsy_cli_bin` is retained for optional external integrations.
- The LLM reasoning layer generates an executive summary from the raw forensic findings.

### Layer 6 — Orchestration

**Modules:** `src/orchestration/`

Coordinates all layers into a coherent, resumable workflow.

- **LangGraph** state machine: `ingest → detect → explain → reason → [forensics] → report`. State is typed (`InvestigationState`), checkpointed to SQLite after every node.
- **Routing:** `route_after_reason` evaluates `TriageVerdict` and confidence. Only an explicit `BENIGN` verdict at ≥ 0.85 confidence skips forensics. A missing verdict, a failed reasoning step, or a low-confidence benign call all route into forensics.
- **`interrupt_before`**: any node can be configured to halt before execution, allowing an analyst to review before expensive steps.
- **Specialised agent roles** (`DetectionAgent`, `AnalysisAgent`, `ForensicsAgent`, `ReportingAgent` in `src/orchestration/agents.py`) define distinct optimisation targets (speed/recall, precision/explainability, completeness, presentation).

### Layer 7 — Natural language interface

**Modules:** `src/cli/`, `src/soc_agent/`, `agent/`

Terminal REPL built on `prompt_toolkit` (input) and `Rich` (output). Routes recognised intents to the appropriate pipeline component. Passes free-form questions to the LLM reasoning layer with the current alert context.

Design is constrained by DESIGN.md: fixed semantic colour palette, no raw JSON in output, no stack traces surfaced to the analyst, LLM responses buffered and shown complete (no streaming tokens).

### Layer 8 — Response and approval

**Modules:** `src/response/`, `src/models/response_action.py`

Turns a verdict into containment, under a policy that keeps a human on anything
with a blast radius (issues #116, #117).

- **`recommend_actions`** maps a verdict to proposed containment. Only
  `escalate` proposes anything; targets are read from structured alert fields,
  never from model prose, so a prompt-injected "block 10.0.0.1" has nothing to
  attach to.
- **Risk tiers** decide who may authorise. LOW (blocking an external address,
  any rollback) may run under policy; HIGH (isolating a host, disabling an
  account, blocking an internal address) always waits for a named human. A
  low-confidence or guard-flagged verdict requires approval *even at LOW tier*.
- **`AssetAllowlist`** refuses protected targets outright — domain controllers,
  the machine Heimdall runs on, loopback ranges, break-glass accounts —
  regardless of verdict or approval.
- **`ApprovalGate`** is the only path to execution. It checks for an approval in
  the append-only audit log rather than in the request object, so a caller
  holding a mutated request cannot get past it. Unanswered requests expire and
  do not run.
- **`AuditLog`** is append-only and hash-chained: each record's hash covers the
  previous record's, so editing or removing one invalidates the rest.
  Tamper-*evident*, not tamper-proof.
- **`ResponseBackend`** is the seam to a real system. `SimulatedBackend` is the
  default everywhere and touches nothing outside a local database.

### Layer 9 — Evaluation and robustness

**Modules:** `src/baseline/`, `src/evaluation/`

The layer that decides whether any of the above is worth deploying.

- **`src/baseline/rules.py`** is a deliberately ordinary rule-based SOC baseline
  to measure against (issue #119). It imports nothing from the detection or
  reasoning layers, enforced by a test.
- **`src/evaluation/comparison.py`** replays identical labelled streams through
  the baseline and Heimdall, recording each step to the real hash-chained audit
  log and recomputing every latency by reading that log back.
- **`src/evaluation/robustness_cases.py`** holds 25 adversarial and
  degraded-data cases (issue #122). The same objects are run by
  `tests/robustness/` and by the report generator, so a report cannot claim a
  protection the test suite does not exercise.

---

## Data flow (end-to-end)

```
Wazuh alert file
      │
      ▼
AlertFileReader ──► TI enrichment ──► Alert{} ──► Postgres (AlertStore)
                                           │
                                           ▼
                                    IngestNode (graph)
                                           │
                                           ▼
                                    DetectNode ──► ThreatClassification{}
                                           │
                                           ▼
                                    ExplainNode ──► FeatureAttribution[] + narrative
                                           │
                                           ▼
                                    ReasonNode ──► TriageResult{}
                                           │                │
                                    benign ≥ 0.85?    hallucination?
                                           │                │
                                     ┌─────┘         ConflictStore
                                     ▼
                              ForensicsNode ──► ForensicReport{}
                                     │
                                     ▼
                               ReportNode ──► results/<inv-id>.json
                                     │
                                     ├──────────────► NLI renders panels to terminal
                                     ▼
                           recommend_actions() ──► RecommendedAction[]
                                     │
                                     ▼
                              AssetAllowlist ──► protected? refuse
                                     │
                                     ▼
                               ApprovalGate
                            ┌────────┴────────┐
                       LOW tier           HIGH tier
                     auto-approve      wait for a human
                            │                 │
                            └────────┬────────┘
                                     ▼
                           ResponseBackend ──► ActionResult{}
                                     │
                                     ▼
                         AuditLog (append-only, hash-chained)
                                     │
                                     ▼
                              rollback on close
```

At every stage, intermediate outputs are persisted. An analyst can inspect not just the final verdict but every step that produced it.

Nothing in the response half of that diagram runs without either a policy
decision or a human one, and both are recorded.

---

## Integration points — SIEM, SOAR, EDR

*Issue #121 (TG#6). Full payload schemas and configuration: `docs/integrations.md`.*

Heimdall is not a destination. It sits between a SIEM and the people who act on
it, which gives it four edges — two inbound, two outbound.

```
          ┌──────────────────────────── SIEM / EDR ────────────────────────────┐
          │  Wazuh manager                                                     │
          │    • alerts.json            ──(1) alerts in ──┐                    │
          │    • agent telemetry                          │                    │
          │    • osquery / journalctl                     │                    │
          │                                               │                    │
          │  Wazuh agents  ◀──(4) active response out ────┼────┐               │
          └───────────────────────────────────────────────┼────┼───────────────┘
                                                          │    │
                                                          ▼    │
   ┌──────────────────────────────── Heimdall ─────────────────┼───────────────┐
   │                                                            │              │
   │  AlertFileReader ─▶ detection (CNN/LSTM) ─▶ XAI ─▶ LLM triage              │
   │       (1)                                            │                    │
   │                                                      ▼                    │
   │                                            recommend_actions()            │
   │                                                      │                    │
   │                                                      ▼                    │
   │                                              ApprovalGate                 │
   │                                              ├─ LOW tier ─▶ execute ──────┘
   │                                              │              (4)           │
   │                                              └─ HIGH tier ─▶ wait          │
   │                                                      │                    │
   │                                     ┌────────────────┴──────────┐         │
   │                                     ▼                           ▼         │
   │                            AuditLog (hash-chained)      WebhookPublisher  │
   │                                                                 │ (2)     │
   │                            ApprovalGate.approve() ◀─────┐       │         │
   │                                      ▲                  │ (3)   │         │
   └──────────────────────────────────────┼──────────────────┼───────┼─────────┘
                                          │                  │       ▼
          ┌───────────────────────────────┼──────────────────┼──────────────────┐
          │  SOAR (Shuffle / TheHive / n8n, on-premises)     │                  │
          │                                                  │                  │
          │  (2) incident.detected      ◀─── signed JSON ────┘                  │
          │      approval.requested                                             │
          │                                                                     │
          │  (3) POST /approvals/{id}/decision ──── bearer token ───────────────┘
          └─────────────────────────────────────────────────────────────────────┘
```

| Edge | Direction | Mechanism | Module |
|---|---|---|---|
| (1) SIEM in | Wazuh → Heimdall | `alerts.json` tail, inode + hash rotation detection | `src/wazuh/client.py` |
| (2) SOAR out | Heimdall → SOAR | HTTP POST, JSON envelope, HMAC-SHA256 signed | `src/integrations/webhook.py` |
| (3) Approval in | SOAR → Heimdall | `POST /approvals/{request_id}/decision`, bearer token | `src/api/approvals.py` |
| (4) EDR out | Heimdall → Wazuh agents | `PUT /active-response` on the manager | `src/response/backend.py` |

**(1) SIEM and EDR telemetry in.** Unchanged from Layer 1. Alerts are read from
the manager's `alerts.json` rather than the REST API, which does not expose
alert data; agent telemetry from osquery and journalctl arrives the same way.

**(2) Incident and approval events out.** `WebhookPublisher` emits
`incident.detected` and `approval.requested` as a generic signed JSON envelope.
Three properties are enforced rather than documented: it refuses to publish
without a signing secret, it refuses a destination outside the private-network
boundary, and a delivery failure is reported rather than raised — a SOAR being
down is not a reason to stop containing an intrusion. The raw SIEM document
(`full_log`) is deliberately excluded from the payload.

**(3) Approval decisions in.** The approval gate assumes a human at a terminal;
this is the path for one working inside a SOAR instead. Bearer token, compared
in constant time, against `APPROVAL_API_TOKEN`. An unset token means the
endpoint accepts nothing — the default posture of an unconfigured deployment is
that the door is shut. The deciding actor is required and recorded, because
"approved by api" does not answer "who isolated that host".

**(4) Active response out.** `WazuhActiveResponseBackend` implements the same
`ResponseBackend` interface as `SimulatedBackend`, so it is a drop-in rather
than a separate path. It routes each verb to the agent that should act —
`isolate_host` to the agent registered under that hostname, `block_ip` to the
configured firewall agent, `disable_account` to the configured directory agent —
and **refuses rather than guessing** when that agent is unknown or
unconfigured.

Two limitations stated plainly. Wazuh's active-response API is fire and forget:
a success means the manager queued the command, not that the host is off the
network, so idempotency is answered from local containment state rather than
from the remote system. And host isolation has no bundled Wazuh script, so
`heimdall-isolate` must be added to the manager's `ossec.conf` by a deployment
that wants it; an unmapped verb is refused.

Every outbound call here is subject to `NetworkGuard` (`src/security`). Wazuh
and an on-premises SOAR are private-network destinations, which the guard
allows; nothing in this layer adds an internet destination.

---

## Key design decisions

| Decision | Rationale |
|---|---|
| Local-only LLM inference via Ollama | Security incident data cannot leave the network |
| File-based alert ingestion (not Wazuh REST API) | The REST API does not expose alert data; the indexer (OpenSearch) is too RAM-heavy for target hardware |
| Rotation detection by inode + hash, not inode alone | Freed inodes can be reused immediately on tmpfs; inode-only check was a real bug found during M1 verification |
| BENIGN_SKIP_CONFIDENCE = 0.85 | Cost of missing a real incident >> cost of running unnecessary forensics |
| Separate `AntaresClient` from `LLMClient` | Antares uses a multi-turn chat-template + tool-call loop; the shape does not fit `LLMClient.generate()` |
| Third model role for hallucination guard | Antares is narrow-purpose (CWE localisation); it cannot produce a triage arbitration verdict |
| SQLite checkpoint for LangGraph | Zero-config durability in persistent user state directory (`~/.local/state/heimdall/` or `%LOCALAPPDATA%\heimdall\`, overridable via `CHECKPOINT_DB_PATH`); interrupted investigations resume across reboots |
| Containment is proposed by the system and approved by a human | Automated remediation in a security context needs a validation level this project does not claim. Risk-tiered approval (issues #116, #117) is the compromise: the system proposes with justification, LOW-tier actions may run under policy, and anything that can cause an outage waits for a person. Every decision is recorded in a hash-chained log. |
| `SimulatedBackend` is the default containment backend everywhere | A demo, a test or a CI run must not be able to change a real firewall. Touching a real system requires explicitly configuring `WazuhActiveResponseBackend` (issue #121). |
| A SOAR is treated as on-premises, not as a third party | Integrating one does not widen `ALLOWED_EXTERNAL_HOSTS`, which stays the three threat-intel providers. Incident data stays inside the network boundary, consistent with local-only LLM inference. |

---

## Implementation status

| Layer | Module | Status |
|---|---|---|
| Data collection | `src/wazuh`, `src/network`, `collectors/`, `src/threat_intel` | ✅ Complete |
| Threat detection | `src/detection`, `src/api` | ✅ Complete |
| Explainable AI | `src/xai` | ✅ Complete |
| LLM reasoning | `src/reasoning` | ✅ Complete (M4) |
| Forensic investigation | `src/forensics`, `disk_forensics.py` | ✅ Complete (M5) |
| Orchestration | `src/orchestration` | ✅ Complete (M6) |
| NLI / terminal interface | `src/cli`, `src/soc_agent`, `agent/` | ✅ Complete |
| Response and approval | `src/response`, `src/models/response_action.py` | ✅ Complete (#116, #117) |
| Integration adapters | `src/integrations`, `src/api/approvals.py`, `WazuhActiveResponseBackend` | ✅ Complete (#121). The Wazuh backend is tested against a mocked manager, not a live one. |
| MITRE ATT&CK mapping | `src/mitre`, `src/models/mitre.py` | ✅ Complete (#120) |
| Evaluation harness | `src/baseline`, `src/evaluation/comparison.py` | ✅ Complete (#119). Results are synthetic-data only; the Heimdall arm's detection quality is provisional without a recorded live run. |
| Robustness suite | `src/evaluation/robustness_cases.py`, `tests/robustness/` | ✅ Complete (#122). 23 of 25 cases pass; the 2 live-model cases have not been run. |
| Attack scenarios | `scripts/enterprise_event_generator/scenarios.py` | ✅ Complete (#118, #119). All five scenarios carry ground-truth labels. |
| End-to-end demo | `scripts/run_attack_demo.py`, `docs/demo_script.md` | ✅ Complete (#123), except the screen recording, which is not committed. |

### Not built, and not claimed

Listed so the table above cannot be read as covering them:

| | Status |
|---|---|
| Live Wazuh active response | Never exercised against a real manager. Host isolation also needs a `heimdall-isolate` script added to `ossec.conf`; there is no bundled one. |
| Role-based access control | None. The audit log records who *claimed* to approve an action, not an authenticated identity; the inbound API has one shared token. |
| Live-model adversarial testing | The two live prompt-injection cases need a reachable Ollama and did not run in the committed results. |
| Measured LLM cost | Token volume per investigation is not measured, so no cost-per-investigation figure exists. |
| Gradient-based evasion testing | The evasion cases perturb synthetic feature vectors, not captured attack traffic. |
| Audit log retention policy | None. |

---

## Challenge deliverables

| Note | File |
|---|---|
| Adversarial robustness | `docs/challenge/adversarial-robustness.md` |
| AI governance | `docs/challenge/ai-governance.md` |
| Business value | `docs/challenge/business-value.md` |

Supporting evidence: `results/comparison.md` (quantified against a rule-based
baseline), `results/robustness.md` (25 adversarial cases), `docs/demo_script.md`
(the five-minute walkthrough), `docs/baseline.md`, `docs/integrations.md`.
