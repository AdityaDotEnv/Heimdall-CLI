# Design Document

This document captures the architectural decisions, trade-offs, and reasoning behind how this project is structured. It is intended for contributors and reviewers who want to understand not just what the system does, but why it was built the way it was.

---

## Terminal UI aesthetics ⬅ read this first

This section is the highest-priority design constraint in the entire document. Every contributor touching the interface must read and follow it. Consistency here is non-negotiable — the terminal is the only face this system has, and it must feel cohesive, intentional, and professional across every output it produces.

The reference aesthetic is a dark, focused security tool. Think the Metasploit console, or a well-configured Neovim. Not a flashy hacker movie terminal, not a plain scrolling log dump. Calm, information-dense, and purposeful.

---

### Colour palette

The entire interface uses a fixed set of semantic colours. These are applied via Rich's colour system and must not be used interchangeably — each colour carries meaning and using it for anything else breaks the visual language.

| Role                 | Colour | Rich name      | Used for                                                          |
| -------------------- | ------ | -------------- | ----------------------------------------------------------------- |
| Critical / malicious | Red    | `bright_red`   | CRITICAL severity alerts, malicious verdicts, errors              |
| High severity        | Orange | `dark_orange`  | HIGH severity alerts, warnings, conflicts                         |
| Medium severity      | Yellow | `yellow`       | MEDIUM severity alerts, caution states                            |
| Safe / benign        | Green  | `green`        | Benign verdicts, successful operations, confirmed safe            |
| Information          | Cyan   | `cyan`         | Informational output, pipeline stage headers, timestamps          |
| Muted / secondary    | Grey   | `grey58`       | Secondary metadata, file paths, raw values, less important detail |
| Accent / prompt      | White  | `bright_white` | The prompt itself, primary labels, panel titles                   |
| System messages      | Blue   | `steel_blue`   | Agent internal messages, status updates, progress                 |

Background is always terminal default (effectively black). Never set an explicit background colour on any output element. The contrast between the terminal background and coloured foreground text is the visual foundation — do not break it.

---

### Typography and text rules

The terminal font is whatever the user has set — we do not control it and we do not try to. All layout and spacing decisions must work in a standard monospace font at 80 columns minimum, 120 columns ideal.

**Bold is used for exactly three things:** panel titles, field labels (the key in a key-value pair), and severity badges. Nothing else. If you find yourself bolding something for emphasis in a paragraph, rewrite the paragraph instead.

**Italics are used for exactly one thing:** the reasoning trace output from the LLM, to visually distinguish the model's words from the system's words.

**All-caps is never used.** Status words like CRITICAL, HIGH, BENIGN are rendered in their natural case with a colour badge, not shouted in uppercase.

---

### Layout components

These are the only layout primitives used throughout the interface. Do not invent new ones.

**The prompt line** is the only interactive element. It is always at the bottom of the visible output, prefixed with the agent name and current context in muted grey, followed by a bright white `>` character. Example:

```
[soc-agent | 3 active alerts] >
```

**Panels** wrap any multi-field output — alert details, forensic reports, LLM reasoning. Every panel has a title in bright white, a single-line border in grey, and left-padded content inside. Panels never nest. If you need hierarchy inside a panel, use indentation and a muted grey label, not another panel.

**Tables** are used only for listing multiple items of the same type — alert listings, IOC tables, feature importance rankings. Tables have a header row in bold white, a thin grey border, and alternating row colours are never used. Keep tables to a maximum of six columns. If you need more columns, you are displaying too much at once — split the view or summarise.

**Progress indicators** use Rich's spinner for operations with unknown duration (LLM inference, forensic scans) and a progress bar for operations with known steps (pipeline stages). The spinner label describes what is happening in plain English, present tense: "Reasoning through alert..." not "LLM_INFERENCE_IN_PROGRESS".

**Inline badges** are short coloured words used for severity and verdict. They sit inline with other text, not in their own line. A badge is always one word. Examples: `[CRITICAL]` in bright red, `[BENIGN]` in green, `[CONFLICT]` in orange. The brackets are part of the badge and are rendered in the same colour.

---

### Information hierarchy per alert

When the agent surfaces an alert, the output follows a strict top-to-bottom hierarchy. Every alert display follows this order without exception:

1. Alert ID, timestamp, and source host — one line, muted grey
2. Severity badge and verdict badge — one line, coloured
3. One-sentence plain-English summary of what happened — bright white
4. Detection confidence score — one line, muted
5. Top three explanation features — indented, with directional arrows (↑ increases risk, ↓ decreases risk)
6. LLM triage verdict and recommended action — inside a panel, italic reasoning trace below
7. Forensics status — only shown if forensics was triggered

Information that is not in this hierarchy belongs in a separate view accessed by a follow-up query, not appended to the default alert display. The analyst sees what they need to make a triage decision first, and can ask for more detail explicitly.

---

### Writing style for system messages

All text the system produces — status messages, error messages, explanations, report summaries — follows these rules.

Use plain English, present or past tense. "Detection complete. CNN classified this flow as malicious with 94% confidence." Not "DETECTION_COMPLETE: CNN_MODEL returned MALICIOUS (conf=0.94)".

Never use technical internal names in user-facing output. The analyst sees "detection model" not "CNN_CICIDS_v2". They see "reasoning engine" not "DeepSeek-R1-67B-Q4_K_M". Internal names live in logs, not in the interface.

Error messages say what happened and what the analyst should do next. "Could not reach the inference server. Check that Ollama is running with `ollama serve`." Not "ConnectionRefusedError: [Errno 111]".

Progress messages use the -ing form. "Analysing alert..." "Running memory forensics..." "Generating report..." They end with an ellipsis, never a full stop.

Completion messages use past tense. "Analysis complete." "Forensic report generated." "No threats detected." They end with a full stop.

---

### What is never shown in the terminal

Raw JSON or Python objects. If the system needs to show structured data, it renders it as a table or a panel, never as a raw dict dump.

Stack traces. Errors are caught, logged to file, and surfaced to the analyst as a clean one-line message. The log file path is shown so they can dig in if needed.

Model weights, token counts, or inference latency unless the analyst explicitly requests diagnostic output with a `--verbose` flag.

LLM prompt templates. The analyst interacts with the agent's conclusions, not its internal instructions.

Streaming token output. LLM responses are buffered and displayed complete, with a spinner while waiting. Watching tokens appear one by one looks impressive for five seconds and becomes exhausting during a real investigation.

---

## Guiding principles

**Local first.** Every component that touches alert data runs on-premises. The threat intelligence enrichment queries are the only intentional outbound calls, and these can be disabled. This is a hard constraint, not a preference — security incident data cannot be sent to third-party APIs.

**Explainability over raw accuracy.** A detection system that says "malicious" with no justification is of limited use to an analyst. Every decision this system makes must be accompanied by a human-readable explanation of why. We accept a marginal accuracy trade-off to maintain this.

**Terminal as the interface.** This is not a web application. The terminal interface keeps the system lightweight, scriptable, and accessible over SSH. It also keeps the scope honest — we are building an agent, not a dashboard.

**Layers are independently testable.** Each layer (collection, detection, explanation, reasoning, forensics) can be developed, tested, and evaluated in isolation. No layer should have a hard dependency on the internal implementation of another — only on the data contracts between them.

---

## System layers and their responsibilities

### Data collection layer

Responsible for ingesting raw events from the environment and normalising them into a consistent Alert format that the rest of the system can reason about. This layer owns the translation from the messy, heterogeneous world of real security data into structured objects.

Wazuh is used as the primary SIEM integration point rather than building a custom log aggregator. This is a deliberate scope decision — Wazuh is mature, widely deployed, and handles the hard parts of log normalisation already. The collection layer wraps it rather than reimplementing it.

Threat intelligence enrichment happens at this layer, not later. By the time an alert reaches the detection layer it already carries external context (known malicious IPs, domain reputation scores) as part of the alert object itself.

### Threat detection layer

Responsible for classifying whether an alert or network flow represents a genuine threat. Two model architectures are used for different reasons.

The CNN operates on network traffic features and is well suited to pattern recognition across fixed-length feature vectors — it sees the shape of traffic rather than its sequence. The LSTM operates on sequences of log events and captures temporal patterns that a single-event classifier would miss — a single failed login is noise, twenty failed logins from the same source over five minutes is a pattern.

Both models are trained on publicly available labelled datasets (CICIDS2017 and NSL-KDD) so results are reproducible and comparable against published baselines. Neither model is a black box to the system — their outputs feed directly into the explanation layer.

The detection layer exposes a single inference endpoint. Upstream layers do not know or care which model produced a classification — they receive a ThreatClassification object with a verdict, confidence score, and the raw feature contributions needed by the explainer.

### Explainable AI layer

Responsible for turning model outputs into justifications that a human analyst can read, trust, and act on. This layer exists because a confidence score alone does not build analyst understanding — it just moves the trust problem one level up.

SHAP is used for the CNN because it provides globally consistent feature attributions grounded in game theory, and because the CNN's fixed input structure makes it straightforward to apply. LIME is used for the LSTM because it generates locally faithful explanations by approximating the model behaviour around a specific prediction, which suits the variable-context nature of sequence data.

The output of this layer is always natural language. "Alert triggered primarily because of 47 failed authentication attempts in 90 seconds from 192.168.1.45, a known Tor exit node" is more useful than a bar chart of SHAP values, though the raw values are also preserved for analysts who want them.

### LLM reasoning layer

Responsible for synthesising everything the previous layers have produced into a triage decision and recommended action. This is the layer that most closely replicates what a Tier 1 analyst actually does when they sit down with an alert.

The reasoning follows Kersten et al.'s four-stage triage model: assess relevance, check alert history, correlate with related logs, extract indicators of compromise. This is implemented as a chain-of-thought prompt that walks the model through each stage explicitly rather than asking for a verdict directly. The intermediate reasoning steps are preserved and surfaced to the analyst.

Two models are used: a primary model for the initial reasoning pass and a validator model for a narrower, specialised check. When they disagree, the conflict is flagged and escalated to the analyst rather than resolved automatically. This is a deliberate conservatism — in a security context, a disagreement between models is itself a signal worth investigating.

Models run locally via Ollama, chosen to run entirely on normal laptop hardware rather than requiring GPU/server-class infrastructure — an earlier version of this document described DeepSeek-R1 and Llama 3.3 70B as the intended primary models "on more capable hardware"; that two-tier plan was dropped in favour of committing to the laptop-only target outright. The primary model is Phi-4-mini (`phi4-mini`), used for general triage reasoning and cross-alert correlation (see `CampaignCorrelator`). The validator is not a second general-purpose model — it's Antares-350M (`cisco-antares-350m`), a small model from Cisco Foundation AI's Antares family, purpose-trained for one narrow task: given a CWE identifier and description, explore a repository through a read-only terminal and localize which files contain the vulnerability. `LLMClient` handles the general prompt-in/text-out calls to either model by name; `AntaresClient` drives Antares' own multi-turn terminal-agent loop separately, since that interaction (chat-template prompting, `<think>`/`<tool_call>` parsing, sandboxed command execution, a 15-call budget) doesn't fit the shape `LLMClient.generate()` and the primary model use.

**Response validation / hallucination guard** (issue 18) is a separate, *third* model role from either of the above — Antares can't produce a triage arbitration verdict (it's narrow-purpose), so it isn't reused for this. `HallucinationGuard` cross-checks the primary model's triage verdict against the CNN/LSTM detection layer's classification for the same alert (not against Antares), flags disagreement as a conflict, and independently re-checks every IOC the primary model claims to have extracted against the source data it was given, catching fabricated indicators the lighter grounding check already embedded in `AlertTriager` might miss. When either check fires, a configurable secondary validator model (`Settings.llm_secondary_validator_model`) is asked to arbitrate. The issue names Llama 3.3 70B as the reference model for this role; that doesn't fit the laptop-only hardware target any more than it did for the primary/validator pair above (see the DeepSeek-R1/Llama-3.3-70B note two paragraphs up), so in practice this setting should point at whatever model the machine running the guard can actually serve — a smaller Llama 3.x variant, a teammate's GPU-backed Ollama instance, or disabled outright via `llm_secondary_validation_enabled: false` where a third model isn't feasible at all. Every conflict (verdict disagreement or hallucinated IOC) is persisted with the full triage prompt and response via `ConflictStore`, so a flagged case is fully auditable after the fact — this is what "escalated to the analyst" means concretely: a queryable audit log, not just a log line.

### Forensic investigation layer

Responsible for deep investigation when the reasoning layer determines that an alert warrants it. This layer is not triggered for every alert — only for those where the LLM reasoning produces a high-confidence malicious verdict or flags a potential attack campaign.

Memory forensics uses Volatility3 because it is the most widely used open-source memory analysis framework, has strong plugin support for the artefacts we care about (running processes, network connections, injected code, unsigned modules), and produces structured output that can be parsed programmatically.

Disk forensics uses Autopsy-CLI for similar reasons. The goal is not to replicate a full DFIR workflow but to automate the first thirty minutes of an investigation — the parts that are procedural and repeatable.

The output of this layer is a structured forensic report containing an executive summary, a chronological attack timeline, extracted indicators of compromise, and recommended remediation steps. The executive summary is generated by the LLM reasoning layer given the raw forensic findings as input.

### Orchestration layer

Responsible for coordinating the above layers into a coherent workflow. LangGraph manages the state machine — each alert moves through a defined sequence of nodes, with conditional edges that determine whether forensics is triggered, whether conflicts are escalated, and whether the pipeline should wait for analyst input at any point.

CrewAI defines specialised agent roles within the pipeline. This separation exists because different stages of the pipeline have different priorities — the detection agent optimises for speed and recall, the analysis agent optimises for precision and explainability, the forensics agent optimises for completeness. Keeping them as distinct roles makes the system easier to reason about, test, and extend.

### Natural language interface

Responsible for translating analyst intent into pipeline actions and presenting results in a readable format. The interface is a terminal REPL built with prompt_toolkit for input handling and Rich for output rendering.

The interface is deliberately simple. It is not a chatbot with open-ended conversation — it is a structured query interface that understands a defined set of intents (explain this alert, list recent alerts, run investigation, show report) and routes them to the appropriate pipeline component. Free-form questions are passed to the LLM reasoning layer with the current alert context.

---

## Data flow

An alert enters the system through the collection layer, is enriched with threat intelligence, and is stored with a timestamp. The detection layer classifies it and the explanation layer justifies the classification. The reasoning layer reads both and produces a triage verdict. If the verdict crosses the configured threshold, the forensics layer runs automatically. The resulting report is stored and surfaced through the interface.

At every stage, the intermediate outputs are persisted. An analyst can inspect not just the final verdict but every step that led to it.

---

## What we deliberately did not build

A web UI. The scope and hardware constraints make this unnecessary, and a terminal interface is more appropriate for the target user.

A custom log aggregator. Wazuh already solves this well. Wrapping it is more valuable than reimplementing it.

A real-time streaming pipeline. Alerts are polled on a configurable interval. True streaming would require infrastructure (Kafka, Flink) that is out of scope for this project and this hardware.

Support for Windows hosts as the agent runtime. The forensic tools and system integrations assume a Linux environment. Analysing Windows artefacts (memory images, registry hives) is fully supported — running the agent itself on Windows is not.

---

## Known limitations

The LLM reasoning layer is constrained by available hardware. Smaller quantized models produce adequate results for triage but will miss nuance that larger models catch. This is documented as a deployment constraint, not a design flaw.

The forensics layer assumes that memory images and disk images are already available. Automated acquisition from live hosts is out of scope for Phase 1.

The system has no active response capability — it recommends actions but does not take them. This is intentional. Automated remediation in a security context carries significant risk and requires a level of validation beyond this project's scope.

**Implementation status note:** the "Data flow" section above is now implemented by the orchestration layer. The LangGraph state machine (`src/orchestration/graph.py`) runs `ingest -> detect -> explain -> reason -> [forensics] -> report`; `src/orchestration/factory.py` wires the real components; and an alert is driven through on demand via `python -m src.orchestration.run --alert <file>` or the live chat REPL (`python -m src.cli --live`, then `investigate alert-<id>`). The LLM triage step reasons over the detector's output, and the hallucination guard cross-checks the verdict against the CNN/LSTM classification. What is **not** yet built is the *continuous* form of the data flow: `agent/__main__.py` is still a placeholder, so nothing yet polls Wazuh and auto-investigates new alerts without an operator asking. Treat the pipeline as on-demand, not autonomous. See README.md's "End-to-end pipeline" section for the operational detail.

---

## Decisions still open

Whether to persist the LLM conversation history across sessions or treat each triage as stateless. Stateful conversations allow richer follow-up queries but complicate the context window management.

Whether the hallucination guard should block the pipeline or only flag the conflict. Currently it flags and escalates — blocking would reduce false negatives but increase analyst interruptions.

The exact threshold for triggering automatic forensic investigation. Too low and the forensics layer runs constantly and slows everything down. Too high and serious incidents get missed. This will be tuned empirically during Phase 2 evaluation.
