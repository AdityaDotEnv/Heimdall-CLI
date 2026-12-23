#!/usr/bin/env python3
"""Build the Heimdall-CLI command guidebook as a PDF.

The prose companion to ``docs/command_guidebook.md``: every command across the
three surfaces -- the operational launcher, the analyst REPL, and the
evaluation runner -- from starting the system to shutting it down.

Shares its visual language with ``build_presentation_pdf.py`` so the two
documents read as one set.

    python scripts/build_guidebook_pdf.py [-o OUTPUT.pdf]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reportlab.lib import colors  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.units import mm  # noqa: E402
from reportlab.platypus import (  # noqa: E402
    BaseDocTemplate,
    Frame,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
)

from build_presentation_pdf import (  # noqa: E402
    ACCENT,
    MUTED,
    NAVY,
    RULE,
    S,
    bullets,
    para,
    table,
)

TITLE = "Heimdall-CLI"
SUBTITLE = "Command Guidebook — every command, from startup to shutdown"

# Column widths used repeatedly; the content frame is 174 mm wide.
W_CMD = 46 * mm
W_REST = 128 * mm


def mono(text: str) -> Paragraph:
    return Paragraph(text, S["mono"])


def story() -> list:
    f: list = []

    # ── Cover ───────────────────────────────────────────────────────────────
    f.append(Spacer(1, 46 * mm))
    f.append(Paragraph(TITLE, S["title"]))
    f.append(Paragraph(SUBTITLE, S["subtitle"]))
    f.append(Spacer(1, 4 * mm))
    f.append(para(
        "Heimdall has three command surfaces, and they do not overlap. Knowing which one you "
        "are on answers most questions about what a command will do."
    ))
    f.append(table([
        ["Surface", "What it is", "Use it for"],
        ["<font face='Courier'>./Heimdall-CLI.sh</font>", "Operational launcher",
         "Starting the analyst REPL"],
        ["<font face='Courier'>heimdall&gt;</font> prompt", "The REPL itself (21 commands)",
         "Doing the actual SOC work"],
        ["<font face='Courier'>./scripts/hx</font>", "Evaluation runner",
         "Tests, benchmarks, release evidence"],
    ], [46 * mm, 56 * mm, 72 * mm]))
    f.append(Spacer(1, 10 * mm))
    f.append(Paragraph(
        "Sections: 1 Starting up · 2 The analyst prompt · 3 Shutting down · "
        "4 Evaluation and evidence · 5 Quick reference · 6 Troubleshooting", S["caption"]))
    f.append(PageBreak())

    # ── 1. Starting up ──────────────────────────────────────────────────────
    f.append(Paragraph("1. Starting up", S["h1"]))

    f.append(Paragraph("1.1 ./Heimdall-CLI.sh — the analyst REPL", S["h2"]))
    f.append(para(
        "Bootstraps the virtual environment, checks model checkpoints, starts Ollama if it is "
        "not already running, begins Wazuh ingestion, and opens the analyst prompt."
    ))
    f.append(table([
        ["Flag", "Purpose"],
        ["<i>(none)</i>", "Normal interactive launch"],
        ["<font face='Courier'>--check</font>",
         "Validate the installation and exit. Run this first on a new machine."],
        ["<font face='Courier'>--no-wazuh</font>",
         "Start without Wazuh ingestion — useful when the SIEM is down"],
        ["<font face='Courier'>--offline</font>",
         "Never download anything at startup; fail if a dependency or model is missing. To "
         "disable threat-intel lookups, set <font face='Courier'>TI_ENABLED=false</font>."],
        ["<font face='Courier'>--gui</font>", "Open the web dashboard instead of the REPL"],
        ["<font face='Courier'>--help</font>", "Usage summary"],
    ], [W_CMD, W_REST]))

    f.append(Paragraph("1.2 ./Heimdall-GUI.sh — the dashboard alone", S["h2"]))
    f.append(table([
        ["Flag", "Purpose"],
        ["<i>(none)</i>", "Start the backend and serve the dashboard at "
                          "<font face='Courier'>http://127.0.0.1:8000</font> (or port 5173 if "
                          "the frontend has not been built)"],
        ["<font face='Courier'>--check</font>", "Validate GUI prerequisites and exit"],
        ["<font face='Courier'>--api-only</font>",
         "Start only the FastAPI backend on port 8000, no frontend"],
        ["<font face='Courier'>--offline</font>", "Never download anything at startup"],
    ], [W_CMD, W_REST]))

    f.append(Paragraph("1.3 Environment overrides", S["h2"]))
    f.append(para(
        "A wrong value here is the usual reason a dashboard shows zero alerts."
    ))
    f.append(table([
        ["Variable", "Default", "Effect"],
        ["<font face='Courier'>POSTGRES_DSN</font>", "from <font face='Courier'>.env</font>",
         "Which alert store to read. Setting it to "
         "<font face='Courier'>sqlite:///alerts.db</font> points at a <i>different, probably "
         "empty</i> database than the configured Postgres."],
        ["<font face='Courier'>HEIMDALL_DEMO</font>", "unset",
         "<font face='Courier'>1</font> starts the REPL in demo mode. It does not affect the "
         "dashboard; for demo data there, set <font face='Courier'>POSTGRES_DSN=sqlite:///alerts-demo.db</font>."],
        ["<font face='Courier'>HEIMDALL_API_HOST</font><br/>"
         "<font face='Courier'>HEIMDALL_API_PORT</font>",
         "<font face='Courier'>127.0.0.1</font><br/><font face='Courier'>8000</font>",
         "Backend bind address"],
        ["<font face='Courier'>HEIMDALL_GUI_PORT</font>", "<font face='Courier'>5173</font>",
         "Dashboard port"],
        ["<font face='Courier'>HEIMDALL_API_BASE</font>",
         "<font face='Courier'>http://127.0.0.1:8000</font>",
         "Where the dev frontend proxies API calls"],
    ], [44 * mm, 36 * mm, 94 * mm]))

    f.append(PageBreak())

    # ── 2. The analyst prompt ───────────────────────────────────────────────
    f.append(Paragraph("2. The analyst prompt", S["h1"]))
    f.append(para(
        "21 commands in five groups. <font face='Courier'>help</font> lists them; "
        "<font face='Courier'>help &lt;command&gt;</font> explains one. Anything that is not a "
        "command is treated as a natural-language question and sent to the SOC analyst model — "
        "but a near-miss on a real command (<font face='Courier'>alert</font>, "
        "<font face='Courier'>investigte</font>) gets a did-you-mean instead of a model call."
    ))

    f.append(Paragraph("2.1 Alerts", S["h2"]))
    f.append(table([
        ["Command", "What it does"],
        ["<font face='Courier'>alerts [count|all] [filters]</font>",
         "List stored alerts. Filters combine with AND. "
         "<font face='Courier'>--severity</font> takes a comma-separated list; "
         "<font face='Courier'>--since</font> takes a duration "
         "(<font face='Courier'>30m</font>, <font face='Courier'>1h</font>, "
         "<font face='Courier'>7d</font>) compared in UTC. The header reports how many alerts "
         "<i>matched</i>, not how many are on screen. "
         "<font face='Courier'>alerts all</font> has no limit."],
    ], [W_CMD, W_REST]))
    f.append(mono(
        "alerts [count|all] [--severity c,h] [--source wazuh] [--host h]<br/>"
        "&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; [--user u] [--source-ip ip] [--rule id] "
        "[--since 1h] [--offset n]<br/><br/>"
        "alerts 100<br/>"
        "alerts --severity critical,high --since 24h<br/>"
        "alerts --host web-01 --offset 50"))

    f.append(Paragraph("2.2 Investigation", S["h2"]))
    f.append(table([
        ["Command", "What it does"],
        ["<font face='Courier'>explain &lt;alertID&gt; [--refresh]</font>",
         "Plain-language reading of one alert. <b>Cheap</b> — no forensics, no investigation. "
         "Every line is labelled by provenance: <i>(observed)</i> read from the alert, "
         "<i>(derived)</i> a detector output, <i>(model)</i> a language model's judgement. "
         "<font face='Courier'>--refresh</font> ignores any stored investigation."],
        ["<font face='Courier'>investigate &lt;alertID&gt;<br/>[--memory p] [--disk p]</font>",
         "The full graph: ingest → enrich → detect → explain → reason → forensics → respond → "
         "report. <b>Expensive</b> — spends model calls and may acquire evidence. "
         "<font face='Courier'>--memory</font> / <font face='Courier'>--disk</font> attach "
         "images for the forensics node."],
        ["<font face='Courier'>forensics &lt;alertID&gt;</font>",
         "Show forensic findings already recorded. Acquires nothing new."],
        ["<font face='Courier'>report &lt;alertID&gt;</font>",
         "Re-render the investigation report."],
        ["<font face='Courier'>respond &lt;alertID&gt;<br/>[--recommend] [--dry-run]</font>",
         "Severity-driven response plan. <b>Executes nothing.</b> Critical and high get "
         "recommendations unprompted; medium needs <font face='Courier'>--recommend</font>; low "
         "produces none by design. Each carries its ATT&amp;CK reference, supporting evidence, "
         "operational cost, and whether a human must authorise it."],
    ], [W_CMD, W_REST]))
    f.append(Paragraph(
        "Rule of thumb: <font face='Courier'>explain</font> before "
        "<font face='Courier'>investigate</font>. One is a question; the other is a commitment.",
        S["caption"]))

    f.append(Paragraph("2.3 System", S["h2"]))
    f.append(table([
        ["Command", "What it does"],
        ["<font face='Courier'>status</font>",
         "Ingestion, database and enrichment detail — describes the running pipeline"],
        ["<font face='Courier'>health</font>",
         "One line per subsystem: ok / unavailable / not configured. This is the "
         "“is Heimdall broken?” command."],
        ["<font face='Courier'>models</font>", "Configured models and whether they loaded"],
        ["<font face='Courier'>sources</font>",
         "Telemetry sources and how many alerts each delivered. Derived from stored data, so a "
         "configured source that delivered nothing is simply absent."],
        ["<font face='Courier'>watch [seconds]</font><br/><i>alias</i> "
         "<font face='Courier'>monitor</font>",
         "Live ingestion feed until Ctrl+C. Ctrl+C returns to the prompt — it does <b>not</b> "
         "exit the application."],
        ["<font face='Courier'>ingest &lt;file|mock&gt;</font>",
         "Manually ingest from a file, or inject one mock alert"],
        ["<font face='Courier'>pending</font>", "Containment actions awaiting approval"],
        ["<font face='Courier'>approve &lt;request_id&gt; [reason]</font>",
         "Approve <b>and execute</b> a pending action"],
        ["<font face='Courier'>reject &lt;request_id&gt; [reason]</font>",
         "Refuse it; nothing executes"],
        ["<font face='Courier'>audit [alertID|verify]</font>",
         "Decision trail. <font face='Courier'>audit verify</font> checks the tamper-evident "
         "hash chain."],
    ], [W_CMD, W_REST]))

    f.append(Paragraph("2.4 Demonstration", S["h2"]))
    f.append(table([
        ["Command", "What it does"],
        ["<font face='Courier'>demo --list</font>",
         "Every scenario with provenance, expected severity, dependencies and duration"],
        ["<font face='Courier'>demo &lt;name&gt; [--live] [--seed n]</font>",
         "Run one through the real pipeline in an <b>isolated</b> database. "
         "<font face='Courier'>--live</font> uses a real model instead of the deterministic "
         "stand-in."],
        ["<font face='Courier'>demo --reset</font>",
         "Clear demo data. Cannot touch operational data."],
        ["<font face='Courier'>mode [normal]</font>",
         "Show the operating mode, or return to normal"],
    ], [W_CMD, W_REST]))
    f.append(para(
        "Scenarios: <font face='Courier'>benign-activity</font>, "
        "<font face='Courier'>brute-force</font>, "
        "<font face='Courier'>phishing-credential</font>, "
        "<font face='Courier'>multi-stage-attack</font>, "
        "<font face='Courier'>ransomware</font>, "
        "<font face='Courier'>forensic-investigation</font>, "
        "<font face='Courier'>degraded-evidence</font>. Demo mode is never entered implicitly: "
        "<font face='Courier'>demo &lt;name&gt;</font> enters it for that run and leaves "
        "afterwards, and nothing a demo writes reaches the operational store."
    ))

    f.append(Paragraph("2.5 Application", S["h2"]))
    f.append(table([
        ["Command", "What it does"],
        ["<font face='Courier'>help [command]</font>", "List commands, or explain one"],
        ["<font face='Courier'>version</font>", "Version, Python, platform, commit"],
        ["<font face='Courier'>quit</font> <i>alias</i> <font face='Courier'>exit</font>",
         "<b>Shut down the agent and its background workers</b>"],
    ], [W_CMD, W_REST]))

    f.append(PageBreak())

    # ── 3. Shutting down ────────────────────────────────────────────────────
    f.append(Paragraph("3. Shutting down", S["h1"]))
    f.append(table([
        ["Situation", "Do this"],
        ["In the REPL", "<font face='Courier'>quit</font> or "
                        "<font face='Courier'>exit</font> — stops background workers cleanly"],
        ["In <font face='Courier'>watch</font>",
         "Ctrl+C returns to the prompt; it does not exit"],
        ["Launcher in foreground", "Ctrl+C — it tears down every process it started"],
        ["Dashboard", "Ctrl+C in its terminal"],
        ["Stray servers",
         "<font face='Courier'>kill $(lsof -t -i:8000 -i:5173)</font>"],
    ], [W_CMD, W_REST]))
    f.append(Paragraph(
        "Heimdall only ever signals processes it started itself.", S["caption"]))

    # ── 4. Evaluation ───────────────────────────────────────────────────────
    f.append(Paragraph("4. Evaluation and evidence", S["h1"]))
    f.append(para(
        "The validation surface. Never needed to <i>run</i> Heimdall — only to prove it works."
    ))
    f.append(mono("./scripts/hx --list&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"
                  "# all commands with prerequisites<br/>"
                  "./scripts/hx test-unit&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"
                  "# the usual one"))
    f.append(table([
        ["Command", "Purpose", "Needs"],
        ["<font face='Courier'>test-unit</font>",
         "Unit, API and consistency suite — no downloads, no GPU", "Test dependencies"],
        ["<font face='Courier'>test-integration</font>", "Integration suite",
         "Model checkpoints, system dependencies"],
        ["<font face='Courier'>eval-lstm</font>", "LSTM benchmark on NSL-KDD",
         "<font face='Courier'>data/raw/nslkdd/KDDTest+.txt</font>, LSTM checkpoint"],
        ["<font face='Courier'>eval-cnn</font>",
         "CNN evaluation on CIC-IDS2017 with classical baselines",
         "<font face='Courier'>data/processed/cicids2017/</font>, CNN checkpoint"],
        ["<font face='Courier'>eval-triage</font>", "LLM triage baseline",
         "Ollama running with <font face='Courier'>phi4-mini</font>"],
        ["<font face='Courier'>eval-xai</font>", "SHAP / LIME explanation quality",
         "Held-out datasets, checkpoints"],
        ["<font face='Courier'>e2e</font>", "End-to-end scenario evaluation",
         "<font face='Courier'>configs/e2e_scenarios.yaml</font>"],
        ["<font face='Courier'>release-check</font>",
         "Evidence roll-up, provenance manifest, gate consistency",
         "Artifacts in <font face='Courier'>results/</font>"],
        ["<font face='Courier'>clean-env-report</font>",
         "Clean-environment validation report", "venv capability"],
    ], [40 * mm, 66 * mm, 68 * mm]))
    f.append(para(
        "Global flags: <font face='Courier'>--strict</font> (fail on any failed prerequisite), "
        "<font face='Courier'>--config PATH</font>."
    ))

    f.append(PageBreak())

    # ── 5. Quick reference ──────────────────────────────────────────────────
    f.append(Paragraph("5. Quick reference", S["h1"]))
    f.append(Paragraph("First run on a new machine", S["h2"]))
    f.append(mono("./Heimdall-CLI.sh --check"))
    f.append(Paragraph("A normal day", S["h2"]))
    f.append(mono(
        "./Heimdall-CLI.sh<br/>"
        "heimdall&gt; health<br/>"
        "heimdall&gt; alerts --severity critical,high --since 24h<br/>"
        "heimdall&gt; explain &lt;alertID&gt;<br/>"
        "heimdall&gt; investigate &lt;alertID&gt;<br/>"
        "heimdall&gt; respond &lt;alertID&gt;<br/>"
        "heimdall&gt; pending<br/>"
        "heimdall&gt; approve &lt;request_id&gt; \"confirmed by on-call\"<br/>"
        "heimdall&gt; audit verify<br/>"
        "heimdall&gt; quit"))
    f.append(Paragraph("Dashboard", S["h2"]))
    f.append(mono("./Heimdall-GUI.sh"))
    f.append(Paragraph("Demo for an audience", S["h2"]))
    f.append(mono(
        "heimdall&gt; demo --list<br/>"
        "heimdall&gt; demo multi-stage-attack<br/>"
        "heimdall&gt; mode normal"))
    f.append(Paragraph("Before a release", S["h2"]))
    f.append(mono(
        "./scripts/hx test-unit<br/>"
        "./scripts/hx release-check --strict"))

    # ── 6. Troubleshooting ──────────────────────────────────────────────────
    f.append(Paragraph("6. Troubleshooting", S["h1"]))
    f.append(table([
        ["Symptom", "Cause", "Fix"],
        ["Dashboard says “Backend unavailable” after <font face='Courier'>npm run dev</font>",
         "<font face='Courier'>npm run dev</font> starts only the frontend",
         "In a second terminal, from the project root: "
         "<font face='Courier'>./Heimdall-GUI.sh --api-only</font>"],
        ["Dashboard shows 0 alerts but says “System connected”",
         "Reading a different database than ingestion writes to",
         "Check the pill in the top right. If it reads "
         "<font face='Courier'>sqlite · alerts.db</font> but your data is in Postgres, drop the "
         "<font face='Courier'>POSTGRES_DSN=sqlite://…</font> override."],
        ["<font face='Courier'>ollama serve</font> → "
         "<font face='Courier'>address already in use</font>",
         "Ollama is already running",
         "Nothing to fix. <font face='Courier'>curl 127.0.0.1:11434/api/tags</font> to confirm."],
        ["<font face='Courier'>bash: ../: Is a directory</font>",
         "<font face='Courier'>../</font> typed instead of <font face='Courier'>cd ..</font>",
         "<font face='Courier'>cd ..</font>"],
        ["<font face='Courier'>lstm/cnn: status=insufficient_data</font>",
         "Wazuh alerts carry no connection- or packet-level telemetry",
         "Expected. Those models need dataset replay or tshark flows; alerts route to LLM "
         "triage instead."],
        ["Last 24h / 7d read 0 while the total is large",
         "Stored alerts are older than the window",
         "Widen the chart window (7D / 30D / 90D)"],
        ["Service dies with no traceback on a Postgres query",
         "TensorFlow / psycopg2 OpenSSL conflict",
         "Fixed — <font face='Courier'>src/wazuh/storage.py</font> loads the driver before "
         "TensorFlow. If it returns, check that import was not removed."],
        ["<font face='Courier'>LSTM threshold/checkpoint mismatch</font> warning",
         "Served checkpoint is not the one the threshold was calibrated for",
         "Serve <font face='Courier'>lstm_threat_model_retrained.keras</font>, or recalibrate"],
    ], [44 * mm, 44 * mm, 86 * mm]))

    return f


def decorate(canvas, doc) -> None:
    canvas.saveState()
    if doc.page == 1:
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 14 * mm, A4[0], 14 * mm, stroke=0, fill=1)
        canvas.setFillColor(ACCENT)
        canvas.rect(0, A4[1] - 16.5 * mm, A4[0], 2.5 * mm, stroke=0, fill=1)
    else:
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, A4[1] - 14 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, A4[1] - 11.5 * mm, TITLE.upper())
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 11.5 * mm, "COMMAND GUIDEBOOK")
        canvas.setFont("Helvetica", 8)
        canvas.drawCentredString(A4[0] / 2, 11 * mm, str(doc.page))
    canvas.restoreState()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-o", "--output", default="output/Heimdall-CLI_Command_Guidebook.pdf")
    args = ap.parse_args()

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)

    doc = BaseDocTemplate(
        str(out), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=20 * mm, bottomMargin=18 * mm,
        title=f"{TITLE} — Command Guidebook", author="akshay", subject=SUBTITLE,
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="all", frames=[frame], onPage=decorate)])
    doc.build(story())
    print(f"wrote {out}  ({out.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
