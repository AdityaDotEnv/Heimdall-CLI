"""Build the team contributions PDF organised by module.

Each module sits under the person who first developed it, taken from git
history; ``--verify`` re-checks every listed path against that history.

Usage:
    python scripts/build_module_contributions_pdf.py [--verify]
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle  # noqa: E402
from reportlab.lib.units import mm  # noqa: E402
from reportlab.platypus import BaseDocTemplate, Frame, PageBreak, PageTemplate, Paragraph  # noqa: E402

from build_presentation_pdf import MUTED, RULE, S, table  # noqa: E402

OUT = Path("output/Heimdall-CLI_Contributions_by_Module.pdf")

BODY = ParagraphStyle("cbody", parent=S["body"], fontSize=9.4, leading=13.4, spaceAfter=5)
H1 = ParagraphStyle("ch1", parent=S["h1"], fontSize=18, leading=22, spaceBefore=0, spaceAfter=3)
H2 = ParagraphStyle("ch2", parent=S["h2"], fontSize=12, spaceBefore=9, spaceAfter=2)

# name, git author names, role, [(module, description, paths)]
TEAM = [
    ("P Akshay", {"akshay", "Akshay"}, "Detection, forensics, orchestration and response", [
        ("CNN detector", "Model that classifies a network flow as attack or benign",
         ["docs/notebooks/cicids2017_cnn_intrusion_detector.ipynb"]),
        ("SHAP explanations", "Shows which flow features drove a CNN verdict, and measures explanation quality",
         ["src/xai/shap_explainer.py", "src/xai/quality.py"]),
        ("Forensics", "Memory and disk analysis, timeline and incident reports", ["src/forensics"]),
        ("Orchestration", "LangGraph workflow that runs and resumes an investigation", ["src/orchestration"]),
        ("Live ingestion", "Continuous polling and queueing of Wazuh alerts", ["src/ingestion"]),
        ("Response", "Containment actions, human approval, audit trail, SOAR links",
         ["src/response", "src/integrations"]),
        ("Analyst interface", "Command-line prompt, analyst agent and React dashboard",
         ["src/cli", "src/soc_agent", "frontend"]),
        ("System evaluation", "Baseline comparison, robustness tests and validation lab",
         ["src/baseline", "src/evaluation/robustness.py", "src/lab"]),
    ]),
    ("Aditya K", {"Aditya K"}, "Foundation, data collection, serving and AI safety", [
        ("Project foundation", "Repository, settings and shared data models", ["src/config", "src/models"]),
        ("Alert and log collection", "Wazuh alert reader, alert storage and system log collectors",
         ["src/wazuh", "collectors"]),
        ("Threat intelligence", "AbuseIPDB, URLScan and AlienVault OTX lookups with caching", ["src/threat_intel"]),
        ("Network capture", "Packet capture with tshark and flow building", ["src/network"]),
        ("Inference API", "FastAPI service that loads and serves the CNN and LSTM",
         ["src/api/inference_service.py", "src/detection/cnn_detector.py"]),
        ("Hallucination guard", "Checks the language model's claims and records conflicts",
         ["src/reasoning/hallucination_guard.py", "src/reasoning/conflict_store.py"]),
        ("Explanation display", "Draws SHAP and LIME results in the terminal", ["src/xai/render.py"]),
        ("Model calibration", "LSTM retraining, alarm thresholds and dataset preparation",
         ["scripts/retrain_lstm.py", "src/evaluation/thresholds.py", "scripts/preprocess.py"]),
    ]),
    ("Punarvi M U", {"Punarvi M U"}, "Sequence detection and LLM triage", [
        ("LSTM detector", "Finds abnormal behaviour across a sequence of events",
         ["src/detection/lstm_detector.py"]),
        ("Sequence preprocessing", "Encodes, scales and windows records for the LSTM",
         ["src/detection/preprocessing.py"]),
        ("LIME explanations", "Explains individual LSTM verdicts", ["src/xai/lime_explainer.py"]),
        ("LLM triage", "Step-by-step reasoning that turns an alert into a verdict",
         ["src/reasoning/triage.py", "src/reasoning/triage_prompts.py"]),
        ("Prompt registry", "Stores and versions the prompts", ["src/reasoning/prompt_registry.py"]),
        ("Claims audit", "Matches each research claim to its evidence", ["docs/claim_evidence_matrix.md"]),
    ]),
    ("Rakshith H N", {"Rakshith_H_N"}, "Local LLM, correlation, security and validation", [
        ("Local LLM clients", "Connects to Phi4-Mini and Antares-350M through Ollama",
         ["src/reasoning/llm_client.py", "src/reasoning/antares_client.py"]),
        ("Tool sandbox", "Restricts the commands the model may run", ["src/reasoning/sandbox.py"]),
        ("Alert correlation", "Links related alerts into one campaign", ["src/reasoning/campaign_correlator.py"]),
        ("Security and privacy", "Network access rules and removal of private data from logs", ["src/security"]),
        ("Event generator", "Creates synthetic enterprise activity for testing",
         ["scripts/enterprise_event_generator"]),
        ("Validation and manual", "End-to-end scenario tests and the user manual",
         ["scripts/run_e2e_eval.py", "docs/user_manual.md"]),
    ]),
]


def verify() -> None:
    bad = []
    for name, authors, _, modules in TEAM:
        for module, _, paths in modules:
            for p in paths:
                log = subprocess.run(["git", "log", "--no-merges", "--format=%an", "--", p],
                                     capture_output=True, text=True, check=True).stdout.split("\n")
                first = [a for a in log if a][-1:] or ["(no history)"]
                if first[0] not in authors:
                    bad.append(f"{name} / {module}: {p} was started by {first[0]}")
    print("\n".join(bad) or "every module was started by the person it is listed under")
    if bad:
        raise SystemExit(1)


def member(name, _authors, role, modules) -> list:
    rows = [["Module", "What was developed", "Location in the project"]]
    rows += [[f"<b>{m}</b>", d, "<br/>".join(f"<font face='Courier'>{p}</font>" for p in ps)]
             for m, d, ps in modules]
    return [Paragraph(name, H2), Paragraph(f"{role}.", BODY),
            table(rows, [38 * mm, 70 * mm, 66 * mm], compact=True)]


def decorate(canvas, doc) -> None:
    canvas.saveState()
    w, h = A4
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, h - 11 * mm, "HEIMDALL-CLI")
    canvas.drawRightString(w - 18 * mm, h - 11 * mm, "TEAM CONTRIBUTIONS")
    canvas.setStrokeColor(RULE)
    canvas.line(18 * mm, h - 13.5 * mm, w - 18 * mm, h - 13.5 * mm)
    canvas.drawCentredString(w / 2, 9 * mm, str(doc.page))
    canvas.restoreState()


def main() -> None:
    if "--verify" in sys.argv:
        verify()
    f = [Paragraph("Team Contributions by Module", H1),
         Paragraph("Heimdall-CLI was built by a team of four. Each module is listed under the member who first "
                   "developed it. Many modules were later extended or fixed by other members.", BODY)]
    f += member(*TEAM[0]) + member(*TEAM[1])
    f += [PageBreak()] + member(*TEAM[2]) + member(*TEAM[3])
    doc = BaseDocTemplate(str(OUT), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                          topMargin=17 * mm, bottomMargin=14 * mm,
                          title="Heimdall-CLI: Contributions by Module", author="Heimdall-CLI team")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, leftPadding=0, rightPadding=0)
    doc.addPageTemplates([PageTemplate(id="all", frames=[frame], onPage=decorate)])
    doc.build(f)
    print(f"wrote {OUT} ({doc.page} pages)")


if __name__ == "__main__":
    main()
