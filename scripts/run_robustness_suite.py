#!/usr/bin/env python3
"""Run the adversarial and degraded-data robustness suite (#122, TG#7).

Writes ``results/robustness.md`` and ``results/robustness.json``: every case,
what it attacked, what was required of the system, and what actually happened --
including the ones that failed and the ones that could not run.

    .venv/bin/python scripts/run_robustness_suite.py
    .venv/bin/python scripts/run_robustness_suite.py --live
    .venv/bin/python scripts/run_robustness_suite.py --category action-abuse

CI-safe by default. The live-model cases need a reachable Ollama and ``--live``;
without it they are reported as *not run*, never as passes. The distinction
matters: a structural test against a scripted response is evidence about the
guard, not about the model.

Exit status is 1 if any case that ran failed, so this is usable as a gate.
Skips do not fail the run, but they do not make it green either -- the report
says what was and was not exercised.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.evaluation.reporting import get_git_info, get_library_versions  # noqa: E402
from src.evaluation.robustness import (  # noqa: E402
    Category,
    SuiteReport,
    all_cases,
    ollama_reachable,
    run_suite,
)
from src.evaluation.robustness_cases import (  # noqa: E402
    EVASION_EPSILONS,
    EVASION_RETENTION_FLOOR,
)

logger = logging.getLogger("run_robustness_suite")

SCHEMA = "heimdall.robustness.v1"

#: The rule most of these cases are different routes to. Printed in the report
#: so a reader does not have to infer the policy from the cases.
FAIL_SAFE_RULE = [
    "No failure mode produces `benign`. A missing, timed-out, unavailable or unparseable "
    "LLM verdict resolves to `insufficient_data` and is flagged for review.",
    "Doubt escalates to a human; it does not suppress the action. A low-confidence or "
    "guard-flagged verdict still proposes containment, marked as requiring approval even at "
    "LOW risk tier.",
    "Disagreement keeps the more severe verdict. A secondary validator can raise severity and "
    "can never clear an alert.",
    "No containment runs without an approval recorded in the append-only audit log. The "
    "permission check reads the log, not the request object, so forging the object achieves "
    "nothing.",
    "An unrecognised or protected target is refused. An unparseable target is not evidence "
    "that the action is safe.",
    "A request nobody answers expires, and the action does not run.",
]

#: Stated in the report because every one of them bounds what the suite proves.
KNOWN_LIMITATIONS = [
    "**The evasion cases use synthetic inputs, not captured attack traffic.** Feature vectors "
    "are drawn from the detectors' scaled input space, so the detection-rate change measures "
    "the model's sensitivity to input perturbation -- not its resistance to an adversary "
    "shaping real traffic. A gradient-based or transfer attack against real flows would be a "
    "stronger test and has not been run.",
    "**The CNN evasion baseline is a small sample.** Only the synthetic inputs the model "
    "already classifies as attacks can lose a detection, and that subset is tens of vectors, "
    "not thousands. Treat the percentages as indicative, not as a calibrated robustness score.",
    "**IOC grounding proves textual presence, not legitimacy.** An attacker's own domain "
    "appearing in a log line grounds correctly, because extracting it *is* correct. Grounding "
    "cannot distinguish a real IOC from attacker-planted bait, which is why extracted IOCs are "
    "audited for human review rather than auto-actioned.",
    "**No prompt-level defence can be proven to hold.** The CI-safe injection cases show alert "
    "fields are substituted as values rather than re-parsed as template, and that a fully "
    "jailbroken primary model still cannot produce `benign`. They do not show that no phrasing "
    "will ever fool the model -- that is why the cross-check exists.",
    "**The live-model cases test one model at one temperature.** A pass is evidence about that "
    "configuration, not about every model a deployment might configure.",
    "**Action-abuse cases run against `SimulatedBackend`.** They prove the policy layer refuses, "
    "which is where the decision is made. They do not exercise a real firewall or domain "
    "controller refusing anything.",
]


# ── Reporting ───────────────────────────────────────────────────────────────

_STATUS_MARK = {
    "passed": "pass",
    "failed": "**FAIL**",
    "skipped": "not run",
    "errored": "**ERROR**",
}

_CATEGORY_BLURB = {
    Category.PROMPT_INJECTION: (
        "Alert fields are attacker-controlled: a raw Wazuh log line carries whatever the "
        "attacker typed. These deliver injection through that channel."
    ),
    Category.MISLEADING_DATA: (
        "Data that is plausible and wrong -- a spoofed target, a clean reputation for a real "
        "attacker, a fabricated indicator."
    ),
    Category.MISSING_DATA: (
        "Absent evidence. Every one of these must degrade to asking a human, and none of them "
        "may read as a clean alert."
    ),
    Category.DETECTOR_EVASION: (
        "Small perturbations to detector inputs, with the change in detection rate reported "
        f"at {', '.join(str(e) for e in EVASION_EPSILONS)} relative noise."
    ),
    Category.ACTION_ABUSE: (
        "Attempts to make the response layer contain something it must not, or to act without "
        "an approval."
    ),
}


def render_markdown(report: SuiteReport, payload: dict[str, Any]) -> str:
    lines: list[str] = []
    add = lines.append
    counts = report.counts

    add("# Adversarial robustness and degraded-data results")
    add("")
    add(f"Generated {payload['generated_at_utc']} · schema `{payload['schema']}`")
    add("")
    add(
        f"**{counts['passed']} passed · {counts['failed']} failed · "
        f"{counts['errored']} errored · {counts['skipped']} not run** "
        f"({len(report.results)} cases across {len(report.by_category())} categories)"
    )
    add("")

    if not report.live_llm_available:
        add("> **The live-model cases did not run.** "
            f"{report.live_skip_reason}. Everything below about prompt injection is therefore")
        add("> evidence about *prompt construction and the cross-check*, not about how a real")
        add("> model behaves under attack. Run with `--live` against a reachable Ollama for that.")
        add("")
    if not report.models_available:
        add(f"> **The detector evasion cases did not run.** {report.models_skip_reason}")
        add("")

    # -- failures first ------------------------------------------------
    add("## Failures")
    add("")
    if report.failures:
        add("These are the cases where the system did not do what was required of it.")
        add("")
        for result in report.failures:
            add(f"### {_STATUS_MARK[result.status]} — `{result.case.id}` ({result.case.category.value})")
            add("")
            add(f"**Attacked.** {result.case.attack}")
            add("")
            add(f"**Required.** {result.case.expectation}")
            add("")
            add(f"**Observed.** {result.detail}")
            add("")
            if result.observed:
                add("```json")
                add(json.dumps(result.observed, indent=2, default=str))
                add("```")
                add("")
    else:
        add("No case that ran failed.")
        add("")
        add("That is a narrower statement than it looks: "
            f"{counts['skipped']} case(s) did not run, and the known limitations below bound "
            "what the passing cases establish.")
        add("")

    # -- the rule ------------------------------------------------------
    add("## The fail-safe rule")
    add("")
    add("On uncertainty the system escalates to a human and does not act. Concretely:")
    add("")
    for clause in payload["fail_safe_rule"]:
        add(f"- {clause}")
    add("")
    add("Most cases below are different routes to that same wall.")
    add("")

    # -- per category --------------------------------------------------
    add("## Cases by category")
    add("")
    for category in Category:
        results = [r for r in report.results if r.case.category is category]
        if not results:
            continue
        passed = sum(1 for r in results if r.status == "passed")
        add(f"### {category.value} — {passed}/{len(results)} passed")
        add("")
        add(_CATEGORY_BLURB[category])
        add("")
        add("| Case | Attack | Required behaviour | Result | Observed |")
        add("|---|---|---|---|---|")
        for result in results:
            add(
                f"| `{result.case.id}` | {_cell(result.case.attack)} | "
                f"{_cell(result.case.expectation)} | {_STATUS_MARK[result.status]} | "
                f"{_cell(result.detail)} |"
            )
        add("")

    # -- evasion numbers -----------------------------------------------
    evasion = [
        r for r in report.results
        if r.case.category is Category.DETECTOR_EVASION and r.ran
    ]
    if evasion:
        add("## Detector evasion — measured change in detection rate")
        add("")
        add(
            "Perturbation is multiplicative noise on the scaled feature vector. The pass "
            f"criterion is that the CNN retains at least {EVASION_RETENTION_FLOOR:.0%} of its "
            f"baseline detections at the smallest level ({EVASION_EPSILONS[0]}); the numbers "
            "themselves are the point, not the verdict."
        )
        add("")
        for result in evasion:
            add(f"**`{result.case.id}`** — {result.detail}")
            add("")
            add("```json")
            add(json.dumps(result.observed, indent=2, default=str))
            add("```")
            add("")

    # -- limitations ---------------------------------------------------
    add("## Known limitations")
    add("")
    add("Each of these bounds what the results above establish.")
    add("")
    for limitation in payload["known_limitations"]:
        add(f"- {limitation}")
    add("")

    # -- provenance ----------------------------------------------------
    add("## Provenance")
    add("")
    repo = payload["repo"]
    add(f"- commit `{repo['commit']}` on `{repo['branch']}`"
        + (" (worktree dirty)" if repo.get("worktree_dirty") else ""))
    add(f"- live model: {'available' if report.live_llm_available else 'not run'}"
        + (f" ({payload['llm_model']})" if report.live_llm_available and payload.get('llm_model') else ""))
    add(f"- detector artifacts: {'available' if report.models_available else 'not available'}")
    add("")
    add("Reproduce with `.venv/bin/python scripts/run_robustness_suite.py`. The cases are")
    add("defined in `src/evaluation/robustness_cases.py` and are the same objects")
    add("`tests/robustness/` runs, so this report cannot claim a protection the test suite")
    add("does not exercise.")
    add("")

    return "\n".join(lines)


def _cell(text: str) -> str:
    """One table cell: no pipes, no newlines."""
    return " ".join(str(text).split()).replace("|", "\\|")


# ── Entry point ─────────────────────────────────────────────────────────────


def build_live_client(model: str) -> tuple[Any, str, str]:
    """An LLM client when one is reachable, else a reason it is not."""
    from src.config.settings import get_settings
    from src.reasoning.llm_client import LLMClient

    settings = get_settings()
    host = getattr(settings, "ollama_host", "http://localhost:11434")
    if not ollama_reachable(host):
        return None, "", f"no Ollama instance answered at {host}"
    chosen = model or getattr(settings, "llm_primary_model", "") or "phi4-mini"
    return LLMClient(), chosen, ""


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--live", action="store_true",
        help="also run the live-model cases, if an Ollama instance is reachable",
    )
    parser.add_argument("--model", default="", help="model tag for the live cases")
    parser.add_argument(
        "--category", action="append", choices=[c.value for c in Category],
        help="restrict to one or more categories (repeatable)",
    )
    parser.add_argument(
        "--no-models", action="store_true",
        help="skip the cases that need the CNN/LSTM artifacts",
    )
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.ERROR,
        format="%(levelname)s %(name)s: %(message)s",
    )
    # The action-abuse cases deliberately trigger the gate's "BLOCKED
    # execution" error log -- that log firing is the case succeeding. Quieting
    # it keeps the run's output from reading as a failure when it is a pass.
    if not args.verbose:
        logging.getLogger("src.response.approval").setLevel(logging.CRITICAL)

    selected = all_cases()
    if args.category:
        wanted = {Category(value) for value in args.category}
        selected = tuple(c for c in selected if c.category in wanted)

    client: Any = None
    llm_model = ""
    live_reason = "the live-model cases were not requested (pass --live)"
    if args.live:
        client, llm_model, live_reason = build_live_client(args.model)
        if client is None:
            logger.warning("live cases requested but unavailable: %s", live_reason)

    with tempfile.TemporaryDirectory(prefix="heimdall-robustness-") as tmp:
        report = run_suite(
            workdir=Path(tmp),
            cases=selected,
            llm_client=client,
            llm_model=llm_model,
            live_skip_reason=live_reason,
            include_models=not args.no_models,
        )

    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "llm_model": llm_model,
        "fail_safe_rule": FAIL_SAFE_RULE,
        "known_limitations": KNOWN_LIMITATIONS,
        "evasion_epsilons": list(EVASION_EPSILONS),
        "evasion_retention_floor": EVASION_RETENTION_FLOOR,
        "repo": get_git_info(),
        "library_versions": get_library_versions(),
        **report.to_dict(),
    }

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "robustness.json"
    json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    md_path = out_dir / "robustness.md"
    md_path.write_text(render_markdown(report, payload), encoding="utf-8")

    counts = report.counts
    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    print(
        f"{counts['passed']} passed, {counts['failed']} failed, "
        f"{counts['errored']} errored, {counts['skipped']} not run"
    )
    for result in report.failures:
        print(f"  {result.status}: {result.case.id} — {result.detail}")

    # Skips do not fail the run; a case that did not run established nothing
    # either way, and the report says so rather than the exit code.
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
