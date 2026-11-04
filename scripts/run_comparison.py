#!/usr/bin/env python3
"""Replay labelled scenarios through the rule baseline and Heimdall (TG#4, issue #119).

Produces ``results/comparison.json`` and ``results/comparison.md``: detection
quality, false alarms, alert reduction, MTTD, MTTR, time to recovery and
analyst effort, for both arms, over several seeds, with mean and standard
deviation.

    .venv/bin/python scripts/run_comparison.py
    .venv/bin/python scripts/run_comparison.py --seeds 1 2 3 4 5 --noise 400
    .venv/bin/python scripts/run_comparison.py --triage-replay recorded_triage.jsonl

Runs offline by default: the Heimdall arm's triage comes from a documented
stand-in rather than a live Ollama instance, so this is safe in CI. That
stand-in does not measure detection quality, and every metric derived from it
is labelled ``provisional`` in both outputs. Pass ``--triage-replay`` with a
recording of a real run to get measured quality numbers.

Two normalisations are applied to the generated streams, both for
reproducibility and both documented in the report:

* **Timestamps are re-based.** The scenario generator anchors events on
  ``datetime.now()``, which would make the baseline's off-hours rule depend on
  what time the harness happened to run. Event spacing is preserved; only the
  origin moves, to a fixed Monday morning.
* **The baseline gets a threat-intel feed.** It is handed the simulated
  network's known-malicious addresses, which is what subscribing to a
  reputation feed buys a real SOC. This makes the baseline stronger, not
  weaker, which is the right direction for a control.
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.enterprise_event_generator.events import (  # noqa: E402
    BENIGN_GENERATORS,
    GROUND_TRUTH_KEY,
    label,
)
from scripts.enterprise_event_generator.network import EnterpriseNetwork  # noqa: E402
from scripts.enterprise_event_generator.scenarios import SCENARIOS  # noqa: E402
from src.baseline.rules import BASELINE_RULES, BaselineConfig  # noqa: E402
from src.evaluation.comparison import (  # noqa: E402
    AnalystModel,
    ReplayTriageOracle,
    Stream,
    StreamEvent,
    StubTriageOracle,
    TriageOracle,
    aggregate_over_seeds,
    compare_arms,
    run_baseline_arm,
    run_heimdall_arm,
    score_arm,
)
from src.evaluation.reporting import get_git_info, get_library_versions  # noqa: E402
from src.response.audit import AuditLog  # noqa: E402
from src.wazuh.client import WazuhClient  # noqa: E402

logger = logging.getLogger("run_comparison")

#: Fixed origin for every stream: Monday 2026-01-05, 09:00 UTC, inside the
#: baseline's business hours. Chosen so the off-hours rule is exercised by
#: events that genuinely drift out of hours rather than by the clock.
ANCHOR = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)

DEFAULT_SCENARIOS = ("apt-intrusion", "phishing-credential", "ransomware")
DEFAULT_SEEDS = (1, 2, 3)
SCHEMA = "heimdall.comparison.v1"


# ── Stream construction ─────────────────────────────────────────────────────


def _to_stream_events(
    raw_events: list[dict],
    *,
    default_scenario: str,
    id_prefix: str,
) -> list[StreamEvent]:
    """Normalise raw generated events into labelled ``StreamEvent``s.

    Ground truth is read off and kept separately; what reaches either arm is
    the alert as :func:`WazuhClient._to_alert` would build it from a real
    ``alerts.json`` line, so the harness exercises the production parser rather
    than a convenient shortcut.

    Alert ids are reassigned from `id_prefix` and the event's position. The
    generator mints them with an unseeded ``uuid4()``, so two runs of the same
    seed would otherwise produce different ids -- and anything keyed on an id
    would silently vary run to run, including which alerts the stand-in triage
    oracle treats as misses. Deterministic ids are what make a seed mean
    something.
    """
    events: list[StreamEvent] = []
    for index, raw in enumerate(raw_events):
        truth = raw.get(GROUND_TRUTH_KEY) or {}
        clean = {k: v for k, v in raw.items() if k != GROUND_TRUTH_KEY}
        clean["id"] = f"{id_prefix}-{index:05d}"
        events.append(
            StreamEvent(
                alert=WazuhClient._to_alert(clean),
                malicious=bool(truth.get("malicious")),
                scenario=str(truth.get("scenario") or default_scenario),
                stage=str(truth.get("stage") or ""),
            )
        )
    return events


def _rebase(events: list[StreamEvent], anchor: datetime) -> list[StreamEvent]:
    """Shift every timestamp so the earliest event lands on `anchor`."""
    if not events:
        return events
    origin = min(event.alert.ts for event in events)
    shift = anchor - origin
    for event in events:
        event.alert.ts = event.alert.ts + shift
    return events


def _benign_noise(
    net: EnterpriseNetwork,
    rng: random.Random,
    count: int,
    *,
    start: datetime,
    span_seconds: float,
) -> list[dict]:
    """Background traffic, so a false-positive rate means something.

    A scenario on its own is almost all attack. Real queues are mostly normal
    activity, and that ratio is what decides whether the baseline's analyst
    reaches the important ticket this hour or next.
    """
    out: list[dict] = []
    for _ in range(count):
        generator = rng.choice(BENIGN_GENERATORS)
        ts = start + timedelta(seconds=rng.uniform(0, max(span_seconds, 1.0)))
        produced = generator(net, rng, ts=ts)
        for event in produced if isinstance(produced, list) else [produced]:
            out.append(label(event, malicious=False, stage="background", scenario="benign"))
    return out


def build_scenario_stream(
    scenario: str,
    seed: int,
    *,
    noise: int,
    num_hosts: int,
    anchor: datetime = ANCHOR,
) -> tuple[Stream, frozenset[str]]:
    """One scenario plus background noise, and the threat-intel feed for it."""
    rng = random.Random(seed)
    net = EnterpriseNetwork(num_hosts=num_hosts, rng=rng)
    result = SCENARIOS[scenario](net, rng)

    events = _to_stream_events(
        result.events, default_scenario=scenario, id_prefix=f"{scenario}-s{seed}",
    )
    if not any(event.malicious for event in events):
        # Silent-zero guard. An unlabelled scenario reads as entirely benign,
        # which scores as a total detection failure for both arms rather than
        # as the missing ground truth it actually is.
        raise ValueError(
            f"scenario {scenario!r} produced no events labelled malicious; it is unlabelled "
            f"(see {GROUND_TRUTH_KEY!r}) and cannot be scored"
        )

    span = (
        max(event.alert.ts for event in events) - min(event.alert.ts for event in events)
    ).total_seconds() if events else 0.0

    noise_raw = _benign_noise(
        net, rng, noise,
        start=min(event.alert.ts for event in events) if events else anchor,
        span_seconds=span,
    )
    events += _to_stream_events(
        noise_raw, default_scenario="benign", id_prefix=f"{scenario}-s{seed}-noise",
    )

    stream = Stream(name=scenario, seed=seed, events=_rebase(events, anchor))
    feed = frozenset(entity.ip for entity in net.malicious_externals)
    return stream, feed


def build_benign_stream(
    seed: int,
    *,
    count: int,
    num_hosts: int,
    anchor: datetime = ANCHOR,
) -> tuple[Stream, frozenset[str]]:
    """A run with no attack in it at all.

    The most informative stream in the set: every case either arm opens here is
    a false alarm, and there is no detection to trade it against.
    """
    rng = random.Random(seed)
    net = EnterpriseNetwork(num_hosts=num_hosts, rng=rng)
    raw = _benign_noise(net, rng, count, start=anchor, span_seconds=6 * 3600)
    events = _to_stream_events(
        raw, default_scenario="benign", id_prefix=f"benign-only-s{seed}",
    )
    stream = Stream(name="benign-only", seed=seed, events=_rebase(events, anchor))
    return stream, frozenset(entity.ip for entity in net.malicious_externals)


# ── Running one stream through both arms ────────────────────────────────────


def run_pair(
    stream: Stream,
    *,
    feed: frozenset[str],
    analyst: AnalystModel,
    oracle: TriageOracle,
    workdir: Path,
) -> dict[str, Any]:
    """Score both arms on one stream. Each arm gets its own audit database."""
    tag = f"{stream.name}-{stream.seed}"
    baseline_run = run_baseline_arm(
        stream,
        analyst=analyst,
        audit=AuditLog(f"sqlite:///{workdir / f'baseline-{tag}.db'}"),
        config=BaselineConfig(known_bad_ips=feed),
    )
    heimdall_run = run_heimdall_arm(
        stream,
        analyst=analyst,
        audit=AuditLog(f"sqlite:///{workdir / f'heimdall-{tag}.db'}"),
        oracle=oracle,
    )

    baseline_metrics = score_arm(baseline_run, stream)
    heimdall_metrics = score_arm(heimdall_run, stream)
    return {
        "seed": stream.seed,
        "baseline": baseline_metrics.to_dict(),
        "heimdall": heimdall_metrics.to_dict(),
        "comparison": compare_arms(baseline_metrics, heimdall_metrics),
    }


# ── Findings the harness derives rather than asserts ────────────────────────


def derive_findings(streams: dict[str, Any]) -> list[dict[str, str]]:
    """Things the numbers say that a reader would otherwise have to spot.

    Computed from the results, not hardcoded, so a finding disappears when the
    underlying behaviour changes.
    """
    findings: list[dict[str, str]] = []

    heimdall_actions = [
        seed_result["heimdall"]["actions"]
        for payload in streams.values()
        for seed_result in payload["per_seed"]
    ]
    recommended_total = sum(a["recommended"] for a in heimdall_actions)
    auto_total = sum(a["auto_approved"] for a in heimdall_actions)
    if recommended_total and auto_total == 0:
        findings.append({
            "id": "auto-approval-never-applied",
            "severity": "high",
            "summary": (
                "Every containment Heimdall proposed required human approval, so the "
                "risk-tiered auto-approval path contributed nothing to MTTR."
            ),
            "cause": (
                "The simulated attacker addresses are in the TEST-NET-2/TEST-NET-3 "
                "documentation ranges (198.51.100.0/24, 203.0.113.0/24). Python's "
                "ipaddress module reports those as private, and ip_risk_tier treats "
                "private addresses as internal and therefore HIGH risk. Blocking an "
                "external scanner is consequently tiered as if it would cut off one of "
                "our own hosts."
            ),
            "consequence": (
                "The MTTR figures below understate Heimdall: both arms pay the analyst "
                "approval delay on every action, so MTTR parity here is an artefact of "
                "address classification and not a property of the response policy."
            ),
        })

    missed = [
        seed_result["baseline"]["incident_level"]["missed_incidents"]
        for payload in streams.values()
        for seed_result in payload["per_seed"]
    ]
    if missed and max(missed) == 0:
        findings.append({
            "id": "baseline-detects-everything",
            "severity": "info",
            "summary": (
                "The baseline detected every synthetic incident, so its disadvantage here "
                "is cost and latency rather than blindness."
            ),
            "cause": (
                "The generated scenarios are loud: they contain high-level Wazuh alerts "
                "and addresses on the threat-intel feed, which a severity threshold "
                "catches by construction."
            ),
            "consequence": (
                "Do not read these streams as evidence that Heimdall finds attacks a "
                "rule engine misses. They measure alert volume, latency and effort. A "
                "low-and-slow scenario would be needed to test detection coverage."
            ),
        })

    stub_arm = not any(
        seed_result["heimdall"]["measures_detection_quality"]
        for payload in streams.values()
        for seed_result in payload["per_seed"]
    )
    benign = streams.get("benign-only")
    if stub_arm and benign:
        false_cases = [r["heimdall"]["incident_level"]["cases_opened"] for r in benign["per_seed"]]
        if any(false_cases):
            findings.append({
                "id": "benign-stream-false-alarms-are-configured",
                "severity": "info",
                "summary": (
                    f"The Heimdall arm opened {min(false_cases)}-{max(false_cases)} cases on the "
                    "attack-free stream, against none for the baseline."
                ),
                "cause": (
                    "Those are the stand-in triage oracle's configured false-alarm rate landing on "
                    "background events, not a measured property of the reasoning path. The baseline "
                    "scores zero here because no benign event in the generated noise crosses a "
                    "severity threshold or matches a static rule."
                ),
                "consequence": (
                    "Read this row as a check that the harness measures false alarms at all. It says "
                    "nothing about Heimdall's real false-alarm rate; use --triage-replay with a "
                    "recording of a live run for that."
                ),
            })

    return findings


# ── Reporting ───────────────────────────────────────────────────────────────


def _fmt(value: Any, *, unit: str = "", digits: int = 1) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return f"{value:,.{digits}f}{unit}"
    return str(value)


def _mean(node: Any) -> Any:
    """Pull the mean out of an aggregated leaf, tolerating plain values."""
    if isinstance(node, dict) and "mean" in node:
        return node["mean"]
    return node


def _std(node: Any) -> Any:
    if isinstance(node, dict) and "std" in node:
        return node["std"]
    return None


def _pm(node: Any, *, unit: str = "", digits: int = 1) -> str:
    """``mean ± std`` for an aggregated leaf."""
    mean, std = _mean(node), _std(node)
    if mean is None:
        return "n/a"
    body = _fmt(mean, unit=unit, digits=digits)
    if std is None:
        return body
    return f"{body} ± {_fmt(std, unit='', digits=digits)}"


def render_markdown(payload: dict[str, Any], plots: list[Path]) -> str:
    lines: list[str] = []
    add = lines.append

    add("# Baseline vs Heimdall — quantified comparison")
    add("")
    add(f"Generated {payload['generated_at_utc']} · schema `{payload['schema']}`")
    add("")
    add("> **These are synthetic-data results, not production accuracy.** Every event was")
    add("> produced by the repository's own scenario generator against a simulated")
    add("> enterprise network. Nothing here was measured on real traffic, against a real")
    add("> adversary, or with a real analyst. The numbers compare two code paths on the")
    add("> same generated streams; they do not predict field performance.")
    add("")

    oracle = payload["triage_oracle"]
    if not oracle["measures_detection_quality"]:
        add(f"> **Detection quality for the Heimdall arm is provisional.** The `{oracle['name']}`")
        add("> triage oracle is a documented stand-in for the LLM reasoning path, used so this")
        add("> harness runs without Ollama. Its precision and recall restate its configured")
        add("> error rates rather than measuring the product. Alert reduction, MTTD, MTTR and")
        add("> analyst effort *are* exercised end to end, because they depend on correlation,")
        add("> queueing and approval policy rather than on the verdict source.")
        add("")

    # -- headline table -------------------------------------------------
    add("## Summary")
    add("")
    add("Mean ± standard deviation across "
        f"{len(payload['seeds'])} seeds ({', '.join(str(s) for s in payload['seeds'])}).")
    add("")
    header = (
        "| Stream | Arm | Cases presented | Alert-level F1 | Incident recall | "
        "MTTD | MTTR | Recovery | Analyst steps |"
    )
    add(header)
    add("|---|---|---|---|---|---|---|---|---|")
    for name, block in payload["streams"].items():
        for arm in ("baseline", "heimdall"):
            agg = block["aggregate"][arm]
            add(
                f"| {name} | {arm} | "
                f"{_pm(agg['workload']['cases_presented'])} | "
                f"{_pm(agg['alert_level']['f1'], digits=3)} | "
                f"{_pm(agg['incident_level']['recall'], digits=3)} | "
                f"{_pm(agg['latency']['mttd_seconds'], unit=' s', digits=0)} | "
                f"{_pm(agg['latency']['mttr_seconds'], unit=' s', digits=0)} | "
                f"{_pm(agg['latency']['time_to_recovery_seconds'], unit=' s', digits=0)} | "
                f"{_pm(agg['effort']['total_analyst_steps'], digits=0)} |"
            )
    add("")

    add("### Head to head")
    add("")
    add("| Stream | Alert reduction | Analyst-step reduction | MTTD speedup | MTTR speedup |")
    add("|---|---|---|---|---|")
    for name, block in payload["streams"].items():
        cmp_agg = block["aggregate"]["comparison"]
        add(
            f"| {name} | "
            f"{_pm(cmp_agg['alert_reduction_ratio'], digits=3)} | "
            f"{_pm(cmp_agg['analyst_step_reduction_ratio'], digits=3)} | "
            f"{_pm(cmp_agg['mttd_speedup'], unit='×', digits=2)} | "
            f"{_pm(cmp_agg['mttr_speedup'], unit='×', digits=2)} |"
        )
    add("")
    add("A reduction of 0.95 means Heimdall put 95% fewer items in front of the analyst for")
    add("the same input stream. A speedup of 2× means it got there in half the time.")
    add("")

    # -- findings -------------------------------------------------------
    if payload["findings"]:
        add("## What these numbers also say")
        add("")
        for finding in payload["findings"]:
            add(f"### {finding['summary']}")
            add("")
            add(f"*Severity: {finding['severity']}*")
            add("")
            add(f"**Why.** {finding['cause']}")
            add("")
            add(f"**So.** {finding['consequence']}")
            add("")

    # -- assumptions ----------------------------------------------------
    add("## Assumptions")
    add("")
    add("Every latency below the detection point depends on these. They are modelled.")
    add("")
    assumptions = payload["assumptions"]
    add("| Assumption | Value |")
    add("|---|---|")
    for key, value in assumptions.items():
        if key == "notes":
            continue
        add(f"| `{key}` | {value} |")
    add("")
    for note in assumptions["notes"]:
        add(f"- {note}")
    add("")
    add("Harness normalisations:")
    add("")
    for note in payload["normalisations"]:
        add(f"- {note}")
    add("")

    # -- baseline rules -------------------------------------------------
    add("## The baseline")
    add("")
    add("A deliberately simple rule engine: severity thresholds, static rules, a")
    add("threat-intel feed, no correlation, and manual approval for every action.")
    add("Listed in full so the comparison can be reproduced or disputed.")
    add("")
    for rule in payload["baseline_rules"]:
        add(f"**`{rule['name']}`** — {rule['summary']}")
        add("")
        add(f"  {rule['rationale']}")
        add("")
    add("Baseline configuration:")
    add("")
    for key, value in payload["baseline_config"].items():
        add(f"- `{key}`: {value}")
    add("")

    # -- plots ----------------------------------------------------------
    if plots:
        add("## Plots")
        add("")
        add("Generated alongside this report. `results/*.png` is gitignored, so the images are")
        add("not tracked in version control -- rerun the harness to produce them locally.")
        add("")
        for plot in plots:
            add(f"![{plot.stem}]({plot.name})")
            add("")
    elif payload.get("plots_skipped"):
        add("## Plots")
        add("")
        add(f"Not generated: {payload['plots_skipped']}")
        add("")

    # -- provenance -----------------------------------------------------
    add("## Provenance")
    add("")
    repo = payload["repo"]
    add(f"- commit `{repo['commit']}` on `{repo['branch']}`"
        + (" (worktree dirty)" if repo.get("worktree_dirty") else ""))
    add(f"- audit chains verified: {payload['audit_chains_verified']}")
    add(f"- seeds: {', '.join(str(s) for s in payload['seeds'])}")
    add("")
    add("Every latency in this report was recomputed by reading timestamps back out of the")
    add("hash-chained decision log each arm wrote while it ran. The chain was verified after")
    add("each run; a tampered or truncated log would have failed that check rather than")
    add("quietly producing a nicer number.")
    add("")

    return "\n".join(lines)


def render_plots(payload: dict[str, Any], out_dir: Path) -> tuple[list[Path], Optional[str]]:
    """Bar charts per metric, or a reason they were skipped.

    Plots are a convenience, never a dependency: a CI run without matplotlib
    produces the report without them rather than failing.
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as exc:  # pragma: no cover - depends on the environment
        return [], f"matplotlib is not available ({exc})"

    panels = [
        ("cases_presented", ("workload", "cases_presented"), "Cases presented to the analyst", ""),
        ("analyst_steps", ("effort", "total_analyst_steps"), "Analyst steps", ""),
        ("mttd", ("latency", "mttd_seconds"), "Mean time to detect", "seconds"),
        ("mttr", ("latency", "mttr_seconds"), "Mean time to respond", "seconds"),
    ]
    names = list(payload["streams"])
    written: list[Path] = []

    for slug, path, title, ylabel in panels:
        fig, ax = plt.subplots(figsize=(1.9 * max(len(names), 2) + 2, 4))
        width = 0.38
        for offset, arm in ((-width / 2, "baseline"), (width / 2, "heimdall")):
            means, errors = [], []
            for name in names:
                leaf = payload["streams"][name]["aggregate"][arm]
                for key in path:
                    leaf = leaf[key]
                means.append(_mean(leaf) or 0.0)
                errors.append(_std(leaf) or 0.0)
            ax.bar(
                [i + offset for i in range(len(names))], means, width,
                yerr=errors, capsize=4, label=arm,
            )
        ax.set_xticks(range(len(names)))
        ax.set_xticklabels(names, rotation=15, ha="right")
        ax.set_title(f"{title} (synthetic data, mean ± sd)")
        if ylabel:
            ax.set_ylabel(ylabel)
        ax.legend()
        fig.tight_layout()
        target = out_dir / f"comparison_{slug}.png"
        fig.savefig(target, dpi=140)
        plt.close(fig)
        written.append(target)

    return written, None


# ── Entry point ─────────────────────────────────────────────────────────────


def load_replay(path: Path) -> ReplayTriageOracle:
    records = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return ReplayTriageOracle.from_records(records)


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scenarios", nargs="+", default=list(DEFAULT_SCENARIOS),
                        choices=sorted(SCENARIOS), help="attack scenarios to replay")
    parser.add_argument("--seeds", nargs="+", type=int, default=list(DEFAULT_SEEDS),
                        help="seeds to run; mean and standard deviation are reported over them")
    parser.add_argument("--noise", type=int, default=300,
                        help="background benign events mixed into each scenario stream")
    parser.add_argument("--benign-events", type=int, default=300,
                        help="events in the attack-free control stream")
    parser.add_argument("--num-hosts", type=int, default=40, help="hosts in the simulated network")
    parser.add_argument("--no-benign-stream", action="store_true",
                        help="skip the attack-free control stream")
    parser.add_argument("--triage-replay", type=Path,
                        help="JSONL of recorded triage verdicts, for measured quality numbers")
    parser.add_argument("--analyst-response-seconds", type=float, default=300.0)
    parser.add_argument("--baseline-triage-seconds", type=float, default=240.0)
    parser.add_argument("--baseline-analysts", type=int, default=1)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results")
    parser.add_argument("--no-plots", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    # The arms write a record per step; at default settings that is thousands of
    # INFO lines with nothing a reader needs.
    logging.getLogger("src.response.audit").setLevel(logging.WARNING)

    analyst = AnalystModel(
        analyst_response_seconds=args.analyst_response_seconds,
        baseline_triage_seconds_per_alert=args.baseline_triage_seconds,
        baseline_analysts=args.baseline_analysts,
    )
    oracle: TriageOracle = (
        load_replay(args.triage_replay) if args.triage_replay else StubTriageOracle()
    )

    streams: dict[str, Any] = {}
    chains_verified = 0

    with tempfile.TemporaryDirectory(prefix="heimdall-comparison-") as tmp:
        workdir = Path(tmp)
        plan: list[tuple[str, Any]] = [(name, "scenario") for name in args.scenarios]
        if not args.no_benign_stream:
            plan.append(("benign-only", "benign"))

        for name, kind in plan:
            per_seed: list[dict[str, Any]] = []
            for seed in args.seeds:
                if kind == "scenario":
                    stream, feed = build_scenario_stream(
                        name, seed, noise=args.noise, num_hosts=args.num_hosts
                    )
                else:
                    stream, feed = build_benign_stream(
                        seed, count=args.benign_events, num_hosts=args.num_hosts
                    )
                logger.info("replaying %s seed=%d (%d events)", name, seed, len(stream.events))
                result = run_pair(
                    stream, feed=feed, analyst=analyst, oracle=oracle, workdir=workdir
                )
                for arm in ("baseline", "heimdall"):
                    if not result[arm]["audit"]["chain_ok"]:
                        raise RuntimeError(
                            f"audit chain failed verification for {arm} on {name} seed {seed}: "
                            f"{result[arm]['audit']['problems']}"
                        )
                    chains_verified += 1
                per_seed.append(result)

            streams[name] = {
                "per_seed": per_seed,
                "aggregate": {
                    "baseline": aggregate_over_seeds([r["baseline"] for r in per_seed]),
                    "heimdall": aggregate_over_seeds([r["heimdall"] for r in per_seed]),
                    "comparison": aggregate_over_seeds([r["comparison"] for r in per_seed]),
                },
            }

    baseline_config = BaselineConfig()
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "data_provenance": {
            "synthetic": True,
            "source": "scripts/enterprise_event_generator",
            "note": (
                "Synthetic-data results only. Not production accuracy, not measured against "
                "real traffic, a real adversary or a real analyst."
            ),
        },
        "seeds": list(args.seeds),
        "triage_oracle": {
            "name": getattr(oracle, "name", type(oracle).__name__),
            "measures_detection_quality": bool(getattr(oracle, "measures_detection_quality", False)),
            "detail": (
                "recorded verdicts replayed from a live run"
                if args.triage_replay
                else "deterministic stand-in; configured miss and false-alarm rates, "
                     "not a measurement of the LLM reasoning path"
            ),
        },
        "assumptions": analyst.assumptions(),
        "normalisations": [
            f"All stream timestamps re-based so the first event is {ANCHOR.isoformat()}, "
            "preserving event spacing, so the baseline's off-hours rule does not depend on "
            "what time the harness ran.",
            "The baseline is given the simulated network's known-malicious addresses as a "
            "threat-intel feed, modelling a reputation subscription. This strengthens the "
            "control arm.",
            f"{args.noise} background benign events are mixed into each scenario stream, so a "
            "false-positive rate is measured against realistic traffic rather than against an "
            "all-attack stream.",
            "Approval turnaround is a fixed delay in both arms rather than a second queue. "
            "This favours the baseline, which needs far more approvals.",
            "Alert ids are reassigned deterministically from the stream name, seed and event "
            "position, because the generator mints them with an unseeded uuid4(). Without this, "
            "the same seed would produce different ids and a different set of modelled triage "
            "misses on every run.",
            "The baseline's triage queue starts empty, so the first malicious ticket is worked "
            "immediately and its MTTD is one triage interval. A real queue carries a backlog, "
            "which would raise baseline MTTD; the empty queue is the conservative choice and is "
            "kept deliberately.",
        ],
        "baseline_rules": [
            {"name": rule.name, "summary": rule.summary, "rationale": rule.rationale}
            for rule in BASELINE_RULES
        ],
        "baseline_config": {
            "level_threshold": baseline_config.level_threshold,
            "failed_login_threshold": baseline_config.failed_login_threshold,
            "failed_login_window_seconds": baseline_config.failed_login_window_seconds,
            "business_hours": (
                f"{baseline_config.business_hours_start}-{baseline_config.business_hours_end} UTC, "
                "Monday to Friday"
            ),
            "isolation_level": baseline_config.isolation_level,
            "threat_intel_feed": "simulated network's known-malicious externals",
        },
        "repo": get_git_info(),
        "library_versions": get_library_versions(),
        "audit_chains_verified": chains_verified,
        "streams": streams,
    }
    payload["findings"] = derive_findings(streams)

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    plots: list[Path] = []
    if not args.no_plots:
        plots, skipped = render_plots(payload, out_dir)
        if skipped:
            payload["plots_skipped"] = skipped
    else:
        payload["plots_skipped"] = "disabled with --no-plots"

    json_path = out_dir / "comparison.json"
    json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    md_path = out_dir / "comparison.md"
    md_path.write_text(render_markdown(payload, plots), encoding="utf-8")

    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    for plot in plots:
        print(f"wrote {plot}")
    for finding in payload["findings"]:
        print(f"finding [{finding['severity']}] {finding['summary']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
