#!/usr/bin/env python3
"""Run the detection-validation lab and write its manifest (#156, QoL#5).

    .venv/bin/python scripts/run_validation_lab.py                 # synthetic
    .venv/bin/python scripts/run_validation_lab.py --replay captures.json

Synthetic mode drives each exercise's generated telemetry through the real
ingestion and detection path. It validates the harness, the diagnosis and the
manifest -- not Heimdall against real telemetry -- and the report says so in its
first paragraph.

Replay mode takes a JSON map of ``{exercise-name: capture-file}`` and pushes
sanitised captures from real exercises through the production ingestion path.
That is the strongest validation available without a live host.

Genuine live-telemetry validation needs the isolated lab in
``docs/validation_lab.md`` and cannot be produced from this process. The report
never claims end-to-end validation on synthetic data alone, and exits non-zero
if asked to while providing none.

Writes ``results/validation_lab.json`` and ``results/validation_lab.md``.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.lab.records import DetectionOutcome, ExerciseManifest  # noqa: E402
from src.lab.runner import run_replay_validation, run_synthetic_validation  # noqa: E402

logger = logging.getLogger("validation_lab")


def _build_detection_service():
    """The real LSTM detector, or None when its artifacts are absent."""
    try:
        from src.detection.lstm_detector import LSTMDetector
        from src.detection.service import DetectionService

        lstm = LSTMDetector()
        lstm._ensure_loaded()
        return DetectionService(lstm_detector=lstm)
    except Exception as exc:  # noqa: BLE001
        logger.info("detection service unavailable, rule and correlation layers only: %s", exc)
        return None


def render_markdown(manifest: ExerciseManifest) -> str:
    lines: list[str] = []
    add = lines.append
    counts = manifest.counts()

    add("# Detection-validation lab results")
    add("")
    add(f"Generated {manifest.generated_at.isoformat()}")
    add("")

    if not manifest.validates_end_to_end:
        add("> **This run does not validate Heimdall against genuine telemetry.** "
            "Every exercise here used "
            f"{', '.join(sorted(o for o in manifest.to_dict()['origins_present']))} data. It")
        add("> validates the ingestion-to-detection path and the diagnosis logic, which is most")
        add("> of what the issue asks, short of a live host. The live lab that produces genuine")
        add("> endpoint telemetry is documented in `docs/validation_lab.md` and needs real VMs")
        add("> this process cannot provision.")
        add("")

    add(f"**{counts['detected']}/{counts['attack_exercises']} attack exercises detected · "
        f"{counts['correctly_ignored']}/{counts['benign_controls']} controls correctly ignored · "
        f"{counts['false_positives']} false positives · {counts['missed']} missed**")
    add("")
    add(manifest.lab_description)
    add("")

    add("## Exercises")
    add("")
    add("| Exercise | ATT&CK | Origin | Outcome | Layers that fired | Diagnosis |")
    add("|---|---|---|---|---|---|")
    for record in manifest.records:
        d = record.to_dict()
        layers = ", ".join(d["layers_fired"]) or "—"
        diagnosis = d["diagnosis"] or ("" if d["succeeded"] else "—")
        add(
            f"| {d['name']} | {d['attack_technique'] or 'n/a'} | {d['origin']} | "
            f"{d['outcome']} | {layers} | {_cell(diagnosis)} |"
        )
    add("")

    failures = [r for r in manifest.records if r.outcome.is_failure]
    if failures:
        add("## Failures, diagnosed")
        add("")
        add("Each missed detection is attributed to the pipeline stage that explains it, so the "
            "fix is pointed at the right place rather than defaulting to retraining.")
        add("")
        for record in failures:
            d = record.to_dict()
            add(f"### {d['name']} — {d['outcome']}")
            add("")
            add(f"- **stage:** {d['failure_stage']}")
            add(f"- **diagnosis:** {d['diagnosis']}")
            add(f"- **guidance:** {d['failure_guidance']}")
            add("")

    add("## Which layers were exercised")
    add("")
    layers = manifest.layers_exercised()
    if layers:
        for name, count in sorted(layers.items(), key=lambda kv: kv[1], reverse=True):
            add(f"- `{name}`: fired in {count} exercise(s)")
    else:
        add("- no detection layer fired in this run")
    add("")

    add("## What this run does not establish")
    add("")
    for limitation in manifest.limitations:
        add(f"- {limitation}")
    add("")

    add("## The exercises, and the tools that drive them")
    add("")
    add("The adversary behaviour is produced by external, audited frameworks on the lab "
        "target, not by this repository. Each exercise names the test to run:")
    add("")
    from src.lab.exercises import EXERCISES

    for exercise in EXERCISES:
        e = exercise.to_dict()
        if e["benign_control"]:
            continue
        add(f"- **{e['name']}** ({e['attack_technique']}): {e['description']}")
        add(f"  - run: {e['reference']}")
        add(f"  - expected telemetry: {', '.join(e['expected_telemetry'])}")
    add("")

    return "\n".join(lines)


def _cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")[:120]


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--replay", type=Path, help="JSON map of {exercise-name: capture-file}")
    parser.add_argument("--seed", type=int, default=7, help="seed for the synthetic run")
    parser.add_argument("--no-detectors", action="store_true",
                        help="skip the ML layer; rule and correlation only")
    parser.add_argument("--require-genuine", action="store_true",
                        help="exit non-zero unless the run used genuine telemetry")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.ERROR,
        format="%(levelname)s %(name)s: %(message)s",
    )

    detection_service = None if args.no_detectors else _build_detection_service()

    if args.replay:
        captures = json.loads(args.replay.read_text(encoding="utf-8"))
        manifest = run_replay_validation(captures, detection_service=detection_service)
    else:
        manifest = run_synthetic_validation(seed=args.seed, detection_service=detection_service)

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "validation_lab.json"
    md_path = out_dir / "validation_lab.md"
    json_path.write_text(json.dumps(manifest.to_dict(), indent=2, default=str), encoding="utf-8")
    md_path.write_text(render_markdown(manifest), encoding="utf-8")

    counts = manifest.counts()
    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    print(
        f"{counts['detected']}/{counts['attack_exercises']} detected, "
        f"{counts['false_positives']} false positives, "
        f"{counts['undiagnosed_failures']} undiagnosed failures"
    )

    if args.require_genuine and not manifest.validates_end_to_end:
        print(
            "ERROR: --require-genuine was set but no exercise used genuine telemetry; "
            "stand up the lab in docs/validation_lab.md",
            file=sys.stderr,
        )
        return 1

    # A false positive on a control, or an undiagnosed miss, is a failed run.
    if counts["false_positives"] or counts["undiagnosed_failures"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
