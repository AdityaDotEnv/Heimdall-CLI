"""The validation runner and its CLI (issue #156, QoL#5).

The acceptance criteria this file covers: at least one benign control and
multiple suspicious/malicious scenarios are exercised, detection outcomes are
recorded, failures are visible and explainable, and results distinguish genuine
telemetry from replayed and synthetic.

The load-bearing test is that a synthetic run cannot claim end-to-end
validation. That claim is the whole thing the issue guards against, and the CLI
exits non-zero if asked to make it without genuine telemetry.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.lab.exercises import attack_exercises, benign_controls
from src.lab.records import TelemetryOrigin
from src.lab.runner import run_synthetic_validation


# ── The exercise catalogue meets the issue's shape ──────────────────────────


def test_there_are_multiple_attack_exercises_and_at_least_one_control():
    assert len(attack_exercises()) >= 3
    assert len(benign_controls()) >= 1


def test_every_attack_exercise_maps_to_an_attack_technique():
    for exercise in attack_exercises():
        assert exercise.attack_technique, f"{exercise.name} has no ATT&CK technique"
        assert exercise.attack_technique.startswith("T")


def test_every_exercise_names_an_external_tool_rather_than_a_payload():
    """The procedures live in audited frameworks, not in this repo."""
    for exercise in attack_exercises():
        reference = exercise.reference.lower()
        assert any(
            tool in reference for tool in ("atomic red team", "caldera", "atomic t", "nmap")
        ), f"{exercise.name} does not reference an external tool"


def test_no_exercise_embeds_a_runnable_command():
    """A validation checklist, not an attack toolkit."""
    from src.lab.exercises import EXERCISES

    for exercise in EXERCISES:
        blob = json.dumps(exercise.to_dict()).lower()
        for token in ("hydra ", "sshpass", "nmap -", "; rm ", "&&", "| bash", "| sh"):
            assert token not in blob, f"{exercise.name} embeds command syntax: {token!r}"


def test_controls_carry_no_attack_technique():
    for control in benign_controls():
        assert control.attack_technique == ""


# ── The synthetic run ────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def manifest():
    return run_synthetic_validation(seed=7)


def test_a_synthetic_run_does_not_claim_end_to_end_validation(manifest):
    """The whole point of the origin field, as one assertion."""
    assert manifest.validates_end_to_end is False


def test_every_record_is_synthetic(manifest):
    assert all(r.origin is TelemetryOrigin.SYNTHETIC for r in manifest.records)


def test_the_attacks_are_detected(manifest):
    counts = manifest.counts()
    assert counts["detected"] == counts["attack_exercises"]
    assert counts["missed"] == 0


def test_the_controls_are_not_flagged(manifest):
    counts = manifest.counts()
    assert counts["correctly_ignored"] == counts["benign_controls"]
    assert counts["false_positives"] == 0


def test_the_run_states_its_limitations(manifest):
    assert manifest.limitations
    assert any("synthetic" in limit.lower() for limit in manifest.limitations)
    assert any("docs/validation_lab.md" in limit for limit in manifest.limitations)


def test_the_run_records_which_layers_fired(manifest):
    """An acceptance criterion: document which layers actually fired."""
    assert manifest.layers_exercised()


def test_the_run_is_reproducible_for_a_seed():
    first = run_synthetic_validation(seed=11)
    second = run_synthetic_validation(seed=11)
    assert [r.outcome for r in first.records] == [r.outcome for r in second.records]


def test_the_manifest_serialises(manifest):
    json.loads(json.dumps(manifest.to_dict(), default=str))


# ── The CLI ──────────────────────────────────────────────────────────────────


def test_the_script_writes_both_artefacts(tmp_path):
    from scripts.run_validation_lab import main

    code = main(["--no-detectors", "--out-dir", str(tmp_path)])
    assert code == 0
    assert (tmp_path / "validation_lab.json").is_file()
    assert (tmp_path / "validation_lab.md").is_file()


def test_the_report_says_it_does_not_validate_against_genuine_telemetry(tmp_path):
    from scripts.run_validation_lab import main

    main(["--no-detectors", "--out-dir", str(tmp_path)])
    text = (tmp_path / "validation_lab.md").read_text()
    assert "does not validate Heimdall against genuine telemetry" in text
    assert "docs/validation_lab.md" in text


def test_require_genuine_fails_a_synthetic_run(tmp_path):
    """The guard against claiming what synthetic data cannot establish."""
    from scripts.run_validation_lab import main

    code = main(["--no-detectors", "--require-genuine", "--out-dir", str(tmp_path)])
    assert code == 1


def test_the_report_names_the_tools_that_drive_the_exercises(tmp_path):
    from scripts.run_validation_lab import main

    main(["--no-detectors", "--out-dir", str(tmp_path)])
    text = (tmp_path / "validation_lab.md").read_text()
    assert "Atomic Red Team" in text or "CALDERA" in text


def test_replay_of_a_missing_capture_is_recorded_as_no_telemetry(tmp_path):
    from src.lab.runner import run_replay_validation

    manifest = run_replay_validation({"ssh-brute-force": str(tmp_path / "absent.jsonl")})
    assert len(manifest.records) == 1
    record = manifest.records[0]
    assert record.origin is TelemetryOrigin.REPLAYED
    assert record.outcome.value == "no-telemetry"


def test_replay_reads_a_capture_through_the_production_reader(tmp_path):
    from datetime import datetime, timezone

    from src.lab.runner import run_replay_validation

    capture = tmp_path / "brute.jsonl"
    lines = []
    for i in range(5):
        lines.append(json.dumps({
            "id": f"cap-{i}",
            "timestamp": datetime(2026, 8, 1, tzinfo=timezone.utc).isoformat(),
            "rule": {"id": "5710", "level": 10, "description": "SSH auth failure"},
            "agent": {"id": "001", "name": "target-01"},
            "data": {"srcip": "198.51.100.9"},
            "decoder": {"name": "sshd"},
        }))
    capture.write_text("\n".join(lines) + "\n", encoding="utf-8")

    manifest = run_replay_validation({"ssh-brute-force": str(capture)})
    record = manifest.records[0]
    assert record.origin is TelemetryOrigin.REPLAYED
    assert record.events_ingested == 5
    assert record.outcome.value == "detected"
    assert manifest.validates_end_to_end is False, "replay is still not live"
