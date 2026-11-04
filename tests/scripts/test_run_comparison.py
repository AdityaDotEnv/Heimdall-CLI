"""The comparison harness entry point (issue #119, TG#4).

Covers the parts of the script that decide whether a result is trustworthy:
stream construction, the timestamp re-basing that makes runs reproducible, the
guard against scoring an unlabelled scenario, and that a full run produces both
artefacts with the honesty labels the acceptance criteria require.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from scripts.run_comparison import (
    ANCHOR,
    build_benign_stream,
    build_scenario_stream,
    derive_findings,
    main,
)


# ── Stream construction ─────────────────────────────────────────────────────


def test_scenario_stream_is_labelled_and_mixed():
    stream, feed = build_scenario_stream("apt-intrusion", seed=3, noise=40, num_hosts=20)
    assert any(event.malicious for event in stream.events)
    assert any(not event.malicious for event in stream.events), "needs benign traffic for an FPR"
    assert feed, "the baseline must receive a threat-intel feed"


def test_stream_timestamps_are_rebased_to_a_fixed_anchor():
    """Otherwise the baseline's off-hours rule depends on when the harness ran."""
    stream, _ = build_scenario_stream("ransomware", seed=1, noise=10, num_hosts=15)
    assert min(event.alert.ts for event in stream.events) == ANCHOR


def test_rebasing_preserves_event_spacing():
    first, _ = build_scenario_stream("ransomware", seed=5, noise=0, num_hosts=15)
    stamps = sorted(event.alert.ts for event in first.events)
    gaps = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
    assert any(gap > 0 for gap in gaps), "a scenario collapsed to a single instant"


def test_scenario_streams_are_reproducible():
    one, _ = build_scenario_stream("apt-intrusion", seed=9, noise=20, num_hosts=20)
    two, _ = build_scenario_stream("apt-intrusion", seed=9, noise=20, num_hosts=20)
    assert [e.alert.id for e in one.events] == [e.alert.id for e in two.events]
    assert [e.alert.ts for e in one.events] == [e.alert.ts for e in two.events]


def test_benign_stream_contains_no_attack():
    """The control stream: every case either arm opens here is a false alarm."""
    stream, _ = build_benign_stream(seed=2, count=40, num_hosts=15)
    assert stream.events
    assert not any(event.malicious for event in stream.events)
    assert stream.ground_truth_incidents() == {}


def test_alerts_are_built_through_the_production_parser():
    """The arms must see alerts as WazuhClient would build them, labels stripped."""
    stream, _ = build_scenario_stream("ransomware", seed=4, noise=5, num_hosts=15)
    for event in stream.events:
        assert event.alert.full_log is not None
        assert "_ground_truth" not in event.alert.full_log


def test_unlabelled_scenario_is_refused(monkeypatch):
    """The silent-zero guard: an unlabelled scenario must raise, not score zero."""
    import scripts.run_comparison as module

    class Unlabelled:
        events = [{"id": "x", "timestamp": ANCHOR.isoformat(), "rule": {"id": "1", "level": 3}}]

    monkeypatch.setitem(module.SCENARIOS, "unlabelled", lambda net, rng: Unlabelled())
    with pytest.raises(ValueError, match="no events labelled malicious"):
        build_scenario_stream("unlabelled", seed=1, noise=0, num_hosts=10)


# ── Findings ────────────────────────────────────────────────────────────────


def _streams_payload(*, auto_approved: int, missed: int, quality: bool = False) -> dict:
    arm = {
        "actions": {"recommended": 4, "auto_approved": auto_approved, "human_approved": 4},
        "incident_level": {"missed_incidents": missed, "cases_opened": 2},
        "measures_detection_quality": quality,
    }
    return {
        "apt-intrusion": {
            "per_seed": [{"seed": 1, "heimdall": arm, "baseline": {"incident_level": {"missed_incidents": missed}}}]
        }
    }


def test_finding_fires_when_auto_approval_never_applied():
    findings = derive_findings(_streams_payload(auto_approved=0, missed=0))
    assert any(f["id"] == "auto-approval-never-applied" for f in findings)


def test_finding_is_silent_when_auto_approval_did_apply():
    findings = derive_findings(_streams_payload(auto_approved=2, missed=0))
    assert not any(f["id"] == "auto-approval-never-applied" for f in findings)


def test_finding_is_silent_when_the_baseline_misses_something():
    findings = derive_findings(_streams_payload(auto_approved=2, missed=1))
    assert not any(f["id"] == "baseline-detects-everything" for f in findings)


# ── End to end ──────────────────────────────────────────────────────────────


@pytest.fixture
def report(tmp_path):
    exit_code = main([
        "--scenarios", "ransomware",
        "--seeds", "1", "2",
        "--noise", "25",
        "--benign-events", "25",
        "--num-hosts", "15",
        "--no-plots",
        "--out-dir", str(tmp_path),
    ])
    assert exit_code == 0
    return tmp_path, json.loads((tmp_path / "comparison.json").read_text())


def test_run_writes_both_artefacts(report):
    out_dir, _ = report
    assert (out_dir / "comparison.json").exists()
    assert (out_dir / "comparison.md").exists()


def test_results_are_labelled_as_synthetic(report):
    """Acceptance criterion: results must not read as production accuracy."""
    out_dir, payload = report
    assert payload["data_provenance"]["synthetic"] is True
    text = (out_dir / "comparison.md").read_text()
    assert "synthetic-data results, not production accuracy" in text


def test_report_states_every_assumption(report):
    """Acceptance criterion: the report states the analyst and baseline delays."""
    out_dir, payload = report
    assumptions = payload["assumptions"]
    for key in (
        "analyst_response_seconds",
        "baseline_triage_seconds_per_alert",
        "heimdall_triage_seconds",
        "baseline_analysts",
    ):
        assert key in assumptions
    text = (out_dir / "comparison.md").read_text()
    assert "## Assumptions" in text
    assert "`analyst_response_seconds`" in text


def test_report_lists_the_baseline_rules(report):
    """Acceptance criterion: the baseline is documented and its rules listed."""
    out_dir, payload = report
    names = {rule["name"] for rule in payload["baseline_rules"]}
    assert names == {
        "severity-threshold", "failed-login-burst", "known-bad-ip", "off-hours-login",
    }
    text = (out_dir / "comparison.md").read_text()
    for name in names:
        assert f"`{name}`" in text


def test_ci_safe_run_marks_quality_as_provisional(report):
    """Without a live or recorded oracle, quality numbers must not be claimed."""
    out_dir, payload = report
    assert payload["triage_oracle"]["measures_detection_quality"] is False
    assert "provisional" in (out_dir / "comparison.md").read_text()


def test_every_audit_chain_was_verified(report):
    _, payload = report
    assert payload["audit_chains_verified"] == 2 * 2 * 2  # streams x seeds x arms
    for block in payload["streams"].values():
        for seed_result in block["per_seed"]:
            for arm in ("baseline", "heimdall"):
                assert seed_result[arm]["audit"]["chain_ok"] is True


def test_multi_seed_results_report_mean_and_deviation(report):
    _, payload = report
    leaf = payload["streams"]["ransomware"]["aggregate"]["baseline"]["workload"]["cases_presented"]
    assert set(leaf) == {"mean", "std", "min", "max", "n"}
    assert leaf["n"] == 2


def test_report_records_provenance(report):
    _, payload = report
    assert payload["repo"]["commit"]
    assert payload["library_versions"]
