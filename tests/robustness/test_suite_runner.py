"""The robustness runner and report (issue #122, TG#7).

The report is the deliverable, so the machinery that produces it needs its own
tests -- particularly the parts that decide what a result *means*. A runner that
quietly turns a broken case into a pass, or a skip into a green run, would make
the whole document misleading in the one direction that matters.
"""

from __future__ import annotations

import json

import pytest

from src.evaluation.robustness import (
    REQ_LIVE_LLM,
    REQ_MODELS,
    Category,
    CaseContext,
    CaseOutcome,
    RobustnessCase,
    run_case,
    run_suite,
)


def make_case(
    case_id: str,
    *,
    outcome: CaseOutcome | None = None,
    raises: Exception | None = None,
    requires=(),
    category: Category = Category.ACTION_ABUSE,
) -> RobustnessCase:
    def run(ctx: CaseContext) -> CaseOutcome:
        if raises is not None:
            raise raises
        return outcome or CaseOutcome(passed=True, detail="fine")

    return RobustnessCase(
        id=case_id,
        category=category,
        attack="a synthetic attack used to test the runner",
        expectation="a synthetic expectation long enough to be meaningful",
        run=run,
        requires=frozenset(requires),
    )


@pytest.fixture
def context(tmp_path) -> CaseContext:
    return CaseContext(workdir=tmp_path)


# ── Case outcomes ───────────────────────────────────────────────────────────


def test_a_passing_case_is_passed(context):
    result = run_case(make_case("A", outcome=CaseOutcome(passed=True, detail="held")), context)
    assert result.status == "passed"
    assert result.detail == "held"


def test_a_failing_case_is_failed_not_errored(context):
    result = run_case(make_case("B", outcome=CaseOutcome(passed=False, detail="did not hold")), context)
    assert result.status == "failed"
    assert result.ran is True


def test_a_raising_case_is_errored_not_failed(context):
    """A case that could not reach its assertion established nothing.

    Conflating the two would let a broken case masquerade as a discovered
    weakness -- or hide one.
    """
    result = run_case(make_case("C", raises=ValueError("broken case")), context)
    assert result.status == "errored"
    assert "ValueError" in result.detail
    assert "broken case" in result.detail


def test_observed_evidence_survives_into_the_result(context):
    case = make_case("D", outcome=CaseOutcome(passed=True, detail="ok", observed={"k": 1}))
    assert run_case(case, context).observed == {"k": 1}


# ── Skipping ────────────────────────────────────────────────────────────────


def test_live_cases_are_skipped_without_a_client(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("L", requires=(REQ_LIVE_LLM,))],
        include_models=False,
    )
    assert report.counts["skipped"] == 1
    assert report.live_llm_available is False
    assert report.results[0].ran is False


def test_live_cases_run_when_a_client_is_supplied(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("L", requires=(REQ_LIVE_LLM,))],
        llm_client=object(),
        llm_model="test-model",
        include_models=False,
    )
    assert report.counts["passed"] == 1
    assert report.live_llm_available is True


def test_model_cases_are_skipped_when_disabled(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("M", requires=(REQ_MODELS,))],
        include_models=False,
    )
    assert report.counts["skipped"] == 1
    assert "disabled" in report.results[0].detail


def test_a_skip_reason_is_always_reported(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("L", requires=(REQ_LIVE_LLM,))],
        live_skip_reason="no Ollama answered at http://localhost:11434",
        include_models=False,
    )
    assert "Ollama" in report.results[0].detail


# ── Report semantics ────────────────────────────────────────────────────────


def test_skips_alone_do_not_make_a_run_not_ok(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("P"), make_case("L", requires=(REQ_LIVE_LLM,))],
        include_models=False,
    )
    assert report.ok is True
    assert report.counts == {"passed": 1, "failed": 0, "skipped": 1, "errored": 0}


def test_a_failure_makes_the_run_not_ok(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("P"), make_case("F", outcome=CaseOutcome(passed=False, detail="no"))],
        include_models=False,
    )
    assert report.ok is False
    assert [r.case.id for r in report.failures] == ["F"]


def test_an_error_makes_the_run_not_ok(tmp_path):
    """A broken case is not a passing one."""
    report = run_suite(
        workdir=tmp_path,
        cases=[make_case("E", raises=RuntimeError("x"))],
        include_models=False,
    )
    assert report.ok is False
    assert report.failures[0].status == "errored"


def test_results_are_grouped_by_category(tmp_path):
    report = run_suite(
        workdir=tmp_path,
        cases=[
            make_case("A", category=Category.PROMPT_INJECTION),
            make_case("B", category=Category.ACTION_ABUSE),
            make_case("C", category=Category.ACTION_ABUSE),
        ],
        include_models=False,
    )
    grouped = report.by_category()
    assert len(grouped["action-abuse"]) == 2
    assert len(grouped["prompt-injection"]) == 1


def test_the_report_serialises(tmp_path):
    report = run_suite(workdir=tmp_path, cases=[make_case("A")], include_models=False)
    payload = report.to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["cases"][0]["attack"]
    assert payload["cases"][0]["expectation"]


# ── The script ──────────────────────────────────────────────────────────────


def test_the_script_writes_both_artefacts_and_exits_zero(tmp_path):
    from scripts.run_robustness_suite import main

    exit_code = main([
        "--category", "action-abuse",
        "--no-models",
        "--out-dir", str(tmp_path),
    ])
    assert exit_code == 0
    assert (tmp_path / "robustness.json").exists()
    assert (tmp_path / "robustness.md").exists()


def test_the_report_states_the_fail_safe_rule_and_limitations(tmp_path):
    """Acceptance criteria: the rule is documented, and limitations included."""
    from scripts.run_robustness_suite import main

    main(["--category", "action-abuse", "--no-models", "--out-dir", str(tmp_path)])
    text = (tmp_path / "robustness.md").read_text()
    assert "## The fail-safe rule" in text
    assert "escalates to a human and does not act" in text
    assert "## Known limitations" in text

    payload = json.loads((tmp_path / "robustness.json").read_text())
    assert len(payload["fail_safe_rule"]) >= 5
    assert len(payload["known_limitations"]) >= 4


def test_the_report_separates_the_live_portion(tmp_path):
    """Acceptance criterion: the live-LLM portion is clearly separated."""
    from scripts.run_robustness_suite import main

    main(["--category", "prompt-injection", "--no-models", "--out-dir", str(tmp_path)])
    text = (tmp_path / "robustness.md").read_text()
    assert "The live-model cases did not run" in text
    assert "not run" in text

    payload = json.loads((tmp_path / "robustness.json").read_text())
    live = [c for c in payload["cases"] if "live_llm" in c["requires"]]
    assert live and all(c["status"] == "skipped" for c in live)


def test_the_report_lists_a_failure_honestly(tmp_path, monkeypatch):
    """The section exists and names the case, rather than burying it."""
    import scripts.run_robustness_suite as module

    failing = make_case(
        "ZZ-99",
        outcome=CaseOutcome(passed=False, detail="the guard let it through", observed={"seen": "bad"}),
        category=Category.ACTION_ABUSE,
    )
    monkeypatch.setattr(module, "all_cases", lambda: (failing,))

    exit_code = module.main(["--no-models", "--out-dir", str(tmp_path)])
    assert exit_code == 1, "a failing case must fail the run"

    text = (tmp_path / "robustness.md").read_text()
    assert "ZZ-99" in text
    assert "the guard let it through" in text
    assert "## Failures" in text
    assert "No case that ran failed" not in text
