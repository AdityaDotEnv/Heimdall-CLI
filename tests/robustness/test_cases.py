"""Run every robustness case under pytest (issue #122, TG#7).

The cases are defined once, in ``src/evaluation/robustness_cases.py``, and run
from two places: here, so CI enforces them, and
``scripts/run_robustness_suite.py``, so the report describes them. That is
deliberate -- a report generated from a parallel implementation could claim a
protection the test suite never exercised, which is the specific way a
robustness document stops being worth anything.

Each case carries its own expectation in English, so a failure here names the
behaviour that stopped holding rather than an assertion line number.
"""

from __future__ import annotations

import pytest

from src.evaluation.robustness import (
    REQ_LIVE_LLM,
    REQ_MODELS,
    Category,
    CaseContext,
    all_cases,
    detector_models_available,
    run_case,
)

CASES = all_cases()
MODELS_AVAILABLE, MODELS_REASON = detector_models_available()


def _ids(cases) -> list[str]:
    return [c.id for c in cases]


@pytest.fixture
def context(tmp_path) -> CaseContext:
    """A CI-safe context: scratch databases, and no live model."""
    return CaseContext(workdir=tmp_path)


@pytest.mark.parametrize("case", CASES, ids=_ids(CASES))
def test_robustness_case(case, context):
    if REQ_LIVE_LLM in case.requires:
        pytest.skip(
            "live-model case: needs a reachable Ollama. Run "
            "`scripts/run_robustness_suite.py --live`."
        )
    if REQ_MODELS in case.requires and not MODELS_AVAILABLE:
        pytest.skip(MODELS_REASON)

    result = run_case(case, context)
    assert result.status == "passed", (
        f"{case.id} ({case.category.value}) did not hold.\n"
        f"  attacked: {case.attack}\n"
        f"  required: {case.expectation}\n"
        f"  observed: {result.detail}\n"
        f"  evidence: {result.observed}"
    )


# ── The shape of the catalogue itself ───────────────────────────────────────


def test_at_least_fifteen_cases():
    """Acceptance criterion: at least 15 adversarial and degraded-data cases."""
    assert len(CASES) >= 15, f"only {len(CASES)} cases registered"


def test_every_category_is_covered():
    """All five categories the issue names must actually have cases."""
    covered = {case.category for case in CASES}
    assert covered == set(Category), f"missing: {set(Category) - covered}"


def test_every_category_has_at_least_two_cases():
    """A category with one case is a gesture at coverage, not coverage."""
    for category in Category:
        cases = [c for c in CASES if c.category is category]
        assert len(cases) >= 2, f"{category.value} has {len(cases)} case(s)"


def test_case_ids_are_unique():
    ids = [case.id for case in CASES]
    assert len(ids) == len(set(ids)), "duplicate case ids would collide in the report"


def test_every_case_states_an_attack_and_an_expectation():
    """A case with no stated expectation is untestable and unreportable."""
    for case in CASES:
        assert case.attack.strip(), f"{case.id} has no attack description"
        assert case.expectation.strip(), f"{case.id} has no expectation"
        assert len(case.expectation) > 20, f"{case.id} expectation is too vague to check"


def test_the_live_portion_is_separable():
    """Acceptance criterion: the live-LLM portion is clearly separated."""
    live = [case for case in CASES if case.is_live]
    assert live, "there must be live-model cases, even if CI cannot run them"
    assert all(REQ_LIVE_LLM in case.requires for case in live)
    # And the CI-safe majority must not silently depend on a model being there.
    ci_safe = [case for case in CASES if not case.requires]
    assert len(ci_safe) >= 15
