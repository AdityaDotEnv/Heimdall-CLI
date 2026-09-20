"""Tests for the XAI quality assessment.

The fidelity measure has a failure mode that would otherwise read as a perfect
score, and the readability survey must never invent a rating. Both are pinned
here, because either one silently going wrong would produce an evaluation that
flatters the system it is evaluating.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

import pytest

from src.evaluation.xai import (
    CONSISTENCY_RUNS,
    CONSISTENCY_TOP_K,
    FIDELITY_TARGET,
    READABILITY_TARGET,
    REQUIRED_ANNOTATORS,
    consistency,
    fidelity,
    perturb,
    read_survey,
    top_features,
    write_results,
    write_survey_template,
)


@dataclass
class Attribution:
    feature_name: str
    attribution: float


def attrs(*pairs: tuple[str, float]) -> list[Attribution]:
    return [Attribution(n, v) for n, v in pairs]


# --------------------------------------------------------------------------- #
# Ranking                                                                       #
# --------------------------------------------------------------------------- #


def test_top_features_ranks_by_magnitude_not_sign():
    """A strongly negative attribution is as important as a positive one."""
    ranked = top_features(attrs(("a", 0.1), ("b", -0.9), ("c", 0.5)), top_k=2)
    assert ranked == ["b", "c"]


def test_top_features_handles_fewer_attributions_than_requested():
    assert top_features(attrs(("a", 1.0)), top_k=5) == ["a"]


# --------------------------------------------------------------------------- #
# Consistency                                                                   #
# --------------------------------------------------------------------------- #


def test_a_deterministic_explainer_is_consistent():
    fixed = attrs(("a", 0.9), ("b", 0.5), ("c", 0.3), ("d", 0.1))
    result = consistency(lambda: fixed, explainer="fixed")

    assert result.identical and result.rank_identical
    assert result.jaccard == 1.0 and result.passed
    assert result.runs == CONSISTENCY_RUNS and result.top_k == CONSISTENCY_TOP_K


def test_an_explainer_that_reshuffles_its_top_k_fails():
    sequence = iter([
        attrs(("a", 0.9), ("b", 0.5), ("c", 0.3)),
        attrs(("d", 0.9), ("e", 0.5), ("f", 0.3)),
        attrs(("a", 0.9), ("b", 0.5), ("c", 0.3)),
        attrs(("d", 0.9), ("e", 0.5), ("f", 0.3)),
        attrs(("a", 0.9), ("b", 0.5), ("c", 0.3)),
    ])
    result = consistency(lambda: next(sequence), explainer="unstable")

    assert not result.identical and result.jaccard == 0.0
    assert not result.passed
    assert "appearing in some runs but not others" in " ".join(result.notes)


def test_a_stable_set_with_unstable_ordering_is_recorded_separately():
    """The criterion asks only that the set match, but an explainer that
    reorders every run still reads as unreliable to an analyst."""
    sequence = iter([
        attrs(("a", 0.9), ("b", 0.5), ("c", 0.3)),
        attrs(("b", 0.9), ("a", 0.5), ("c", 0.3)),
        attrs(("c", 0.9), ("b", 0.5), ("a", 0.3)),
        attrs(("a", 0.9), ("c", 0.5), ("b", 0.3)),
        attrs(("b", 0.9), ("c", 0.5), ("a", 0.3)),
    ])
    result = consistency(lambda: next(sequence), explainer="reordering")

    assert result.identical and result.passed
    assert not result.rank_identical
    assert "ordering is not" in " ".join(result.notes)


def test_consistency_row_carries_the_target_and_outcome():
    row = consistency(lambda: attrs(("a", 1.0), ("b", 0.5), ("c", 0.1)), explainer="e").as_row()
    assert row["metric"] == "consistency" and row["target"] == 1.0 and row["passed"] is True


# --------------------------------------------------------------------------- #
# Fidelity                                                                      #
# --------------------------------------------------------------------------- #


def test_perturbation_scales_noise_to_each_features_magnitude():
    """A feature in bytes must not be perturbed by the same absolute amount
    as one expressed as a rate."""
    import numpy as np

    cloud = perturb(np.array([1.0, 10_000.0]), samples=400, scale=0.25, seed=1)

    assert cloud.shape == (400, 2)
    assert cloud[:, 1].std() > cloud[:, 0].std() * 100


def test_fidelity_is_high_when_the_explained_feature_drives_the_model():
    import numpy as np

    def predict(batch):  # decided entirely by feature 0
        return (batch[:, 0] > 5.0).astype(int)

    result = fidelity(np.array([5.0, 50.0, 50.0]), predict, [0], explainer="good", samples=400)

    assert not result.degenerate
    assert result.accuracy > FIDELITY_TARGET and result.passed


def test_fidelity_is_low_when_the_explanation_names_an_irrelevant_feature():
    """This is the measure's whole purpose: catching an explanation that
    points at a feature the model does not use."""
    import numpy as np

    def predict(batch):
        return (batch[:, 0] > 5.0).astype(int)

    # Feature 2 is pure noise as far as the model is concerned.
    result = fidelity(np.array([5.0, 50.0, 50.0]), predict, [2], explainer="bad", samples=400)

    assert not result.degenerate
    assert result.accuracy < 0.95
    assert not result.passed


def test_a_single_class_neighbourhood_is_reported_as_degenerate_not_perfect():
    """If every perturbation lands on one side of the boundary, a constant
    surrogate scores 100% while explaining nothing. Reporting that as a pass
    would be the most flattering possible bug."""
    import numpy as np

    def always_attack(batch):
        return np.ones(len(batch), dtype=int)

    result = fidelity(np.array([1.0, 2.0]), always_attack, [0], explainer="degenerate", samples=200)

    assert result.degenerate
    assert result.accuracy == 0.0
    assert not result.passed
    assert "same black-box label" in " ".join(result.notes)


def test_fidelity_row_records_the_degenerate_flag_in_its_detail():
    import numpy as np

    row = fidelity(np.array([1.0]), lambda b: np.zeros(len(b), dtype=int), [0],
                   explainer="d", samples=50).as_row()
    assert "DEGENERATE" in row["detail"] and row["passed"] is False


# --------------------------------------------------------------------------- #
# Readability survey                                                            #
# --------------------------------------------------------------------------- #


def test_survey_template_has_a_row_per_explanation_and_annotator(tmp_path):
    path = tmp_path / "survey.csv"
    prompts = write_survey_template(
        [("e1", "shap", "text one"), ("e2", "lime", "text two")], path,
        annotators=("a1", "a2", "a3"),
    )

    rows = list(csv.DictReader(path.open()))
    assert len(rows) == 6
    assert all(r["rating"] == "" for r in rows), "the template must ship unrated"
    assert "text one" in prompts.read_text()
    assert "Tier 1 analyst" in prompts.read_text()


def test_an_unrun_survey_reports_zero_and_says_so(tmp_path):
    """The script must never invent ratings; an empty survey is 'not run',
    not a score."""
    path = tmp_path / "survey.csv"
    write_survey_template([("e1", "shap", "t")], path)

    result = read_survey(path)

    assert result.ratings == 0 and result.annotators == 0 and result.mean == 0.0
    assert not result.passed
    assert "has not been run" in " ".join(result.notes)


def test_a_missing_survey_file_is_not_an_error(tmp_path):
    result = read_survey(tmp_path / "absent.csv")
    assert result.ratings == 0 and not result.passed


def _filled(path: Path, ratings: dict[str, float]) -> None:
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["explanation_id", "explainer", "annotator", "rating", "comment"])
        for annotator, value in ratings.items():
            writer.writerow(["e1", "shap", annotator, value, ""])


def test_a_completed_survey_above_target_passes(tmp_path):
    path = tmp_path / "s.csv"
    _filled(path, {"a1": 4, "a2": 4, "a3": 3, "a4": 5, "a5": 4})

    result = read_survey(path)

    assert result.annotators == REQUIRED_ANNOTATORS
    assert result.mean == pytest.approx(4.0)
    assert result.mean >= READABILITY_TARGET and result.passed


def test_too_few_annotators_cannot_pass_however_high_the_mean(tmp_path):
    path = tmp_path / "s.csv"
    _filled(path, {"a1": 5, "a2": 5})

    result = read_survey(path)

    assert result.mean == 5.0
    assert not result.passed, "two annotators cannot satisfy a five-annotator criterion"
    assert "only 2 annotator(s)" in " ".join(result.notes)


def test_out_of_range_and_non_numeric_ratings_are_discarded(tmp_path):
    path = tmp_path / "s.csv"
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["explanation_id", "explainer", "annotator", "rating", "comment"])
        writer.writerow(["e1", "shap", "a1", "4", ""])
        writer.writerow(["e1", "shap", "a2", "9", ""])       # outside 1-5
        writer.writerow(["e1", "shap", "a3", "good", ""])     # not a number
        writer.writerow(["e1", "shap", "a4", "", ""])         # unfilled

    result = read_survey(path)

    assert result.ratings == 1 and result.mean == 4.0
    joined = " ".join(result.notes)
    assert "out-of-range" in joined and "non-numeric" in joined


def test_per_annotator_spread_exposes_a_single_outlying_rater(tmp_path):
    path = tmp_path / "s.csv"
    _filled(path, {"a1": 5, "a2": 5, "a3": 5, "a4": 5, "a5": 1})

    result = read_survey(path)

    assert result.spread == pytest.approx(4.0)
    assert result.per_annotator_mean["a5"] == 1.0


# --------------------------------------------------------------------------- #
# Result logging                                                                #
# --------------------------------------------------------------------------- #


def test_results_are_appended_with_a_single_header(tmp_path):
    path = tmp_path / "xai_eval.csv"
    row = {"metric": "consistency", "explainer": "shap", "value": 1.0,
           "target": 1.0, "passed": True, "detail": "d"}

    write_results([row], path, timestamp="2024-03-14T09:00:00+00:00")
    write_results([row], path, timestamp="2024-03-14T10:00:00+00:00")

    text = path.read_text()
    assert text.count("timestamp,metric") == 1, "header written once, not per run"
    rows = list(csv.DictReader(path.open()))
    assert len(rows) == 2
    assert {r["timestamp"] for r in rows} == {"2024-03-14T09:00:00+00:00", "2024-03-14T10:00:00+00:00"}


# --------------------------------------------------------------------------- #
# Published artefacts                                                           #
# --------------------------------------------------------------------------- #


def test_published_eval_csv_has_the_expected_columns():
    path = Path("results/xai_eval.csv")
    if not path.is_file():
        pytest.skip("no published results; run scripts/run_xai_evaluation.py")

    rows = list(csv.DictReader(path.open()))
    assert rows, "xai_eval.csv is empty"
    assert set(rows[0]) == {"timestamp", "metric", "explainer", "value", "target", "passed", "detail"}
    assert {r["metric"] for r in rows} >= {"consistency", "fidelity", "readability"}


def test_published_methodology_documents_each_metric_and_its_limits():
    path = Path("docs/xai_evaluation.md")
    if not path.is_file():
        pytest.skip("no published methodology")

    text = path.read_text()
    for section in ("Consistency", "Fidelity", "Readability", "Methodology", "Limitations"):
        assert section in text, f"missing section: {section}"
    assert "Degenerate" in text, "the single-class failure mode must be documented"
    assert "five human annotators" in text or "5 annotators" in text or "REQUIRED" in text or \
        "annotators" in text, "the survey's human requirement must be stated"
