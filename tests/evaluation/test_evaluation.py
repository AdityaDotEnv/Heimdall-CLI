"""Tests for the evaluation harness.

The rates here are easy to define backwards, and a backwards FPR would make a
detector look good precisely when it is flooding analysts, so each rate is
pinned against a hand-computed matrix rather than a library's answer.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.evaluation.benchmark import (
    DatasetSplit,
    available_datasets,
    rebase_features,
    windows_for_lstm,
)
from src.evaluation.metrics import (
    ConfusionMatrix,
    confusion_matrix,
    evaluate,
    latency_profile,
    percentile,
)


# --------------------------------------------------------------------------- #
# Confusion matrix and rates                                                    #
# --------------------------------------------------------------------------- #


def test_confusion_matrix_counts_each_cell():
    #        truth: 1 1 1 0 0 0
    #   prediction: 1 1 0 1 0 0   -> TP=2 FN=1 FP=1 TN=2
    m = confusion_matrix([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0])

    assert (m.true_positive, m.false_negative, m.false_positive, m.true_negative) == (2, 1, 1, 2)
    assert m.total == 6 and m.actual_positive == 3 and m.actual_negative == 3


def test_fpr_is_over_actual_negatives_and_fnr_over_actual_positives():
    """The two rates have different denominators; swapping them is the classic
    error and makes a noisy detector look precise."""
    # 90 benign (10 wrongly flagged), 10 attacks (4 missed).
    m = ConfusionMatrix(true_positive=6, false_negative=4, false_positive=10, true_negative=80)
    metrics = evaluate([], [], dataset="d", model="m")
    metrics = type(metrics)(matrix=m, dataset="d", model="m")

    assert metrics.false_positive_rate == pytest.approx(10 / 90)
    assert metrics.false_negative_rate == pytest.approx(4 / 10)
    assert metrics.recall == pytest.approx(6 / 10)
    assert metrics.recall == pytest.approx(1 - metrics.false_negative_rate)


def test_accuracy_precision_and_f1():
    m = evaluate([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0])

    assert m.accuracy == pytest.approx(4 / 6)
    assert m.precision == pytest.approx(2 / 3)
    assert m.recall == pytest.approx(2 / 3)
    assert m.f1 == pytest.approx(2 / 3)


def test_a_perfect_and_a_useless_detector_score_as_expected():
    truth = [1, 1, 0, 0]
    assert evaluate(truth, [1, 1, 0, 0]).accuracy == 1.0
    assert evaluate(truth, [1, 1, 0, 0]).false_positive_rate == 0.0

    flags_everything = evaluate(truth, [1, 1, 1, 1])
    assert flags_everything.false_positive_rate == 1.0
    assert flags_everything.false_negative_rate == 0.0


def test_empty_denominators_report_zero_not_nan():
    """No benign traffic means no chance of a false positive; 0.0 keeps the
    results table readable where a NaN would propagate."""
    only_attacks = evaluate([1, 1, 1], [1, 1, 1])

    assert only_attacks.false_positive_rate == 0.0
    assert only_attacks.matrix.actual_negative == 0
    assert evaluate([], []).accuracy == 0.0


def test_mismatched_lengths_are_rejected():
    with pytest.raises(ValueError, match="length mismatch"):
        confusion_matrix([1, 0, 1], [1, 0])


def test_metrics_serialise_for_the_results_file():
    payload = evaluate([1, 0], [1, 0], dataset="NSL-KDD", model="LSTM", notes=["n"]).as_dict()
    json.dumps(payload)

    assert payload["dataset"] == "NSL-KDD" and payload["notes"] == ["n"]
    assert set(payload) >= {"accuracy", "false_positive_rate", "false_negative_rate", "confusion_matrix"}


# --------------------------------------------------------------------------- #
# Latency percentiles                                                           #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("fraction,expected", [(0.0, 1.0), (0.5, 5.5), (1.0, 10.0)])
def test_percentile_interpolates_between_samples(fraction, expected):
    assert percentile(list(range(1, 11)), fraction) == pytest.approx(expected)


def test_percentile_edge_cases():
    assert percentile([], 0.5) == 0.0
    assert percentile([42.0], 0.99) == 42.0
    with pytest.raises(ValueError):
        percentile([1.0, 2.0], 1.5)


def test_latency_profile_reports_the_tail_not_just_the_mean():
    """One slow request among ninety-nine fast ones is invisible in a mean and
    is exactly what a p99 exists to show."""
    durations = [1.0] * 99 + [500.0]
    p = latency_profile("reason", durations)

    assert p.p50 == pytest.approx(1.0)
    assert p.p99 > p.p50
    assert p.maximum == 500.0
    assert p.samples == 100


def test_empty_latency_profile_is_zeroed_not_an_error():
    p = latency_profile("stage", [])
    assert p.samples == 0 and p.p50 == 0.0 and p.as_dict()["p99_ms"] == 0.0


# --------------------------------------------------------------------------- #
# Scaler rebasing -- the correctness-critical step                              #
# --------------------------------------------------------------------------- #


def test_rebasing_recovers_the_target_scalers_space():
    """The whole benchmark rests on this: values standardised by one scaler
    must land in the other's space, or every metric is meaningless."""
    import numpy as np
    from sklearn.preprocessing import StandardScaler

    raw = np.array([[1.0, 500.0], [2.0, 900.0], [3.0, 100.0], [4.0, 250.0]])
    source = StandardScaler().fit(raw)
    target = StandardScaler().fit(raw * 3 + 17)  # a different fit entirely

    rebased = rebase_features(source.transform(raw), source, target)

    assert np.allclose(rebased, target.transform(raw))


def test_rebasing_accepts_bare_mean_and_scale_statistics():
    """A torch checkpoint bundles arrays, not a fitted estimator."""
    import numpy as np
    from sklearn.preprocessing import StandardScaler

    raw = np.array([[10.0], [20.0], [30.0], [40.0]])
    source = StandardScaler().fit(raw)
    mean, scale = np.array([25.0]), np.array([5.0])

    rebased = rebase_features(source.transform(raw), source, (mean, scale))

    assert np.allclose(rebased, (raw - mean) / scale)


def test_skipping_the_rebase_would_change_every_value():
    """Guards the failure this module exists to prevent: feeding a parquet
    straight to a model is silent, not loud."""
    import numpy as np
    from sklearn.preprocessing import StandardScaler

    raw = np.array([[1.0], [1000.0], [50000.0], [7.0]])
    source = StandardScaler().fit(raw)
    target = StandardScaler().fit(raw / 1000.0)
    scaled = source.transform(raw)

    assert not np.allclose(scaled, rebase_features(scaled, source, target))


# --------------------------------------------------------------------------- #
# Windowing                                                                     #
# --------------------------------------------------------------------------- #


def test_windows_take_the_label_of_their_last_event():
    """feature_config.json records label_strategy = last_event."""
    import numpy as np

    split = DatasetSplit(
        name="t",
        features=np.arange(40, dtype="float64").reshape(20, 2),
        labels=np.array([0] * 9 + [1] + [0] * 9 + [1]),
        feature_names=["a", "b"],
    )
    sequences, labels, dropped = windows_for_lstm(split, window=10)

    assert sequences.shape == (2, 10, 2)
    assert labels.tolist() == [1, 1]
    assert dropped == 0


def test_trailing_rows_that_cannot_fill_a_window_are_dropped():
    import numpy as np

    split = DatasetSplit("t", np.zeros((25, 2)), np.zeros(25, dtype=int), ["a", "b"])
    sequences, labels, dropped = windows_for_lstm(split, window=10)

    assert sequences.shape[0] == 2 and len(labels) == 2
    assert dropped == 5


# --------------------------------------------------------------------------- #
# Dataset availability                                                          #
# --------------------------------------------------------------------------- #


def test_an_lfs_pointer_is_reported_as_unusable_not_as_data(tmp_path):
    """A pointer is a plausible-looking file of the wrong kind; silently
    reading one is how a benchmark ends up scoring nothing."""
    dataset = tmp_path / "nslkdd"
    dataset.mkdir()
    (dataset / "test.parquet").write_text(
        "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 123\n"
    )

    status = available_datasets(data_root=tmp_path)
    assert "lfs-pointer" in status["nslkdd"]
    assert status["cicids2017"] == "missing"


def test_loading_an_lfs_pointer_raises_with_the_fix(tmp_path):
    from src.evaluation.benchmark import _load_split

    dataset = tmp_path / "nslkdd"
    dataset.mkdir()
    (dataset / "test.parquet").write_text("version https://git-lfs.github.com/spec/v1\n")

    with pytest.raises(FileNotFoundError, match="git lfs pull"):
        _load_split("nslkdd", "test", tmp_path)


# --------------------------------------------------------------------------- #
# Published results                                                             #
# --------------------------------------------------------------------------- #


def test_published_results_are_present_and_internally_consistent():
    """The committed results file must agree with itself: a hand-edited
    figure would desynchronise the matrix from the rates."""
    path = Path("docs/assets/evaluation/results.json")
    if not path.is_file():
        pytest.skip("no published results; run scripts/run_evaluation.py")

    payload = json.loads(path.read_text())
    for name, entry in payload["results"].items():
        m = entry["metrics"]
        cm = m["confusion_matrix"]
        total = sum(cm.values())
        assert total == m["samples"], f"{name}: matrix sums to {total}, samples says {m['samples']}"

        negatives = cm["false_positive"] + cm["true_negative"]
        positives = cm["true_positive"] + cm["false_negative"]
        if negatives:
            assert m["false_positive_rate"] == pytest.approx(cm["false_positive"] / negatives, abs=1e-5)
        if positives:
            assert m["false_negative_rate"] == pytest.approx(cm["false_negative"] / positives, abs=1e-5)
        assert m["accuracy"] == pytest.approx((cm["true_positive"] + cm["true_negative"]) / total, abs=1e-5)


def test_published_results_document_their_limitations():
    """The criteria ask for figures the available data cannot fully support;
    the published document must say so rather than imply full coverage."""
    path = Path("docs/evaluation_results.md")
    if not path.is_file():
        pytest.skip("no published results document")

    text = path.read_text()
    assert "Known limitations" in text
    assert "22,544" in text, "the canonical KDDTest+ gap must be stated"
    assert "Friday" in text, "the missing Friday subset must be stated"
    assert "Table 2.1" in text, "the absent baseline table must be stated"


@pytest.mark.parametrize("chart", ["error_rates.png", "metrics.png", "latency.png"])
def test_published_charts_exist(chart):
    path = Path("docs/assets/evaluation") / chart
    if not Path("docs/evaluation_results.md").is_file():
        pytest.skip("no published results")
    assert path.is_file() and path.stat().st_size > 1000, f"{chart} missing or truncated"
