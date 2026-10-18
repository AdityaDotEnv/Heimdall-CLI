"""Tests for src.xai.quality -- the pre-registered explanation-quality metrics (issue #136)."""

from __future__ import annotations

import numpy as np
import pytest

from src.xai import quality


class TestRanking:
    def test_ranks_by_absolute_value_descending(self) -> None:
        assert list(quality.rank_features([0.1, -3.0, 2.0])) == [1, 2, 0]

    def test_signed_ranking_puts_negative_last(self) -> None:
        assert list(quality.rank_features([0.1, -3.0, 2.0], signed=True)) == [2, 0, 1]

    def test_ties_broken_by_lower_index(self) -> None:
        assert list(quality.rank_features([1.0, -1.0, 1.0, 0.0])) == [0, 1, 2, 3]

    def test_top_k_always_returns_exactly_k(self) -> None:
        assert quality.top_k(np.zeros(10), 3) == {0, 1, 2}


class TestStability:
    def test_jaccard(self) -> None:
        assert quality.jaccard({1, 2}, {2, 3}) == pytest.approx(1 / 3)
        assert quality.jaccard(set(), set()) == 1.0

    def test_identical_runs_are_perfectly_stable(self) -> None:
        run = [5.0, 4.0, 3.0, 0.1, 0.0]
        out = quality.stability([run, run, run], k=3)
        assert out["mean_jaccard"] == 1.0 and out["min_jaccard"] == 1.0 and out["runs"] == 3

    def test_disjoint_runs_score_zero(self) -> None:
        out = quality.stability([[1, 1, 0, 0], [0, 0, 1, 1]], k=2)
        assert out["mean_jaccard"] == 0.0

    def test_needs_two_runs(self) -> None:
        with pytest.raises(ValueError):
            quality.stability([[1.0, 2.0]], k=1)


class TestFaithfulness:
    """On a linear model the true attribution is weight * (x - baseline)."""

    weights = np.array([5.0, 3.0, 1.0, 0.5, 0.0, -0.5, -1.0, -2.0])

    def score(self, batch: np.ndarray) -> np.ndarray:
        return batch @ self.weights

    def test_true_attributions_beat_random_orders(self) -> None:
        x = np.ones(8)
        res = quality.faithfulness_curves(self.score, x, self.weights * x, [np.zeros(8)], n_random=20, seed=1)
        assert res.deletion_gap > 0
        assert res.insertion_gap > 0
        assert res.deletion[0] == pytest.approx(self.score(x[None])[0])
        assert res.deletion[-1] == pytest.approx(0.0)
        assert res.insertion[0] == pytest.approx(0.0)

    def test_reversed_attributions_are_worse_than_random(self) -> None:
        x = np.ones(8)
        res = quality.faithfulness_curves(self.score, x, -self.weights, [np.zeros(8)], n_random=20, seed=1)
        assert res.deletion_gap < 0
        assert res.insertion_gap < 0

    def test_curves_average_over_background_draws(self) -> None:
        x = np.ones(8)
        a = quality.faithfulness_curves(self.score, x, self.weights, [np.zeros(8)], n_random=2, seed=0)
        b = quality.faithfulness_curves(self.score, x, self.weights, [np.full(8, 2.0)], n_random=2, seed=0)
        both = quality.faithfulness_curves(self.score, x, self.weights, [np.zeros(8), np.full(8, 2.0)], n_random=2, seed=0)
        assert np.allclose(both.deletion, (np.array(a.deletion) + np.array(b.deletion)) / 2)

    def test_perturbation_batch_modes(self) -> None:
        x, base = np.array([1.0, 2.0, 3.0, 4.0]), np.zeros(4)
        order = np.array([3, 0, 1, 2])
        dele = quality.perturbation_batch(x, base, order, [0.0, 0.5, 1.0], "deletion")
        ins = quality.perturbation_batch(x, base, order, [0.0, 0.5, 1.0], "insertion")
        assert dele.tolist() == [[1, 2, 3, 4], [0, 2, 3, 0], [0, 0, 0, 0]]
        assert ins.tolist() == [[0, 0, 0, 0], [1, 0, 0, 4], [1, 2, 3, 4]]
        with pytest.raises(ValueError):
            quality.perturbation_batch(x, base, order, [0.5], "other")

    def test_deterministic_for_fixed_seed(self) -> None:
        x = np.ones(8)
        a = quality.faithfulness_curves(self.score, x, self.weights, [np.zeros(8)], seed=3)
        b = quality.faithfulness_curves(self.score, x, self.weights, [np.zeros(8)], seed=3)
        assert a.to_dict() == b.to_dict()

    def test_summary(self) -> None:
        x = np.ones(8)
        good = quality.faithfulness_curves(self.score, x, self.weights, [np.zeros(8)], seed=0)
        bad = quality.faithfulness_curves(self.score, x, -self.weights, [np.zeros(8)], seed=0)
        s = quality.summarize_curves([good, bad])
        assert s["n"] == 2 and s["share_deletion_gap_positive"] == 0.5
        assert quality.summarize_curves([]) == {"n": 0}


class TestBaselines:
    def test_masking_baselines_shapes(self) -> None:
        bg = np.random.default_rng(0).normal(size=(50, 4))
        b = quality.masking_baselines(bg, n_background_draws=3, seed=0)
        assert set(b) == {"mean", "median", "background"}
        assert np.allclose(b["mean"][0], 0) and len(b["background"]) == 3
        assert np.allclose(b["median"][0], np.median(bg, axis=0))

    def test_validity_flags_non_integral_and_out_of_range_values(self) -> None:
        # Raw feature 0 is a count (integral), feature 1 continuous; scaled = raw - 10.
        raw = np.column_stack([np.arange(20, 40, dtype=float), np.linspace(0, 1, 20)])
        scaled = raw - 10.0
        unscale = lambda v: np.asarray(v) + 10.0  # noqa: E731
        real_row = quality.baseline_validity([scaled[3]], scaled, unscale)
        assert real_row["in_observed_range"] == 1.0
        assert real_row["integral_where_expected"] == 1.0
        assert real_row["integral_feature_count"] == 1
        bogus = quality.baseline_validity([np.array([-100.5, -100.0])], scaled, unscale)
        assert bogus["in_observed_range"] == 0.0
        assert bogus["integral_where_expected"] == 0.0
