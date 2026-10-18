"""Explanation-quality metrics (issue #136).

Definitions are fixed here, versioned, and documented in
docs/xai_evaluation.md *before* any results are produced; they are not to
be changed after seeing results.

Stability
    Mean pairwise Jaccard similarity of the top-``k`` feature sets across
    ``R`` repeated explanation runs of the same input, each run with a
    different explainer seed (so the metric measures sampling variability,
    not whether a fixed seed reproduces itself). Ranking is by absolute
    attribution, descending; ties are broken by the lower feature index, so
    exactly ``k`` features are always selected.

Faithfulness (deletion / insertion)
    Features are ordered by their attribution *toward the predicted class*
    (descending). At each step a growing prefix of that order is:
      * deletion  -- replaced by the masking baseline in the original input;
      * insertion -- restored from the original input into the baseline.
    The model's score for the predicted class is recorded at every step
    (CNN: the logit, plus probability; LSTM: the log-odds of the anomaly
    probability). Curves are summarised by the area under the curve over
    the fraction of features perturbed (trapezoid on [0, 1]), and compared
    with the same curves for ``n_random`` random feature orders:
      * ``deletion_gap``  = random deletion AUC  - attribution deletion AUC
      * ``insertion_gap`` = attribution insertion AUC - random insertion AUC
    Positive gaps mean the attribution order moves the score faster than a
    random order -- i.e. the explanation is faithful to the model.

Masking baselines
    ``mean`` (training mean; 0 in scaled space), ``median`` (median of the
    background sample), ``background`` (each masked feature takes the value
    of a background row; the curve is averaged over ``n_background_draws``
    rows). For every baseline we record how *valid* the masked inputs are:
    the share of replacement values that fall inside the background's
    observed per-feature range and, for features that are integral in the
    background, whether the replacement is integral in raw units.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Callable, Sequence

import numpy as np

METRIC_DEFINITIONS_VERSION = "1.0.0"
DEFAULT_FRACTIONS: tuple[float, ...] = (0.0, 0.01, 0.02, 0.05, 0.1, 0.15, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0)


# --------------------------------------------------------------------------- #
# Ranking and stability                                                        #
# --------------------------------------------------------------------------- #


def rank_features(attributions: Sequence[float], *, signed: bool = False) -> np.ndarray:
    """Feature indices ordered by attribution (abs or signed), ties -> lower index first."""
    values = np.asarray(attributions, dtype=np.float64)
    key = -values if signed else -np.abs(values)
    return np.lexsort((np.arange(values.size), key))


def top_k(attributions: Sequence[float], k: int) -> set[int]:
    return set(int(i) for i in rank_features(attributions)[:k])


def jaccard(a: set[int], b: set[int]) -> float:
    union = a | b
    return 1.0 if not union else len(a & b) / len(union)


def stability(runs: Sequence[Sequence[float]], k: int) -> dict[str, float | int]:
    """Mean/min pairwise Jaccard of top-k sets across repeated runs."""
    if len(runs) < 2:
        raise ValueError("stability needs at least two runs")
    sets = [top_k(r, k) for r in runs]
    scores = [jaccard(a, b) for a, b in itertools.combinations(sets, 2)]
    return {"mean_jaccard": float(np.mean(scores)), "min_jaccard": float(np.min(scores)), "runs": len(runs), "k": k}


# --------------------------------------------------------------------------- #
# Deletion / insertion curves                                                  #
# --------------------------------------------------------------------------- #


def _auc(fractions: Sequence[float], scores: Sequence[float]) -> float:
    x = np.asarray(fractions, dtype=np.float64)
    y = np.asarray(scores, dtype=np.float64)
    return float(np.sum((x[1:] - x[:-1]) * (y[1:] + y[:-1]) / 2.0))


def _prefix_sizes(n_features: int, fractions: Sequence[float]) -> list[int]:
    return [int(round(f * n_features)) for f in fractions]


def perturbation_batch(
    x: np.ndarray,
    baseline: np.ndarray,
    order: np.ndarray,
    fractions: Sequence[float],
    mode: str,
) -> np.ndarray:
    """Inputs along one deletion or insertion curve, shape ``(len(fractions), n)``."""
    x = np.asarray(x, dtype=np.float64).ravel()
    baseline = np.asarray(baseline, dtype=np.float64).ravel()
    rows = []
    for m in _prefix_sizes(x.size, fractions):
        idx = order[:m]
        if mode == "deletion":
            row = x.copy()
            row[idx] = baseline[idx]
        elif mode == "insertion":
            row = baseline.copy()
            row[idx] = x[idx]
        else:
            raise ValueError(mode)
        rows.append(row)
    return np.vstack(rows)


@dataclass
class CurveResult:
    fractions: list[float]
    deletion: list[float]
    insertion: list[float]
    random_deletion: list[float]
    random_insertion: list[float]
    deletion_auc: float
    insertion_auc: float
    random_deletion_auc: float
    random_insertion_auc: float

    @property
    def deletion_gap(self) -> float:
        return self.random_deletion_auc - self.deletion_auc

    @property
    def insertion_gap(self) -> float:
        return self.insertion_auc - self.random_insertion_auc

    def to_dict(self) -> dict[str, object]:
        return {
            "fractions": self.fractions,
            "deletion": self.deletion,
            "insertion": self.insertion,
            "random_deletion": self.random_deletion,
            "random_insertion": self.random_insertion,
            "deletion_auc": self.deletion_auc,
            "insertion_auc": self.insertion_auc,
            "random_deletion_auc": self.random_deletion_auc,
            "random_insertion_auc": self.random_insertion_auc,
            "deletion_gap": self.deletion_gap,
            "insertion_gap": self.insertion_gap,
        }


def faithfulness_curves(
    score_fn: Callable[[np.ndarray], np.ndarray],
    x: np.ndarray,
    attributions_to_predicted: Sequence[float],
    baselines: Sequence[np.ndarray],
    *,
    fractions: Sequence[float] = DEFAULT_FRACTIONS,
    n_random: int = 10,
    seed: int = 0,
) -> CurveResult:
    """Deletion/insertion curves for one input.

    ``score_fn`` maps a batch ``(m, n)`` of flat inputs to the score of the
    predicted class. ``baselines`` is one or more replacement vectors; with
    several (background draws) the curves are averaged across them.
    """
    order = rank_features(attributions_to_predicted, signed=True)
    rng = np.random.default_rng(seed)
    random_orders = [rng.permutation(order.size) for _ in range(n_random)]
    fracs = list(fractions)

    def curve(orders: list[np.ndarray], mode: str) -> np.ndarray:
        batches = [perturbation_batch(x, b, o, fracs, mode) for b in baselines for o in orders]
        scores = score_fn(np.vstack(batches)).reshape(len(batches), len(fracs))
        return scores.mean(axis=0)

    deletion = curve([order], "deletion")
    insertion = curve([order], "insertion")
    rdel = curve(random_orders, "deletion")
    rins = curve(random_orders, "insertion")
    return CurveResult(
        fractions=fracs,
        deletion=deletion.tolist(),
        insertion=insertion.tolist(),
        random_deletion=rdel.tolist(),
        random_insertion=rins.tolist(),
        deletion_auc=_auc(fracs, deletion),
        insertion_auc=_auc(fracs, insertion),
        random_deletion_auc=_auc(fracs, rdel),
        random_insertion_auc=_auc(fracs, rins),
    )


# --------------------------------------------------------------------------- #
# Masking baselines and their validity                                         #
# --------------------------------------------------------------------------- #


def masking_baselines(
    background_scaled: np.ndarray,
    *,
    n_background_draws: int = 5,
    seed: int = 0,
) -> dict[str, list[np.ndarray]]:
    """``{"mean": [...], "median": [...], "background": [...]}`` in scaled space."""
    bg = np.asarray(background_scaled, dtype=np.float64)
    bg = bg.reshape(bg.shape[0], -1)
    rng = np.random.default_rng(seed)
    draws = rng.choice(bg.shape[0], size=min(n_background_draws, bg.shape[0]), replace=False)
    return {
        "mean": [np.zeros(bg.shape[1])],
        "median": [np.median(bg, axis=0)],
        "background": [bg[i] for i in draws],
    }


def baseline_validity(
    baseline_scaled: Sequence[np.ndarray],
    background_scaled: np.ndarray,
    unscale: Callable[[np.ndarray], np.ndarray],
) -> dict[str, float]:
    """How realistic the replacement values of a baseline are.

    * ``in_observed_range`` -- share of replacement values inside the
      background's per-feature [min, max];
    * ``integral_where_expected`` -- among features that are integral in the
      raw background, share of replacement values that are integral in raw units.
    """
    bg = np.asarray(background_scaled, dtype=np.float64)
    bg = bg.reshape(bg.shape[0], -1)
    lo, hi = bg.min(axis=0), bg.max(axis=0)
    raw_bg = np.asarray(unscale(bg)).reshape(bg.shape)
    integral = np.all(np.isclose(raw_bg, np.round(raw_bg), atol=1e-6), axis=0)
    in_range, integral_ok, integral_total = [], 0, 0
    for vec in baseline_scaled:
        v = np.asarray(vec, dtype=np.float64).ravel()
        in_range.append(np.mean((v >= lo - 1e-9) & (v <= hi + 1e-9)))
        raw = np.asarray(unscale(v.reshape(1, -1))).ravel()
        integral_total += int(integral.sum())
        integral_ok += int(np.sum(np.isclose(raw[integral], np.round(raw[integral]), atol=1e-6)))
    return {
        "in_observed_range": float(np.mean(in_range)),
        "integral_where_expected": (integral_ok / integral_total) if integral_total else None,
        "integral_feature_count": int(integral.sum()),
    }


def summarize_curves(results: Sequence[CurveResult]) -> dict[str, float | int | None]:
    if not results:
        return {"n": 0}
    dg = np.array([r.deletion_gap for r in results])
    ig = np.array([r.insertion_gap for r in results])
    return {
        "n": len(results),
        "mean_deletion_auc": float(np.mean([r.deletion_auc for r in results])),
        "mean_random_deletion_auc": float(np.mean([r.random_deletion_auc for r in results])),
        "mean_insertion_auc": float(np.mean([r.insertion_auc for r in results])),
        "mean_random_insertion_auc": float(np.mean([r.random_insertion_auc for r in results])),
        "mean_deletion_gap": float(dg.mean()),
        "mean_insertion_gap": float(ig.mean()),
        "share_deletion_gap_positive": float(np.mean(dg > 0)),
        "share_insertion_gap_positive": float(np.mean(ig > 0)),
    }
