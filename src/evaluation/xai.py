"""Quality assessment for SHAP and LIME explanations.

Three properties, each answering a different question about whether an
explanation can be trusted:

**Consistency** -- does the explainer say the same thing twice? SHAP over a
fixed background is deterministic; LIME samples a fresh neighbourhood on every
call, so its stability is an empirical question rather than a given.

**Fidelity** -- does a simple model built from only the explained features
reproduce the black box's own decisions nearby? An explanation that names
features the model does not actually use is worse than no explanation.

**Readability** -- can an analyst act on the wording? That one needs people.
This module builds and scores the survey; it does not invent responses.

The fidelity measure has a failure mode worth naming: if every perturbation
lands on the same side of the decision boundary, a surrogate that always
predicts that class scores 100% while explaining nothing.  :func:`fidelity`
detects that and reports it instead of the flattering number.
"""

from __future__ import annotations

import csv
import statistics
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The acceptance criteria fix these; they are named so the thresholds are
# visible at the point of comparison rather than buried in a call site.
CONSISTENCY_TOP_K = 3
CONSISTENCY_RUNS = 5
FIDELITY_TARGET = 0.80
READABILITY_TARGET = 3.5
READABILITY_SCALE = (1, 5)
REQUIRED_ANNOTATORS = 5


@dataclass
class ConsistencyResult:
    """Whether repeated explanations of one input agree."""

    explainer: str
    runs: int
    top_k: int
    identical: bool
    rank_identical: bool
    jaccard: float
    per_run_top_k: list[list[str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.identical

    def as_row(self) -> dict[str, Any]:
        return {
            "metric": "consistency",
            "explainer": self.explainer,
            "value": round(self.jaccard, 6),
            "target": 1.0,
            "passed": self.passed,
            "detail": (
                f"{self.runs} runs, top-{self.top_k} set identical={self.identical}, "
                f"rank identical={self.rank_identical}"
            ),
        }


@dataclass
class FidelityResult:
    """How well a surrogate built from the explained features tracks the model."""

    explainer: str
    accuracy: float
    samples: int
    top_k: int
    surrogate: str
    black_box_positive_rate: float
    degenerate: bool
    notes: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        # A degenerate neighbourhood cannot demonstrate fidelity even at 1.0.
        return (not self.degenerate) and self.accuracy > FIDELITY_TARGET

    def as_row(self) -> dict[str, Any]:
        return {
            "metric": "fidelity",
            "explainer": self.explainer,
            "value": round(self.accuracy, 6),
            "target": FIDELITY_TARGET,
            "passed": self.passed,
            "detail": (
                f"{self.surrogate} on {self.samples} perturbations of the top-{self.top_k} "
                f"features; black-box positive rate {self.black_box_positive_rate:.3f}"
                + (" [DEGENERATE: single-class neighbourhood]" if self.degenerate else "")
            ),
        }


@dataclass
class ReadabilityResult:
    """Aggregated human ratings of explanation wording."""

    explainer: str
    mean: float
    median: float
    annotators: int
    explanations: int
    ratings: int
    per_annotator_mean: dict[str, float] = field(default_factory=dict)
    spread: float = 0.0
    notes: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.annotators >= REQUIRED_ANNOTATORS and self.mean >= READABILITY_TARGET

    def as_row(self) -> dict[str, Any]:
        return {
            "metric": "readability",
            "explainer": self.explainer,
            "value": round(self.mean, 6),
            "target": READABILITY_TARGET,
            "passed": self.passed,
            "detail": (
                f"{self.ratings} ratings from {self.annotators} annotators over "
                f"{self.explanations} explanations; median {self.median:.2f}, "
                f"max inter-annotator spread {self.spread:.2f}"
            ),
        }


# --------------------------------------------------------------------------- #
# Consistency                                                                   #
# --------------------------------------------------------------------------- #


def top_features(attributions: Sequence[Any], top_k: int = CONSISTENCY_TOP_K) -> list[str]:
    """The top-k feature names, ranked by absolute attribution."""
    ranked = sorted(attributions, key=lambda a: abs(getattr(a, "attribution", 0.0)), reverse=True)
    return [getattr(a, "feature_name", str(a)) for a in ranked[:top_k]]


def consistency(
    explain: Callable[[], Sequence[Any]],
    *,
    explainer: str,
    runs: int = CONSISTENCY_RUNS,
    top_k: int = CONSISTENCY_TOP_K,
) -> ConsistencyResult:
    """Explain the same input repeatedly and compare the top-k features.

    Both the set and the ordering are reported. The criterion asks only that
    the set match, but an explainer that reshuffles its ranking every run
    still reads as unstable to an analyst, so the stricter result is recorded
    alongside rather than discarded.
    """
    per_run = [top_features(explain(), top_k) for _ in range(runs)]
    sets = [frozenset(run) for run in per_run]

    identical = len(set(sets)) == 1
    rank_identical = len({tuple(run) for run in per_run}) == 1

    intersection = set.intersection(*(set(s) for s in sets)) if sets else set()
    union = set.union(*(set(s) for s in sets)) if sets else set()
    jaccard = len(intersection) / len(union) if union else 0.0

    notes: list[str] = []
    if identical and not rank_identical:
        notes.append("top-k set is stable but its ordering is not")
    if not identical:
        unstable = sorted(union - intersection)
        notes.append(f"features appearing in some runs but not others: {unstable}")
    return ConsistencyResult(
        explainer=explainer, runs=runs, top_k=top_k, identical=identical,
        rank_identical=rank_identical, jaccard=jaccard, per_run_top_k=per_run, notes=notes,
    )


# --------------------------------------------------------------------------- #
# Fidelity                                                                      #
# --------------------------------------------------------------------------- #


def perturb(
    instance: Any, *, samples: int, scale: float = 0.25, seed: int = 0
) -> Any:
    """Gaussian neighbourhood around one instance.

    Noise is proportional to each feature's own magnitude, so a feature
    measured in bytes is not perturbed by the same absolute amount as one
    measured as a rate.
    """
    import numpy as np

    rng = np.random.default_rng(seed)
    base = np.asarray(instance, dtype="float64")
    spread = np.maximum(np.abs(base), 1e-6) * scale
    return base + rng.normal(0.0, spread, size=(samples,) + base.shape)


def fidelity(
    instance: Any,
    predict: Callable[[Any], Any],
    feature_indices: Sequence[int],
    *,
    explainer: str,
    samples: int = 500,
    scale: float = 0.25,
    seed: int = 0,
    top_k: int | None = None,
) -> FidelityResult:
    """Fit a surrogate on the explained features and score it against the model.

    The surrogate sees *only* the features the explanation named. If it can
    reproduce the black box's decisions from those alone, the explanation
    captured what the model was using.
    """
    import numpy as np
    from sklearn.linear_model import LogisticRegression

    neighbourhood = perturb(instance, samples=samples, scale=scale, seed=seed)
    labels = np.asarray(predict(neighbourhood)).astype(int).ravel()
    positive_rate = float(labels.mean()) if len(labels) else 0.0

    notes: list[str] = []
    if len(set(labels.tolist())) < 2:
        # Every perturbation landed on one side of the boundary: a constant
        # surrogate scores perfectly while explaining nothing.
        notes.append(
            "every perturbation produced the same black-box label; widen `scale` "
            "or choose an instance nearer the decision boundary"
        )
        return FidelityResult(
            explainer=explainer, accuracy=0.0, samples=len(labels),
            top_k=top_k if top_k is not None else len(feature_indices),
            surrogate="logistic regression", black_box_positive_rate=positive_rate,
            degenerate=True, notes=notes,
        )

    flat = neighbourhood.reshape(len(neighbourhood), -1)
    columns = list(feature_indices)
    surrogate = LogisticRegression(max_iter=2000)
    surrogate.fit(flat[:, columns], labels)
    accuracy = float(surrogate.score(flat[:, columns], labels))

    notes.append(f"surrogate trained on {len(columns)} explained feature(s) of {flat.shape[1]}")
    return FidelityResult(
        explainer=explainer, accuracy=accuracy, samples=len(labels),
        top_k=top_k if top_k is not None else len(columns),
        surrogate="logistic regression", black_box_positive_rate=positive_rate,
        degenerate=False, notes=notes,
    )


# --------------------------------------------------------------------------- #
# Human readability survey                                                      #
# --------------------------------------------------------------------------- #

SURVEY_HEADER = ["explanation_id", "explainer", "annotator", "rating", "comment"]


def write_survey_template(
    explanations: Sequence[tuple[str, str, str]],
    path: Path,
    *,
    annotators: Sequence[str] = ("a1", "a2", "a3", "a4", "a5"),
) -> Path:
    """Write a blank rating sheet, one row per (explanation, annotator).

    ``explanations`` is ``(id, explainer, rendered_text)``. The rendered text
    is written to a sibling file so the CSV stays readable in a spreadsheet;
    annotators fill only the ``rating`` column.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(SURVEY_HEADER)
        for explanation_id, explainer, _ in explanations:
            for annotator in annotators:
                writer.writerow([explanation_id, explainer, annotator, "", ""])

    prompts = path.with_name(path.stem + "_prompts.md")
    lines = [
        "# Explanation readability survey\n",
        f"Rate each explanation from {READABILITY_SCALE[0]} (unusable) to "
        f"{READABILITY_SCALE[1]} (immediately actionable) on the question:\n",
        "> Could a Tier 1 analyst act on this explanation without asking a follow-up question?\n",
        f"Enter your rating in the `rating` column of `{path.name}` against your annotator id.\n",
    ]
    for explanation_id, explainer, text in explanations:
        lines.append(f"\n## {explanation_id} ({explainer})\n\n```\n{text}\n```\n")
    prompts.write_text("\n".join(lines))
    return prompts


def read_survey(path: Path, *, explainer: str | None = None) -> ReadabilityResult:
    """Aggregate a filled rating sheet.

    Unfilled rows are ignored rather than treated as zero, so a partially
    completed survey reports on what was actually rated and says how many
    annotators that was.
    """
    rows: list[dict[str, str]] = []
    if path.is_file():
        with path.open(newline="") as handle:
            rows = [r for r in csv.DictReader(handle)]

    ratings: list[float] = []
    by_annotator: dict[str, list[float]] = {}
    explanations: set[str] = set()
    low, high = READABILITY_SCALE
    notes: list[str] = []

    for row in rows:
        if explainer and row.get("explainer") != explainer:
            continue
        raw = (row.get("rating") or "").strip()
        if not raw:
            continue
        try:
            value = float(raw)
        except ValueError:
            notes.append(f"ignored non-numeric rating {raw!r} for {row.get('explanation_id')}")
            continue
        if not low <= value <= high:
            notes.append(f"ignored out-of-range rating {value} (scale is {low}-{high})")
            continue
        ratings.append(value)
        by_annotator.setdefault(row.get("annotator", "?"), []).append(value)
        explanations.add(row.get("explanation_id", "?"))

    if not ratings:
        notes.insert(0, "no completed ratings; the survey has not been run")
        return ReadabilityResult(
            explainer=explainer or "all", mean=0.0, median=0.0, annotators=0,
            explanations=0, ratings=0, notes=notes,
        )

    per_annotator = {name: statistics.fmean(values) for name, values in by_annotator.items()}
    spread = max(per_annotator.values()) - min(per_annotator.values()) if len(per_annotator) > 1 else 0.0
    if len(per_annotator) < REQUIRED_ANNOTATORS:
        notes.append(
            f"only {len(per_annotator)} annotator(s) responded; the criterion asks for "
            f"{REQUIRED_ANNOTATORS}, so this mean is indicative rather than a result"
        )
    return ReadabilityResult(
        explainer=explainer or "all",
        mean=statistics.fmean(ratings),
        median=statistics.median(ratings),
        annotators=len(per_annotator),
        explanations=len(explanations),
        ratings=len(ratings),
        per_annotator_mean=per_annotator,
        spread=spread,
        notes=notes,
    )


# --------------------------------------------------------------------------- #
# Logging                                                                       #
# --------------------------------------------------------------------------- #

EVAL_CSV_HEADER = ["timestamp", "metric", "explainer", "value", "target", "passed", "detail"]


def write_results(rows: Sequence[dict[str, Any]], path: Path, *, timestamp: str) -> Path:
    """Append metric rows to the evaluation log, creating it with a header."""
    path.parent.mkdir(parents=True, exist_ok=True)
    exists = path.is_file() and path.stat().st_size > 0
    with path.open("a", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=EVAL_CSV_HEADER)
        if not exists:
            writer.writeheader()
        for row in rows:
            writer.writerow({"timestamp": timestamp, **row})
    return path
