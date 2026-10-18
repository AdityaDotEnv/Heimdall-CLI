"""SHAP-based feature attribution for the CNN flow classifier.

``CNNExplainer`` wraps a loaded ``CNNDetector`` with a SHAP explainer
(``shap.GradientExplainer`` by default, ``shap.DeepExplainer`` optionally)
and turns its output into ``FeatureAttribution`` objects that slot straight
into ``ThreatClassification.feature_attributions`` — see DESIGN.md's
Explainable AI layer: SHAP for the CNN because it provides globally
consistent attributions grounded in game theory and the CNN's fixed input
shape makes it a straightforward fit.

shap and torch are imported lazily so importing this module (or
``src.detection``, which imports it on demand) does not require either to
be installed.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import numpy as np

if TYPE_CHECKING:
    from src.detection.cnn_detector import CNNDetector
    from src.models import FeatureAttribution

logger = logging.getLogger(__name__)

BACKGROUND_SAMPLES = 200
"""Default background dataset size (issue AC: cache 200 samples)."""

DEFAULT_TOP_N = 10

BACKGROUND_CACHE_FILENAME = "shap_background.npy"


class CNNExplainer:
    """SHAP explainer for a ``CNNDetector``'s underlying model.

    The background dataset and the explainer built from it are both
    expensive to construct relative to a single inference call, so both
    are memoized on the instance (first ``explain_features``/``warm_up``
    call pays the cost, every call after is fast) and the background is
    additionally cached to disk under ``<model_dir>/shap_background.npy``
    so a fresh process doesn't have to rebuild it on every restart.

    Parameters
    ----------
    detector : CNNDetector
        A (possibly not-yet-loaded) detector; ``_ensure_loaded()`` is
        called on it automatically the first time it's needed.
    algorithm : {"gradient", "deep"}
        Which SHAP explainer to build. ``"gradient"`` (the default) is
        SHAP's own recommendation for architectures with BatchNorm layers
        like this one; ``"deep"`` (DeepExplainer / DeepLIFT) is available
        as an alternative per the issue's acceptance criteria, but note
        that its PyTorch backend has been observed to raise a shape error
        on this exact Conv1d/BatchNorm1d/MaxPool1d stack in some shap
        versions — ``"gradient"`` is the tested, working default.
    n_background : int
        Background sample count when no cache/explicit background is
        supplied.
    cache_dir : str or Path, optional
        Where to read/write the cached background. Defaults to the
        detector's ``model_dir``.
    """

    def __init__(
        self,
        detector: "CNNDetector",
        algorithm: Literal["gradient", "deep"] = "gradient",
        n_background: int = BACKGROUND_SAMPLES,
        random_state: int = 42,
        cache_dir: str | Path | None = None,
        nsamples: int = 200,
        rseed: int | None = None,
        local_smoothing: float = 0.0,
    ) -> None:
        if algorithm not in ("gradient", "deep"):
            raise ValueError(f"algorithm must be 'gradient' or 'deep', got {algorithm!r}")

        self.detector = detector
        self.algorithm = algorithm
        self.n_background = n_background
        self.random_state = random_state
        self.cache_dir = Path(cache_dir) if cache_dir is not None else Path(detector.model_dir)

        # GradientExplainer sampling: ``nsamples`` background/interpolation
        # draws per explanation; ``rseed`` fixes them (None = fresh draws on
        # every call, which is what repeated-run stability measures).
        self.nsamples = nsamples
        self.rseed = rseed
        self.local_smoothing = local_smoothing

        self._background: np.ndarray | None = None
        self._background_source: str = "uninitialised"
        self._explainer: Any = None

    @property
    def background_cache_path(self) -> Path:
        return self.cache_dir / BACKGROUND_CACHE_FILENAME

    # -- background dataset ---------------------------------------------------

    def _synthesize_background(self, n_features: int) -> np.ndarray:
        """Best-effort background when no real sample is available.

        Heimdall doesn't ship a CICIDS2017 fixture the way it ships an
        NSL-KDD one (see ``fixtures/datasets/``), so there's no
        representative flow sample to draw a background from yet. Standard
        normal noise in *scaled* feature space is a reasonable stand-in —
        the bundled StandardScaler maps the training distribution to
        mean 0 / std 1 by construction, so this approximates "an average
        flow" without needing real data on disk.

        Same caveat as ``feature_extraction.alert_to_features``: replace
        this with a real sample of scaled training flows (or pass one via
        ``background=`` / ``warm_up(background=...)``) once one ships.
        """
        rng = np.random.default_rng(self.random_state)
        return rng.normal(loc=0.0, scale=1.0, size=(self.n_background, n_features)).astype(
            np.float32
        )

    def _scale_batch(self, feature_dicts: list[dict[str, float]]) -> np.ndarray:
        """Scale a batch of raw feature dicts with the detector's own
        preprocessing (``CNNDetector.raw_matrix`` + ``scale_batch``), so the
        explainer can never see a differently transformed input (issue #136)."""
        detector = self.detector
        if hasattr(detector, "scale_batch") and hasattr(detector, "raw_matrix"):
            return detector.scale_batch(detector.raw_matrix(feature_dicts))
        # Duck-typed detectors without the shared helpers (tests, old pickles).
        detector._ensure_loaded()
        cols = detector._feature_columns
        raw = np.array([[float(fd.get(col, 0.0)) for col in cols] for fd in feature_dicts], dtype=np.float64)
        scaled = (raw - detector._scaler_mean) / detector._scaler_scale
        return np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float32)

    def _ensure_background(
        self, background: list[dict[str, float]] | np.ndarray | None = None
    ) -> None:
        if self._background is not None:
            return

        self.detector._ensure_loaded()
        n_features = len(self.detector._feature_columns)

        if background is not None:
            arr = background if isinstance(background, np.ndarray) else self._scale_batch(background)
            arr = arr.astype(np.float32)
            self._background_source = "explicit"
        elif self.background_cache_path.exists():
            arr = np.load(self.background_cache_path)
            self._background_source = f"cache:{self.background_cache_path.name}"
            logger.info(
                "Loaded cached SHAP background (%d samples) from %s",
                arr.shape[0],
                self.background_cache_path,
            )
        else:
            arr = self._synthesize_background(n_features)
            self._background_source = "synthetic_standard_normal"

        if arr.ndim != 2 or arr.shape[1] != n_features:
            raise ValueError(
                f"Background must have shape (n_samples, {n_features}); got {arr.shape}"
            )

        self._background = arr
        self._write_cache(arr)

    def _write_cache(self, arr: np.ndarray) -> None:
        try:
            self.background_cache_path.parent.mkdir(parents=True, exist_ok=True)
            np.save(self.background_cache_path, arr)
        except OSError as exc:
            logger.warning(
                "Could not cache SHAP background to %s: %s", self.background_cache_path, exc
            )

    # -- explainer init ---------------------------------------------------

    def _ensure_explainer(
        self, background: list[dict[str, float]] | np.ndarray | None = None
    ) -> None:
        if self._explainer is not None:
            return

        import shap
        import torch

        self.detector._ensure_loaded()
        self._ensure_background(background)

        bg_tensor = torch.tensor(self._background, dtype=torch.float32).reshape(
            self._background.shape[0], 1, self._background.shape[1]
        )

        model = self.detector._model
        model.eval()

        if self.algorithm == "deep":
            self._explainer = shap.DeepExplainer(model, bg_tensor)
        else:
            self._explainer = shap.GradientExplainer(model, bg_tensor, local_smoothing=self.local_smoothing)

        logger.info(
            "SHAP %s explainer initialised for CNNDetector (%d background samples, %d features)",
            self.algorithm,
            self._background.shape[0],
            self._background.shape[1],
        )

    def warm_up(self, background: list[dict[str, float]] | np.ndarray | None = None) -> None:
        """Build (and disk-cache) the background dataset and explainer
        ahead of the first real request — mirrors the model warm-up already
        done for the CNN/LSTM detectors in ``inference_service.py``."""
        self._ensure_explainer(background)

    # -- inference ---------------------------------------------------

    def _raw_shap_values(self, x_scaled: np.ndarray) -> np.ndarray:
        """SHAP values for a batch of already-scaled inputs, normalised to
        a plain ``(n_samples, n_features)`` array.

        Different shap versions/explainers return either a list of arrays
        (one per model output) or a single array with a trailing
        "num outputs" axis. The CNN has exactly one output (the sigmoid
        "attack" probability), so both shapes collapse to the same thing.
        """
        import torch

        self._ensure_explainer()
        x_tensor = torch.tensor(x_scaled, dtype=torch.float32).reshape(
            x_scaled.shape[0], 1, x_scaled.shape[1]
        )
        if self.algorithm == "gradient":
            raw = self._explainer.shap_values(x_tensor, nsamples=self.nsamples, rseed=self.rseed)
        else:
            raw = self._explainer.shap_values(x_tensor)

        if isinstance(raw, list):
            raw = raw[0]
        raw = np.asarray(raw)

        if raw.ndim == 4:  # (n_samples, 1, n_features, n_outputs=1)
            raw = raw[..., 0]
        if raw.ndim == 3:  # (n_samples, 1, n_features)
            raw = raw.reshape(raw.shape[0], -1)
        return raw

    def expected_value(self) -> float:
        """The explainer's baseline ``E[f(x)]`` — mean model output over
        the background dataset. Used by the SHAP efficiency property:
        ``sum(shap_values) == f(x) - E[f(x)]``.

        Computed directly from the model + background rather than read off
        the shap explainer object, since where (and whether) that value is
        exposed differs across shap explainer classes/versions —
        ``GradientExplainer`` doesn't surface it as a public attribute at
        all, and ``DeepExplainer`` does but the meaning of the background
        is identical either way, so recomputing it ourselves is more
        robust than depending on shap's internals.
        """
        import torch

        self._ensure_explainer()
        bg_tensor = torch.tensor(self._background, dtype=torch.float32).reshape(
            self._background.shape[0], 1, self._background.shape[1]
        )
        self.detector._model.eval()
        with torch.no_grad():
            outputs = self.detector._model(bg_tensor)
        return float(outputs.mean().item())

    def shap_values(self, features: dict[str, float]) -> np.ndarray:
        """SHAP values for one raw (unscaled) feature dict, in the
        detector's feature-column order."""
        x_scaled = self._scale_batch([features])
        return self._raw_shap_values(x_scaled)[0]

    def explain_features(
        self, features: dict[str, float], top_n: int = DEFAULT_TOP_N
    ) -> list["FeatureAttribution"]:
        """Top-N feature attributions for one prediction, ranked by
        magnitude (largest absolute SHAP value first)."""
        from src.models import FeatureAttribution

        values = self.shap_values(features)
        cols = self.detector._feature_columns
        order = np.argsort(-np.abs(values))[: min(top_n, len(cols))]

        return [
            FeatureAttribution(
                feature_name=cols[i],
                value=float(features.get(cols[i], 0.0)),
                attribution=float(values[i]),
            )
            for i in order
        ]


    def config(self) -> dict[str, Any]:
        """Explainer identifier and configuration, for provenance records."""
        return {
            "algorithm": self.algorithm,
            "nsamples": self.nsamples if self.algorithm == "gradient" else None,
            "rseed": self.rseed,
            "local_smoothing": self.local_smoothing,
            "n_background": None if self._background is None else int(self._background.shape[0]),
            "background_source": self._background_source,
        }

    def explain_with_provenance(
        self,
        features: dict[str, float],
        top_n: int = DEFAULT_TOP_N,
        evaluation_context: str = "live_inference",
    ) -> tuple[list["FeatureAttribution"], Any]:
        """Like :meth:`explain_features`, plus an :class:`ExplanationProvenance`.

        Never raises: an explainer failure yields ``([], provenance)`` with
        ``status="failed"`` and the reason, so it can't be mistaken for
        evidence that no feature mattered.
        """
        from src.models.threat_classification import (
            ExplanationProvenance,
            ExplanationStatus,
            ModelFamily,
            hash_model_input,
        )

        detector = self.detector
        name = "shap.GradientExplainer" if self.algorithm == "gradient" else "shap.DeepExplainer"
        try:
            detector._ensure_loaded()
            input_hash = hash_model_input(self._scale_batch([features])[0])
        except Exception as exc:  # noqa: BLE001
            input_hash = None
            logger.debug("could not hash explanation input: %s", exc)
        common = dict(
            model_family=ModelFamily.CNN_CICIDS2017,
            model_version="v1.0",
            checkpoint_sha256=getattr(detector, "checkpoint_sha256", None),
            input_hash=input_hash,
            feature_names=list(getattr(detector, "_feature_columns", [])),
            explainer=name,
            evaluation_context=evaluation_context,
        )
        try:
            attributions = self.explain_features(features, top_n=top_n)
        except Exception as exc:  # noqa: BLE001 - explanation failure is reported, not raised
            logger.warning("SHAP explanation failed: %s", exc)
            return [], ExplanationProvenance(
                status=ExplanationStatus.FAILED,
                failure_reason=f"{type(exc).__name__}: {exc}",
                explainer_config=self.config(),
                **common,
            )
        return attributions, ExplanationProvenance(
            status=ExplanationStatus.OK, explainer_config=self.config(), **common
        )


# --------------------------------------------------------------------------- #
# Reporting                                                                    #
# --------------------------------------------------------------------------- #


def export_shap_summary_plot(
    explainer: CNNExplainer,
    feature_samples: list[dict[str, float]],
    output_path: str | Path,
    max_display: int = 20,
) -> Path:
    """Render a SHAP beeswarm summary plot across ``feature_samples`` and
    save it to a PNG, for inclusion in forensic/analyst reports.

    Parameters
    ----------
    explainer : CNNExplainer
    feature_samples : list[dict[str, float]]
        Raw feature dicts to summarise, e.g. a batch of recently classified
        flows. More samples give a more representative plot.
    output_path : str or Path
        Destination PNG path; parent directories are created as needed.
    max_display : int
        Max features shown (SHAP keeps the ones with the highest mean
        |SHAP value| and folds the rest into "other features").

    Returns
    -------
    Path
        ``output_path``, for chaining.
    """
    if not feature_samples:
        raise ValueError("feature_samples must contain at least one sample")

    import matplotlib

    matplotlib.use("Agg")  # headless: no display on the analyst box or in CI
    import matplotlib.pyplot as plt
    import shap

    explainer._ensure_explainer()
    x_scaled = explainer._scale_batch(feature_samples)
    shap_vals = explainer._raw_shap_values(x_scaled)

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    plt.figure()
    shap.summary_plot(
        shap_vals,
        x_scaled,
        feature_names=explainer.detector._feature_columns,
        max_display=max_display,
        show=False,
    )
    plt.savefig(output_path, bbox_inches="tight", dpi=150)
    plt.close()

    logger.info("Wrote SHAP summary plot (%d samples) to %s", len(feature_samples), output_path)
    return output_path
