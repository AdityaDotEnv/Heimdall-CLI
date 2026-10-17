"""Issue #136: explainer/detector consistency, explanation provenance and
failed-explanation gating, LIME index mapping, and the evaluation runner on
tiny mock models (no datasets or real checkpoints needed)."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

torch = pytest.importorskip("torch")
shap = pytest.importorskip("shap")

from src.detection.cnn_detector import CNNDetector, build_cnn_model  # noqa: E402
from src.models import ModelFamily, ThreatClassification  # noqa: E402
from src.models.threat_classification import (  # noqa: E402
    ExplanationProvenance,
    ExplanationStatus,
    hash_model_input,
)
from src.orchestration.nodes import InvestigationNodes  # noqa: E402
from src.xai import evaluation as ev  # noqa: E402
from src.xai.consistency import ConsistencyError, assert_consistent, Check, cnn_checks, file_sha256, schema_hash  # noqa: E402
from src.xai.render import render_explanation  # noqa: E402
from src.xai.shap_explainer import CNNExplainer  # noqa: E402

N = 16


def _cols() -> list[str]:
    return [f"feat_{i}" for i in range(N)]


def _detector(tmp_path: Path, seed: int = 0) -> CNNDetector:
    torch.manual_seed(seed)
    model = build_cnn_model(N)
    rng = np.random.default_rng(seed)
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "scaler_mean": rng.normal(size=N) * 3,
            "scaler_scale": rng.uniform(0.5, 2.0, size=N),
            "num_features": N,
            "feature_columns": _cols(),
        },
        tmp_path / "cnn_cicids.pt",
    )
    det = CNNDetector(model_dir=tmp_path)
    det._ensure_loaded()
    return det


def _explainer(det: CNNDetector, tmp_path: Path, **kw) -> CNNExplainer:
    exp = CNNExplainer(det, n_background=20, cache_dir=tmp_path / "cache", nsamples=20, **kw)
    exp.warm_up(background=np.random.default_rng(1).normal(size=(20, N)).astype(np.float32))
    return exp


def _raw_rows(det: CNNDetector, n: int = 6, seed: int = 2) -> np.ndarray:
    return det.unscale_batch(np.random.default_rng(seed).normal(size=(n, N)))


# --------------------------------------------------------------------------- #
# Consistency checks                                                           #
# --------------------------------------------------------------------------- #


class TestCnnConsistency:
    def test_all_checks_pass_for_shared_preprocessing(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        checks = cnn_checks(det, _explainer(det, tmp_path), _raw_rows(det), expected_columns=_cols())
        assert {c.name for c in checks} >= {
            "feature_count", "feature_order", "explainer_uses_detector_columns", "scaling_identical",
            "input_dimensionality", "checkpoint_identity", "prediction_consistency", "attribution_mapping",
        }
        failed = [c for c in checks if not c.passed]
        assert not failed, failed
        assert_consistent(checks)

    def test_feature_order_mismatch_is_detected(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        swapped = _cols()
        swapped[0], swapped[1] = swapped[1], swapped[0]
        checks = cnn_checks(det, _explainer(det, tmp_path), _raw_rows(det), expected_columns=swapped)
        assert not next(c for c in checks if c.name == "feature_order").passed
        with pytest.raises(ConsistencyError, match="feature_order"):
            assert_consistent(checks)

    def test_explainer_with_different_scaling_is_detected(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        exp = _explainer(det, tmp_path)
        exp._scale_batch = lambda dicts: det.scale_batch(det.raw_matrix(dicts)) + 0.5  # drifted copy
        checks = cnn_checks(det, exp, _raw_rows(det))
        assert not next(c for c in checks if c.name == "scaling_identical").passed

    def test_wrong_checkpoint_is_detected(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        checks = cnn_checks(det, _explainer(det, tmp_path), _raw_rows(det), expected_checkpoint_sha256="0" * 64)
        assert not next(c for c in checks if c.name == "checkpoint_identity").passed

    def test_checkpoint_hash_matches_file(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        assert det.checkpoint_sha256 == file_sha256(tmp_path / "cnn_cicids.pt")

    def test_schema_hash_is_order_sensitive(self) -> None:
        assert schema_hash(["a", "b"]) != schema_hash(["b", "a"])

    def test_assert_consistent_passes_when_all_pass(self) -> None:
        assert_consistent([Check("x", True, "")])


class TestSharedPreprocessing:
    def test_predict_features_and_batch_scoring_agree(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        raw = _raw_rows(det)
        api = [det.predict_features(dict(zip(_cols(), r))).class_probabilities["attack"] for r in raw]
        batch = det.predict_proba_scaled(det.scale_batch(raw))
        assert np.allclose(api, batch, atol=1e-6)
        logits = det.logits_scaled(det.scale_batch(raw))
        assert np.allclose(1 / (1 + np.exp(-logits)), batch, atol=1e-6)

    def test_raw_matrix_never_zero_fills(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        row = dict(zip(_cols(), _raw_rows(det, 1)[0]))
        assert det.raw_matrix([row]).shape == (1, N)
        del row["feat_3"]
        with pytest.raises(KeyError):
            det.raw_matrix([row])

    def test_unscale_inverts_scale(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        raw = _raw_rows(det)
        assert np.allclose(det.unscale_batch(det.scale_batch(raw)), raw, atol=1e-4)

    def test_bare_state_dict_needs_explicit_preprocessor(self, tmp_path: Path) -> None:
        torch.manual_seed(0)
        torch.save(build_cnn_model(N).state_dict(), tmp_path / "bare.pt")
        with pytest.raises(Exception):
            CNNDetector(model_dir=tmp_path, checkpoint_filename="bare.pt")._ensure_loaded()
        det = CNNDetector(
            model_dir=tmp_path, checkpoint_filename="bare.pt",
            preprocessor={"feature_columns": _cols(), "scaler_mean": np.zeros(N), "scaler_scale": np.ones(N), "source": "test"},
        )
        det._ensure_loaded()
        assert det.preprocessor_source == "test"
        assert det.checkpoint_sha256 == file_sha256(tmp_path / "bare.pt")


# --------------------------------------------------------------------------- #
# Provenance and failed-explanation gating                                     #
# --------------------------------------------------------------------------- #


class TestProvenance:
    def test_successful_cnn_explanation_records_provenance(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        features = dict(zip(_cols(), _raw_rows(det, 1)[0]))
        result = det.predict_features(features, explain=True)
        prov = result.explanation_provenance
        assert prov is not None and prov.usable and result.explanation_usable
        assert prov.checkpoint_sha256 == det.checkpoint_sha256
        assert prov.feature_names == _cols()
        assert prov.explainer == "shap.GradientExplainer"
        assert prov.input_hash == hash_model_input(det.scale_batch(det.raw_matrix([features]))[0])
        assert "nsamples" in prov.explainer_config
        assert result.feature_attributions

    def test_explainer_failure_yields_failed_provenance_not_empty_evidence(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        exp = _explainer(det, tmp_path)

        def boom(*a, **k):
            raise RuntimeError("gradient blew up")

        exp.explain_features = boom
        det._explainer = exp
        result = det.predict_features(dict(zip(_cols(), _raw_rows(det, 1)[0])), explain=True)
        assert result.feature_attributions == []
        assert result.explanation_provenance.status is ExplanationStatus.FAILED
        assert "gradient blew up" in result.explanation_provenance.failure_reason
        assert not result.explanation_usable
        # The prediction itself is unaffected.
        assert result.predicted_class in {"attack", "benign"}

    def test_input_hash_is_stable_and_sensitive(self) -> None:
        a = np.arange(4, dtype=np.float64)
        assert hash_model_input(a) == hash_model_input(a.astype(np.float32))
        assert hash_model_input(a) != hash_model_input(a + 1e-3)


def _failed_classification() -> ThreatClassification:
    return ThreatClassification(
        id="c1", alert_id="a1", model_family=ModelFamily.CNN_CICIDS2017, model_version="v1.0",
        predicted_class="attack", confidence=0.9,
        explanation_provenance=ExplanationProvenance(
            status=ExplanationStatus.FAILED, failure_reason="RuntimeError: boom",
            model_family=ModelFamily.CNN_CICIDS2017, model_version="v1.0", explainer="shap.GradientExplainer",
        ),
    )


class TestFailedExplanationGating:
    def test_renderer_reports_failure(self) -> None:
        out = render_explanation(_failed_classification(), color=False)
        assert "Explanation unavailable" in out and "boom" in out

    def test_explain_node_skips_failed_explanation(self) -> None:
        nodes = InvestigationNodes(explainer=object())
        cls = _failed_classification().model_dump(mode="json")
        result = nodes.explain({"detection": {"cnn": cls}})
        assert "explanation" not in result
        assert any("explanation failed" in s for s in result["skipped"])

    def test_explain_node_falls_back_to_working_model(self) -> None:
        nodes = InvestigationNodes(explainer=object())
        failed = _failed_classification().model_dump(mode="json")
        ok = {"feature_attributions": [{"feature_name": "f", "value": 1.0, "attribution": 0.3}], "explanation": "because f",
              "explanation_provenance": {"status": "ok", "explainer": "lime.LimeTabularExplainer"}}
        result = nodes.explain({"detection": {"lstm": failed, "cnn": ok}})
        assert result["explanation"]["narrative"] == "because f"
        assert result["explanation"]["provenance"]["status"] == "ok"

    def test_legacy_classification_with_failed_provenance_is_skipped(self) -> None:
        nodes = InvestigationNodes(explainer=object())
        result = nodes.explain({"classification": _failed_classification().model_dump(mode="json")})
        assert "explanation" not in result


# --------------------------------------------------------------------------- #
# Evaluation runner on mock data                                               #
# --------------------------------------------------------------------------- #


class TestEvaluationRunner:
    def _data(self, det: CNNDetector, n: int = 300) -> dict:
        raw = _raw_rows(det, n, seed=5)
        logits = det.logits_scaled(det.scale_batch(raw))
        labels = (logits > np.median(logits)).astype(int)
        labels[:10] = 1 - labels[:10]  # some misclassifications
        return {"raw": raw, "labels": labels}

    def test_evaluate_shap_end_to_end(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        data = self._data(det)
        cfg = ev.EvalConfig(per_stratum=2, stability_runs=2, n_random_orders=3, n_background=20,
                            n_background_draws=2, shap_nsamples=10, top_k=4)
        res = ev.evaluate_shap(det, data, _raw_rows(det, 50, seed=9), cfg)
        assert all(c["passed"] for c in res["consistency_checks"])
        assert res["failure_rate"] == 0.0
        assert 0.0 <= res["stability"]["mean_jaccard"] <= 1.0
        assert set(res["faithfulness"]) == {f"{b}/{s}" for b in ("mean", "median", "background") for s in ("logit", "probability")}
        assert res["checkpoint"]["sha256"] == det.checkpoint_sha256
        assert sum(res["samples_by_stratum"].values()) == len(res["per_sample"])
        assert res["explainer_config"]["rseed_scheme"] == "seed*1000+run"

    def test_logits_cached_per_checkpoint(self, tmp_path: Path) -> None:
        det = _detector(tmp_path)
        data = self._data(det, 40)
        a = ev.cached_logits(det, data)
        assert ev.cached_logits(det, data) is a

    def test_select_strata_is_disjoint_and_deterministic(self) -> None:
        rng = np.random.default_rng(0)
        scores, labels = rng.normal(size=500), rng.integers(0, 2, size=500)
        a = ev.select_strata(scores, labels, 0.0, per_stratum=5, borderline_quantile=0.05, seed=1)
        b = ev.select_strata(scores, labels, 0.0, per_stratum=5, borderline_quantile=0.05, seed=1)
        assert a == b
        flat = [i for ids in a.values() for i in ids]
        assert len(flat) == len(set(flat))
        for i in a["attack_missed"]:
            assert labels[i] == 1 and scores[i] < 0

    def test_threshold_tuned_on_test_is_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "threshold.json").write_text(json.dumps({"threshold": 0.5, "source_split": "test"}))
        with pytest.raises(ValueError, match="test-tuned"):
            ev.check_threshold_provenance(tmp_path, None)
        (tmp_path / "threshold.json").write_text(json.dumps({"threshold": 0.5, "source_split": "validation"}))
        assert ev.check_threshold_provenance(tmp_path, None)["selected_on_validation"]
