"""ThreatClassification model — output of the CNN/LSTM detection layer,
optionally annotated with SHAP/LIME explainability."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


MappingStatusLiteral = Literal["mapped", "partial", "unsupported"]


class ModelFamily(str, Enum):
    CNN_CICIDS2017 = "cnn_cicids2017"
    LSTM_NSLKDD = "lstm_nslkdd"


class FeatureAttribution(BaseModel):
    """A single feature's contribution to the model's decision (SHAP/LIME)."""

    feature_name: str
    value: float = Field(..., description="The feature's raw input value")
    attribution: float = Field(..., description="SHAP value / LIME weight for this feature")


class ThreatClassification(BaseModel):
    """Result of running an alert (or derived feature vector) through a
    threat-detection model."""

    id: str = Field(..., description="Unique ID for this classification result")
    alert_id: str = Field(..., description="ID of the Alert this classification is for")

    model_family: ModelFamily
    model_version: str = Field(..., description="Version/checkpoint tag of the model used")

    predicted_class: str = Field(..., description="Predicted attack category, or 'benign'")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Model confidence for the predicted class")
    class_probabilities: dict[str, float] = Field(
        default_factory=dict, description="Full probability distribution over all classes"
    )

    false_positive_likelihood: float | None = Field(
        default=None, ge=0.0, le=1.0, description="Estimated likelihood this is a false positive, if computed"
    )

    feature_attributions: list[FeatureAttribution] = Field(
        default_factory=list, description="Top contributing features from SHAP/LIME explainability"
    )
    explanation: str | None = Field(
        default=None,
        description=(
            "Plain-English narrative from the explainability layer, e.g. "
            "'Alert triggered because src bytes (increases risk), ...'  "
            "Populated by LSTMExplainer (LIME) when explain=True is passed to "
            "LSTMDetector.predict_sequence.  None when no explanation was requested."
        ),
    )

    # --- Input provenance (issue #134) -------------------------------------
    # All optional so results produced before the mapping layer existed, and
    # results built directly in tests, still validate.  A classification is
    # only authoritative when ``mapping_status == "mapped"``; see
    # ``is_authoritative``.
    source: Optional[str] = Field(
        default=None,
        description="Telemetry source type the input came from (e.g. 'tshark_flow', 'dataset_replay')",
    )
    adapter_version: Optional[str] = Field(
        default=None, description="Version of the telemetry->feature adapter that built the input"
    )
    mapping_status: Optional[MappingStatusLiteral] = Field(
        default=None,
        description="'mapped' | 'partial' | 'unsupported' -- schema coverage of the model input",
    )
    coverage: Optional[float] = Field(
        default=None, ge=0.0, le=1.0, description="Fraction of schema features with a valid value"
    )
    defaulted_features: list[str] = Field(
        default_factory=list,
        description=(
            "Features not observed in the source: training-set constants, plus training-mean "
            "imputations when partial inference was explicitly allowed (prefixed 'imputed:')"
        ),
    )
    reason: Optional[str] = Field(
        default=None, description="Why the mapping is incomplete, when it is"
    )

    classified_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def is_authoritative(self) -> bool:
        """True when the verdict may be acted on as a detector result.

        Results without provenance (legacy callers, synthetic tests) are
        treated as authoritative for backwards compatibility; any result whose
        input was only partially mapped is not.
        """
        return self.mapping_status in (None, "mapped")
