"""ThreatClassification model — output of the CNN/LSTM detection layer,
optionally annotated with SHAP/LIME explainability."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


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

    classified_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
