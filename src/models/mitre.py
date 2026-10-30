"""ATT&CK mapping attached to detections and triage results (issue #120, TG#5).

``basis`` is the point of this model. A list of technique IDs on its own does
not say whether the system *knows* them or *guessed* them, and those are very
different things to show an analyst. Every mapping states how it was reached,
including the two ways of having nothing to say:

``NOT_APPLICABLE``  the classification was benign, so there is no technique.
``UNMAPPABLE``      something was detected, but it cannot be tied to a
                    technique -- a binary "anomaly" verdict, or an attack class
                    with no curated row. The reason is carried with it.

Those are deliberately distinct from an empty mapping with no explanation: an
analyst reading "no techniques" deserves to know whether that means "nothing
happened" or "we could not tell".
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class MappingBasis(str, Enum):
    """How a mapping was arrived at."""

    #: Curated dataset attack class (CICIDS2017 / NSL-KDD).
    DATASET_CLASS = "dataset_class"
    #: The SIEM tagged the alert with ATT&CK itself.
    SIEM_TAGGED = "siem_tagged"
    #: Fallback from a Wazuh rule group.
    RULE_GROUP = "rule_group"
    #: Cited by the language model and validated against the known set.
    MODEL_CITED = "model_cited"
    #: Benign: no technique applies.
    NOT_APPLICABLE = "not_applicable"
    #: Something was detected but cannot be tied to a technique.
    UNMAPPABLE = "unmappable"

    @property
    def is_grounded(self) -> bool:
        """Whether this basis rests on a curated table or the SIEM's own tags.

        A model-cited mapping is validated but still originates with the LLM,
        so it is reported separately from one that came out of a lookup.
        """
        return self in (
            MappingBasis.DATASET_CLASS,
            MappingBasis.SIEM_TAGGED,
            MappingBasis.RULE_GROUP,
        )


class MitreMapping(BaseModel):
    """ATT&CK tactics and techniques for one detection or verdict."""

    tactics: list[str] = Field(default_factory=list, description="ATT&CK tactic IDs, e.g. TA0006")
    techniques: list[str] = Field(default_factory=list, description="ATT&CK technique IDs, e.g. T1110.001")

    basis: MappingBasis = MappingBasis.UNMAPPABLE
    #: Where the mapping came from, e.g. "detector:cnn_cicids2017".
    source: Optional[str] = None
    #: Why this mapping, or why there is none. Always populated for the
    #: UNMAPPABLE and NOT_APPLICABLE cases.
    reason: Optional[str] = None

    #: Technique IDs the model cited that did not survive validation. Kept
    #: rather than discarded: a model inventing ATT&CK IDs is a measurable
    #: hallucination signal, and dropping it silently would hide that.
    rejected_techniques: list[str] = Field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not self.tactics and not self.techniques

    @property
    def has_rejections(self) -> bool:
        return bool(self.rejected_techniques)

    def summary(self) -> str:
        """One line for a terminal."""
        if self.is_empty:
            return self.reason or "no ATT&CK mapping"
        parts = []
        if self.tactics:
            parts.append(", ".join(self.tactics))
        if self.techniques:
            parts.append(", ".join(self.techniques))
        rendered = " | ".join(parts)
        return f"{rendered}  [{self.basis.value}]"

    def merged_with(self, other: "MitreMapping") -> "MitreMapping":
        """Combine two mappings, keeping the more grounded basis.

        Used when an alert carries SIEM tags *and* a detector produced a class:
        both are real evidence and the union is what the incident shows.
        """
        if self.is_empty:
            return other
        if other.is_empty:
            return self

        tactics = list(self.tactics)
        techniques = list(self.techniques)
        for tactic in other.tactics:
            if tactic not in tactics:
                tactics.append(tactic)
        for technique in other.techniques:
            if technique not in techniques:
                techniques.append(technique)

        basis = self.basis if self.basis.is_grounded else other.basis
        sources = [s for s in (self.source, other.source) if s]
        return MitreMapping(
            tactics=tactics,
            techniques=techniques,
            basis=basis,
            source=" + ".join(sources) or None,
            reason=self.reason if self.basis.is_grounded else other.reason,
            rejected_techniques=[*self.rejected_techniques, *other.rejected_techniques],
        )
