"""Feature capability matrix: which source can supply which detector feature.

The matrix is *derived* from the adapter derivation tables in
:mod:`src.detection.mapping`, so it is impossible for the documentation
(``docs/input_schemas.md``, rendered by ``scripts/generate_input_schemas_doc.py``)
to claim a capability the running adapters do not implement, or vice versa.
"""

from __future__ import annotations

from dataclasses import dataclass

from .feature_registry import SCHEMAS, DetectorSchema, FeatureSpec
from .mapping import ADAPTERS, MATRIX_SOURCES, ProvenanceClass, SourceType


@dataclass(frozen=True)
class Capability:
    schema_id: str
    feature: str
    source: SourceType
    capability: ProvenanceClass
    inputs: tuple[str, ...]
    formula: str
    limitation: str


def capability(schema_id: str, feature: str, source: SourceType) -> Capability:
    spec = ADAPTERS[(source, schema_id)]
    derivation = spec.derivations.get(feature)
    if derivation is None:
        return Capability(
            schema_id, feature, source, ProvenanceClass.UNAVAILABLE, (), "", spec.reason_unavailable(feature)
        )
    return Capability(
        schema_id,
        feature,
        source,
        derivation.capability,
        tuple(derivation.inputs),
        derivation.formula,
        derivation.limitation,
    )


def matrix(schema_id: str) -> dict[str, dict[SourceType, Capability]]:
    """``{feature: {source: Capability}}`` for every feature of ``schema_id``."""
    schema = SCHEMAS[schema_id]
    return {
        feature: {source: capability(schema_id, feature, source) for source in MATRIX_SOURCES}
        for feature in schema.feature_names
    }


def summary(schema_id: str) -> dict[SourceType, dict[ProvenanceClass, int]]:
    """Counts of each capability class per source."""
    counts: dict[SourceType, dict[ProvenanceClass, int]] = {
        source: {cls: 0 for cls in ProvenanceClass} for source in MATRIX_SOURCES
    }
    for row in matrix(schema_id).values():
        for source, cap in row.items():
            counts[source][cap.capability] += 1
    return counts


# --------------------------------------------------------------------------- #
# Markdown rendering                                                           #
# --------------------------------------------------------------------------- #

_SOURCE_LABELS = {
    SourceType.WAZUH_ALERT: "Wazuh alert",
    SourceType.JOURNALCTL: "journalctl",
    SourceType.OSQUERY: "osquery",
    SourceType.TSHARK_FLOW: "tshark flow",
    SourceType.ENTERPRISE_GENERATOR: "Enterprise generator",
    SourceType.DATASET_REPLAY: "Dataset replay",
}
_SHORT = {
    ProvenanceClass.NATIVE: "native",
    ProvenanceClass.DERIVABLE: "derivable",
    ProvenanceClass.APPROXIMATED: "approx.",
    ProvenanceClass.UNAVAILABLE: "—",
}


def _range(spec: FeatureSpec) -> str:
    if spec.categories:
        return f"{len(spec.categories)} categories"
    lo = "" if spec.min_value is None else f"{spec.min_value:g}"
    hi = "" if spec.max_value is None else f"{spec.max_value:g}"
    if not lo and not hi:
        return "any finite"
    return f"[{lo or '−∞'}, {hi or '∞'}]"


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_schema_table(schema: DetectorSchema) -> list[str]:
    lines = [
        "| # | Feature | Type | Unit | Valid range | Required | Default policy |",
        "|---|---|---|---|---|---|---|",
    ]
    for spec in schema.features:
        lines.append(
            f"| {spec.index} | `{spec.name}` | {spec.dtype.value} | {spec.unit or ''} | {_range(spec)} | "
            f"{'yes' if spec.required_for_inference else 'no'} | "
            f"{spec.default_policy.value + (f' ({spec.default_value!r})' if spec.default_value is not None else '')} |"
        )
    return lines


def render_matrix_table(schema_id: str) -> list[str]:
    header = "| Feature | " + " | ".join(_SOURCE_LABELS[s] for s in MATRIX_SOURCES) + " |"
    sep = "|---|" + "---|" * len(MATRIX_SOURCES)
    lines = [header, sep]
    for feature, row in matrix(schema_id).items():
        cells = [_SHORT[row[s].capability] for s in MATRIX_SOURCES]
        lines.append(f"| `{feature}` | " + " | ".join(cells) + " |")
    return lines


def render_summary_table(schema_id: str) -> list[str]:
    counts = summary(schema_id)
    lines = [
        "| Source | native | derivable | approximated | unavailable |",
        "|---|---|---|---|---|",
    ]
    for source in MATRIX_SOURCES:
        c = counts[source]
        lines.append(
            f"| {_SOURCE_LABELS[source]} | {c[ProvenanceClass.NATIVE]} | {c[ProvenanceClass.DERIVABLE]} | "
            f"{c[ProvenanceClass.APPROXIMATED]} | {c[ProvenanceClass.UNAVAILABLE]} |"
        )
    return lines


def render_derivations(schema_id: str) -> list[str]:
    """Formula and inputs for every derived/approximated feature, per source."""
    lines: list[str] = []
    for source in MATRIX_SOURCES:
        if source is SourceType.DATASET_REPLAY:
            continue
        rows = [
            cap
            for cap in (capability(schema_id, f, source) for f in SCHEMAS[schema_id].feature_names)
            if cap.capability in (ProvenanceClass.DERIVABLE, ProvenanceClass.APPROXIMATED, ProvenanceClass.NATIVE)
        ]
        if not rows:
            continue
        lines.append(f"#### {_SOURCE_LABELS[source]}")
        lines.append("")
        lines.append("| Feature | Class | Required inputs | Formula | Limitation |")
        lines.append("|---|---|---|---|---|")
        for cap in rows:
            lines.append(
                f"| `{cap.feature}` | {cap.capability.value} | {', '.join(f'`{i}`' for i in cap.inputs)} | "
                f"{_escape(cap.formula)} | {_escape(cap.limitation)} |"
            )
        lines.append("")
    return lines


def render_unavailable_reasons(schema_id: str) -> list[str]:
    lines: list[str] = []
    for source in MATRIX_SOURCES:
        if source is SourceType.DATASET_REPLAY:
            continue
        reasons: dict[str, list[str]] = {}
        for feature in SCHEMAS[schema_id].feature_names:
            cap = capability(schema_id, feature, source)
            if cap.capability is ProvenanceClass.UNAVAILABLE:
                reasons.setdefault(cap.limitation, []).append(feature)
        if not reasons:
            continue
        lines.append(f"- **{_SOURCE_LABELS[source]}**")
        for reason, features in reasons.items():
            shown = ", ".join(f"`{f}`" for f in features)
            lines.append(f"  - {len(features)} feature(s): {shown} — {_escape(reason)}")
    lines.append("")
    return lines
