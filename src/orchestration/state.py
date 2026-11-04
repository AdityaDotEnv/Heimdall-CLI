"""The state object carried through the investigation graph.

Everything in the state is a plain JSON-serialisable value rather than a
pydantic model.  That is deliberate: LangGraph checkpoints are written with
msgpack, and LangGraph 1.2 already warns that deserialising unregistered
model types "will be blocked in a future version".  A checkpoint also has to
survive a code change -- an investigation that was mid-flight when the
process restarted must still load after a model gains or loses a field -- and
plain dicts do, where a pickled model class does not.

Nodes hydrate what they need with ``Alert.model_validate(state["alert"])``
and store results back with ``model_dump(mode="json")``.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, TypedDict

NodeStatus = Literal["ok", "error", "skipped"]


class NodeTiming(TypedDict):
    """One node transition, recorded for bottleneck analysis."""

    node: str
    status: NodeStatus
    started_at: str  # ISO-8601 UTC
    duration_ms: float
    detail: str


class InvestigationState(TypedDict, total=False):
    """State threaded through ingest -> detect -> explain -> reason -> forensics -> report.

    ``total=False`` because nodes fill the state in progressively: a state
    checkpointed part-way through an investigation legitimately has no report
    yet, and reading it back must not fail.

    The three accumulating fields use ``operator.add`` reducers so each node
    appends to them instead of overwriting what earlier nodes recorded.
    """

    # Set once at entry.
    alert: dict[str, Any]
    investigation_id: str

    # Filled in by the corresponding node, or left absent when it could not run.
    detection: dict[str, Any] | None  # new: {lstm, cnn, status, buffer_depth, sequence_key}
    classification: dict[str, Any] | None  # backward-compat: primary result
    enrichment: dict[str, Any] | None  # threat-intel context for the alert's indicators
    explanation: dict[str, Any] | None
    triage: dict[str, Any] | None
    conflict: dict[str, Any] | None
    triage_decision: dict[str, Any] | None  # fail-safe combination of LLM, ML and guard (issue #135)
    forensics: dict[str, Any] | None
    response: dict[str, Any] | None  # containment executed / awaiting approval (issue #117)
    report: dict[str, Any] | None

    # Evidence paths an investigation may have been given.
    memory_image_path: str | None
    disk_image_path: str | None

    # Accumulated across every node.
    timings: Annotated[list[NodeTiming], operator.add]
    errors: Annotated[list[str], operator.add]
    skipped: Annotated[list[str], operator.add]


def total_duration_ms(state: InvestigationState) -> float:
    """Wall-clock time spent inside nodes, for the bottleneck view."""
    return round(sum(timing["duration_ms"] for timing in state.get("timings", [])), 3)


def slowest_node(state: InvestigationState) -> NodeTiming | None:
    """The node that cost the most time, or None if nothing ran."""
    timings = state.get("timings", [])
    return max(timings, key=lambda timing: timing["duration_ms"]) if timings else None


def timing_summary(state: InvestigationState) -> list[str]:
    """Human-readable per-node latency lines, in execution order."""
    return [
        f"{timing['node']:<10} {timing['status']:<8} {timing['duration_ms']:>9.2f} ms"
        + (f"  ({timing['detail']})" if timing["detail"] else "")
        for timing in state.get("timings", [])
    ]
