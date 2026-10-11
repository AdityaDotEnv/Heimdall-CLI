"""Orchestration layer: the LangGraph state machine wiring every other layer together.

``graph.py`` is loaded lazily because it imports LangGraph at the top level.
LangGraph is a required runtime dependency but may not be installed in minimal
development or test environments.  Eager import would cause collection failures
for tests that only exercise agents, nodes, or state — all of which are pure
Python with no heavy dependencies.

All names in ``__all__`` are still accessible via the package; the deferred
import is transparent to callers.
"""

# agents.py, nodes.py, and state.py are pure Python — no heavy runtime deps.
from .agents import (
    AgentError,
    AnalysisAgent,
    DetectionAgent,
    ForensicsAgent,
    InvestigationCrew,
    LLMVerdict,
    ReportingAgent,
)
from .nodes import InvestigationNodes
from .state import InvestigationState, NodeTiming, slowest_node, timing_summary, total_duration_ms

__all__ = [
    "BENIGN_SKIP_CONFIDENCE",
    "NODE_SEQUENCE",
    "AgentError",
    "AnalysisAgent",
    "DetectionAgent",
    "ForensicsAgent",
    "InvestigationCrew",
    "InvestigationNodes",
    "LLMVerdict",
    "ReportingAgent",
    "InvestigationRunner",
    "InvestigationState",
    "NodeTiming",
    "build_graph",
    "default_checkpoint_path",
    "route_after_reason",
    "slowest_node",
    "sqlite_checkpointer",
    "timing_summary",
    "total_duration_ms",
]

# Symbols sourced from graph.py that require LangGraph at the top level.
_GRAPH_ATTRS = frozenset({
    "BENIGN_SKIP_CONFIDENCE",
    "NODE_SEQUENCE",
    "InvestigationRunner",
    "build_graph",
    "default_checkpoint_path",
    "route_after_reason",
    "sqlite_checkpointer",
})


def __getattr__(name: str):  # PEP 562 — deferred submodule attribute
    if name in _GRAPH_ATTRS:
        # graph.py does `from langgraph.graph import ...` at the top level.
        # Deferring until first access keeps collection viable when langgraph
        # is not yet installed, while preserving the published API surface.
        from . import graph as _graph  # noqa: PLC0415
        value = getattr(_graph, name)
        # Cache on the module so subsequent accesses are free.
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
