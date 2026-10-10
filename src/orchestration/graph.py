"""Assemble the investigation state machine.

    ingest -> detect -> explain -> reason -> [forensics] -> report

The bracketed step is conditional: an alert the reasoning layer is confident
is benign does not justify the minutes a memory image costs to parse.  Every
other path runs forensics, including the path where reasoning produced no
verdict at all -- see :func:`route_after_reason`.

State is checkpointed after every node, so an investigation interrupted by a
restart resumes from the last node that completed rather than from the top.
"""

from __future__ import annotations

import contextlib
import logging
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph

from src.models.alert import Alert
from src.models.triage_result import TriageVerdict
from src.orchestration.nodes import InvestigationNodes
from src.orchestration.state import InvestigationState

logger = logging.getLogger(__name__)

NODE_SEQUENCE = ("ingest", "enrich", "detect", "explain", "reason", "forensics", "report")

# How sure the reasoning layer must be before an alert is cheap-pathed past
# forensics. Set high on purpose: the cost of skipping a real incident is far
# greater than the cost of parsing an image we did not strictly need.
BENIGN_SKIP_CONFIDENCE = 0.85


def route_after_reason(
    state: InvestigationState, threshold: float = BENIGN_SKIP_CONFIDENCE
) -> str:
    """Choose whether to run forensics, given the triage verdict.

    Forensics is skipped only on an explicit, high-confidence benign verdict.
    A missing verdict, a failed reasoning step or a low-confidence benign call
    all route into forensics: the absence of a verdict is not a benign one,
    and treating it as one would silently drop investigations whenever the
    LLM was unreachable.
    """
    triage = state.get("triage")
    if not triage:
        return "forensics"

    verdict = triage.get("verdict")
    confidence = triage.get("confidence")
    if verdict != TriageVerdict.BENIGN.value:
        return "forensics"
    if not isinstance(confidence, (int, float)) or confidence < threshold:
        return "forensics"

    logger.info("skipping forensics: benign verdict at confidence %.2f >= %.2f", confidence, threshold)
    return "report"


def build_graph(
    nodes: InvestigationNodes,
    *,
    checkpointer: Any = None,
    benign_skip_confidence: float = BENIGN_SKIP_CONFIDENCE,
    interrupt_before: Sequence[str] | None = None,
) -> Any:
    """Compile the investigation graph.

    Passing a ``checkpointer`` makes the graph durable; without one it still
    runs, but an interrupted investigation is lost.

    ``interrupt_before`` names nodes to halt in front of, so an operator can
    review before an expensive step -- parsing a memory image, say -- and then
    continue with :meth:`InvestigationRunner.resume`. LangGraph only accepts
    this at compile time, not in the per-invocation config.
    """
    graph = StateGraph(InvestigationState)

    graph.add_node("ingest", nodes.ingest)
    graph.add_node("enrich", nodes.enrich)
    graph.add_node("detect", nodes.detect)
    graph.add_node("explain", nodes.explain)
    graph.add_node("reason", nodes.reason)
    graph.add_node("forensics", nodes.forensics)
    graph.add_node("report", nodes.report)

    graph.add_edge(START, "ingest")
    graph.add_edge("ingest", "enrich")
    graph.add_edge("enrich", "detect")
    graph.add_edge("detect", "explain")
    graph.add_edge("explain", "reason")
    graph.add_conditional_edges(
        "reason",
        lambda state: route_after_reason(state, benign_skip_confidence),
        {"forensics": "forensics", "report": "report"},
    )
    graph.add_edge("forensics", "report")
    graph.add_edge("report", END)

    return graph.compile(
        checkpointer=checkpointer,
        interrupt_before=list(interrupt_before) if interrupt_before else None,
    )


@contextlib.contextmanager
def sqlite_checkpointer(path: str | Path = "investigations.db") -> Iterator[Any]:
    """A durable checkpointer backed by SQLite.

    The connection is opened with ``check_same_thread=False`` because
    LangGraph may touch it from a worker thread, and closed on exit so the
    database file is not left locked.
    """
    from langgraph.checkpoint.sqlite import SqliteSaver

    connection = sqlite3.connect(str(path), check_same_thread=False)
    try:
        yield SqliteSaver(connection)
    finally:
        connection.close()


class InvestigationRunner:
    """Run investigations over a compiled graph, one thread per investigation."""

    def __init__(self, app: Any) -> None:
        self.app = app

    @staticmethod
    def initial_state(
        alert: Alert,
        *,
        investigation_id: str | None = None,
        memory_image_path: str | None = None,
        disk_image_path: str | None = None,
    ) -> InvestigationState:
        return {
            "alert": alert.model_dump(mode="json"),
            "investigation_id": investigation_id or f"inv-{uuid.uuid4().hex[:12]}",
            "memory_image_path": memory_image_path,
            "disk_image_path": disk_image_path,
            "timings": [],
            "errors": [],
            "skipped": [],
        }

    def run(
        self,
        alert: Alert,
        *,
        investigation_id: str | None = None,
        memory_image_path: str | None = None,
        disk_image_path: str | None = None,
    ) -> InvestigationState:
        """Run one investigation to completion and return its final state."""
        state = self.initial_state(
            alert,
            investigation_id=investigation_id,
            memory_image_path=memory_image_path,
            disk_image_path=disk_image_path,
        )
        config = {"configurable": {"thread_id": state["investigation_id"]}}
        return self.app.invoke(state, config)

    def resume(self, investigation_id: str) -> InvestigationState:
        """Continue an investigation that was interrupted part-way through.

        Passing ``None`` as the input tells LangGraph to pick up from the
        last checkpoint rather than start over, which is what makes an
        investigation survive a restart.
        """
        config = {"configurable": {"thread_id": investigation_id}}
        return self.app.invoke(None, config)

    def get_state(self, investigation_id: str) -> Any:
        """The checkpointed state of an investigation, including its next node."""
        return self.app.get_state({"configurable": {"thread_id": investigation_id}})

    def pending_nodes(self, investigation_id: str) -> Sequence[str]:
        """Which nodes an interrupted investigation still has to run."""
        return tuple(self.get_state(investigation_id).next)
