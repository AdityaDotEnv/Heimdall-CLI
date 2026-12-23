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
import os
import platform
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, Callable

from langgraph.graph import END, START, StateGraph

from src.models.alert import Alert
from src.models.triage_result import TriageVerdict
from src.orchestration.nodes import InvestigationNodes
from src.orchestration.state import InvestigationState

logger = logging.getLogger(__name__)


def default_checkpoint_path() -> Path:
    """Return a persistent, platform-appropriate path for the SQLite checkpoint DB.

    Priority (highest to lowest):
    1. ``CHECKPOINT_DB_PATH`` environment variable — lets operators redirect to
       a dedicated volume, shared NFS mount, or tmpfs for testing.
    2. XDG_STATE_HOME on Linux / WSL (XDG Base Directory specification).
    3. ~/Library/Application Support/heimdall on macOS.
    4. %LOCALAPPDATA%\\heimdall on Windows.
    5. ~/.local/state/heimdall — universal fallback.

    The chosen directory is created if it does not already exist.  The DB
    filename is always ``investigations.db``.

    ``/tmp`` is deliberately not the default: tmpfs and Linux tmp-cleanup daemons
    (systemd-tmpfiles) erase it on reboot, invalidating in-progress checkpoints
    and making the restart-resume guarantee impossible to honour by default.
    """
    env_override = os.environ.get("CHECKPOINT_DB_PATH")
    if env_override:
        path = Path(env_override)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    system = platform.system()
    if system == "Windows":
        local_app_data = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
        base = Path(local_app_data) / "heimdall"
    elif system == "Darwin":
        base = Path.home() / "Library" / "Application Support" / "heimdall"
    else:
        # Linux, WSL, and other POSIX systems — follow XDG Base Directory spec.
        # XDG_STATE_HOME is the right location for mutable machine state that
        # should survive a session but is not user-facing data (XDG_DATA_HOME).
        xdg_state = os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state")
        base = Path(xdg_state) / "heimdall"

    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        # Fallback if host environment/sandbox has read-only root or user home
        pass
    return base / "investigations.db"

NODE_SEQUENCE = ("ingest", "enrich", "detect", "explain", "reason", "forensics", "respond", "report")

# How sure the reasoning layer must be before an alert is cheap-pathed past
# forensics. Set high on purpose: the cost of skipping a real incident is far
# greater than the cost of parsing an image we did not strictly need.
BENIGN_SKIP_CONFIDENCE = 0.85


def detection_is_insufficient(state: InvestigationState) -> bool:
    """True when the detection layer ran but could not produce an authoritative result.

    That is the explicit ``insufficient_data`` state (no model could run on the
    input) or a result computed from a partially mapped input.  When no
    detection layer is configured at all, ``detection`` is absent and this is
    False -- "we never looked" is handled by the existing rules.
    """
    detection = state.get("detection")
    if not detection:
        return False
    if detection.get("status") == "insufficient_data":
        return True
    if detection.get("status") == "ready" and detection.get("authoritative") is False:
        return True
    return False


def route_after_reason(
    state: InvestigationState, threshold: float = BENIGN_SKIP_CONFIDENCE
) -> str:
    """Choose whether to run forensics, given the triage verdict.

    Forensics is skipped only on an explicit, high-confidence benign verdict
    *that is not contradicted by missing detector evidence* and whose fail-safe
    triage decision does not need review.  Routed into forensics:

    * a missing verdict, a failed reasoning step or a low-confidence benign
      call -- the absence of a verdict is not a benign one, and treating it as
      one would silently drop investigations whenever the LLM was unreachable;
    * any verdict when the detection layer reported ``insufficient_data`` or
      only a non-authoritative (partially mapped) result -- an unsupported
      input must never be cheap-pathed as benign (docs/input_schemas.md,
      "Conservative routing policy");
    * a triage decision that needs review, or whose final fail-safe verdict
      is not benign.
    """
    triage = state.get("triage")
    if not triage:
        return "forensics"

    if detection_is_insufficient(state):
        logger.info("not skipping forensics: detector input was unsupported or only partially mapped")
        return "forensics"

    # A decision that needs review (an LLM/ML conflict, unsupported IOCs, a
    # failed audit write ...) is never cheap-pathed as benign, and the final
    # fail-safe verdict -- not the raw LLM verdict -- is what counts.
    decision = state.get("triage_decision")
    if decision:
        if decision.get("needs_review"):
            logger.info("not skipping forensics: triage decision needs review (%s)", decision.get("reasons"))
            return "forensics"
        if decision.get("final_verdict") != TriageVerdict.BENIGN.value:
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
    graph.add_node("respond", nodes.respond)
    graph.add_node("report", nodes.report)

    graph.add_edge(START, "ingest")
    graph.add_edge("ingest", "enrich")
    graph.add_edge("enrich", "detect")
    graph.add_edge("detect", "explain")
    graph.add_edge("explain", "reason")
    graph.add_conditional_edges(
        "reason",
        lambda state: route_after_reason(state, benign_skip_confidence),
        # The benign branch goes to respond, not straight to report. The node
        # skips itself when no containment is warranted, so routing through it
        # costs nothing -- and it means "every escalation passes the response
        # gate" is guaranteed by the graph's shape rather than by this
        # routing function staying correct.
        {"forensics": "forensics", "report": "respond"},
    )
    graph.add_edge("forensics", "respond")
    graph.add_edge("respond", "report")
    graph.add_edge("report", END)

    return graph.compile(
        checkpointer=checkpointer,
        interrupt_before=list(interrupt_before) if interrupt_before else None,
    )


@contextlib.contextmanager
def sqlite_checkpointer(path: str | Path | None = None) -> Iterator[Any]:
    """A durable checkpointer backed by SQLite.

    ``path`` defaults to :func:`default_checkpoint_path` — a persistent,
    platform-appropriate location that survives reboots.  Pass an explicit path
    to redirect (e.g. ``tmp_path / 'test.db'`` in tests).

    The connection is opened with ``check_same_thread=False`` because LangGraph
    may touch it from a worker thread.  It is closed on exit so the database
    file is not left locked after the context manager exits.
    """
    from langgraph.checkpoint.sqlite import SqliteSaver  # noqa: PLC0415

    resolved = Path(path) if path is not None else default_checkpoint_path()
    # Ensure the parent exists; default_checkpoint_path() already does this,
    # but an explicit caller-supplied path might not.
    resolved.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(resolved), check_same_thread=False)
    try:
        yield SqliteSaver(connection)
    finally:
        connection.close()


class InvestigationRunner:
    """Run investigations over a compiled graph, one thread per investigation."""

    def __init__(
        self,
        app: Any,
        *,
        on_complete: Callable[[InvestigationState], None] | None = None,
    ) -> None:
        self.app = app
        self.on_complete = on_complete

    def _notify_complete(self, state: InvestigationState) -> None:
        if self.on_complete is None:
            return
        try:
            self.on_complete(state)
        except Exception as exc:  # noqa: BLE001 - notification failure must not fail an investigation
            logger.warning(
                "investigation-complete notification failed for %s: %s: %s",
                state.get("investigation_id", "unknown"),
                type(exc).__name__,
                exc,
            )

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
        result = self.app.invoke(state, config)
        self._notify_complete(result)
        return result

    def resume(self, investigation_id: str) -> InvestigationState:
        """Continue an investigation that was interrupted part-way through.

        Passing ``None`` as the input tells LangGraph to pick up from the
        last checkpoint rather than start over, which is what makes an
        investigation survive a restart.
        """
        config = {"configurable": {"thread_id": investigation_id}}
        result = self.app.invoke(None, config)
        self._notify_complete(result)
        return result

    def get_state(self, investigation_id: str) -> Any:
        """The checkpointed state of an investigation, including its next node."""
        return self.app.get_state({"configurable": {"thread_id": investigation_id}})

    def pending_nodes(self, investigation_id: str) -> Sequence[str]:
        """Which nodes an interrupted investigation still has to run."""
        return tuple(self.get_state(investigation_id).next)
