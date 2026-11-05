"""Operating mode, and keeping it impossible to confuse (issue #152, QoL#1).

The repository had demonstration scenarios living outside the application, and
no notion of "we are currently showing a demo". That combination has one bad
failure: synthetic events reaching the operational database, or an operator
reading a demo verdict as a real finding. Either is worse than having no demo
at all.

So mode is explicit state with three properties:

**It is never switched silently.** :func:`enter_demo_mode` and
:func:`leave_demo_mode` are the only transitions, each returns what changed,
and each is announced. Nothing infers the mode from a flag on a scenario.

**Demo data lives somewhere else.** The demo DSN is derived from the
operational one -- a separate SQLite file, or a separate Postgres schema -- and
:func:`demo_dsn` refuses to return the operational DSN unchanged. A reset that
cannot name a demo database does not run.

**Every demo record is self-labelling.** Isolation is the primary defence, but
it is not the only one: a demo alert's ``source`` carries the ``demo:`` prefix,
so an event that somehow reached the wrong database still announces itself.
Belt and braces, because "which database is this" is exactly the question
nobody asks until it is too late.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)

#: Prefix on every demo alert's ``source``. The second line of defence after
#: storage isolation.
DEMO_SOURCE_PREFIX = "demo:"

#: Suffix for a derived SQLite demo database.
_DEMO_FILE_SUFFIX = "-demo"

#: Schema a Postgres demo run is confined to.
DEMO_SCHEMA = "heimdall_demo"


class OperatingMode(str, Enum):
    NORMAL = "normal"
    DEMO = "demo"

    @property
    def label(self) -> str:
        """The banner text. Unmistakable, per the issue."""
        return (
            "DEMO MODE — SYNTHETIC DATA" if self is OperatingMode.DEMO else "NORMAL MODE"
        )

    @property
    def style(self) -> str:
        """Rich style. Amber for demo, blue for normal, as the issue asks."""
        return "bold black on yellow" if self is OperatingMode.DEMO else "bold white on blue"

    @property
    def prompt_style(self) -> str:
        return "bold yellow" if self is OperatingMode.DEMO else "bold blue"


class DataProvenance(str, Enum):
    """Where a scenario's events come from. The issue requires these distinct."""

    #: Generated now by the event generator. No real system involved.
    SYNTHETIC = "synthetic"
    #: Captured earlier and replayed. Real shape, historical, sanitised.
    REPLAYED = "replayed"
    #: Driven against a controlled live source. Real telemetry.
    CONTROLLED_LIVE = "controlled-live"

    @property
    def caution(self) -> str:
        return {
            DataProvenance.SYNTHETIC: "generated for this demonstration; not real telemetry",
            DataProvenance.REPLAYED: "replayed from a sanitised capture; historical, not live",
            DataProvenance.CONTROLLED_LIVE: (
                "real telemetry from a controlled exercise; treat the host as in scope"
            ),
        }[self]


@dataclass
class ModeState:
    """The current mode and how it got there.

    Instance state rather than a module global, so a test and the REPL cannot
    interfere with each other, and so the GUI can hold its own.
    """

    mode: OperatingMode = OperatingMode.NORMAL
    #: Set while a demo is running, for the status line.
    active_demo: Optional[str] = None
    entered_at: Optional[datetime] = None
    #: Every transition, for the audit trail and for `mode` to print.
    history: list[str] = field(default_factory=list)

    @property
    def is_demo(self) -> bool:
        return self.mode is OperatingMode.DEMO

    @property
    def banner(self) -> str:
        if self.is_demo and self.active_demo:
            return f"{self.mode.label}  ·  running '{self.active_demo}'"
        return self.mode.label

    def status_line(self) -> str:
        """One line for the REPL's status area."""
        if not self.is_demo:
            return "NORMAL MODE — operating on configured telemetry"
        since = f" since {self.entered_at.strftime('%H:%M:%S')}" if self.entered_at else ""
        running = f", running '{self.active_demo}'" if self.active_demo else ""
        return f"DEMO MODE — SYNTHETIC DATA{since}{running}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "label": self.mode.label,
            "is_demo": self.is_demo,
            "active_demo": self.active_demo,
            "entered_at": self.entered_at.isoformat() if self.entered_at else None,
            "history": list(self.history),
        }


@dataclass
class ModeTransition:
    """What a transition did. Returned so a caller must handle it."""

    changed: bool
    previous: OperatingMode
    current: OperatingMode
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed": self.changed,
            "previous": self.previous.value,
            "current": self.current.value,
            "detail": self.detail,
        }


def enter_demo_mode(state: ModeState, *, demo: str = "") -> ModeTransition:
    """Switch to demo mode. Explicit, recorded, and announced by the caller."""
    previous = state.mode
    now = datetime.now(timezone.utc)
    if state.is_demo:
        state.active_demo = demo or state.active_demo
        return ModeTransition(
            False, previous, state.mode,
            f"already in demo mode; now running {state.active_demo or 'no scenario'}",
        )

    state.mode = OperatingMode.DEMO
    state.active_demo = demo or None
    state.entered_at = now
    entry = f"{now.isoformat()} entered demo mode" + (f" for '{demo}'" if demo else "")
    state.history.append(entry)
    logger.info("operating mode: normal -> demo%s", f" ({demo})" if demo else "")
    return ModeTransition(
        True, previous, state.mode,
        "entered DEMO MODE — synthetic data, isolated storage, nothing written to the "
        "operational database",
    )


def leave_demo_mode(state: ModeState) -> ModeTransition:
    """Return to normal mode. Never implicit."""
    previous = state.mode
    if not state.is_demo:
        return ModeTransition(False, previous, state.mode, "already in normal mode")

    now = datetime.now(timezone.utc)
    state.mode = OperatingMode.NORMAL
    state.active_demo = None
    state.entered_at = None
    state.history.append(f"{now.isoformat()} returned to normal mode")
    logger.info("operating mode: demo -> normal")
    return ModeTransition(
        True, previous, state.mode,
        "returned to NORMAL MODE — operating on configured telemetry again",
    )


# ── Storage isolation ───────────────────────────────────────────────────────


class DemoIsolationError(RuntimeError):
    """A demo operation could not be confined away from operational data."""


def demo_dsn(operational_dsn: str) -> str:
    """A DSN for demo data, derived from the operational one.

    Refuses to return the operational DSN unchanged. That is the whole
    guarantee: if this function cannot produce something demonstrably
    different, the caller gets an exception rather than a shared database.

    SQLite gets a sibling file; Postgres gets a dedicated schema through the
    connection's search_path. An in-memory DSN is already isolated per
    connection, so it is returned as-is -- and a test pins that exception to
    the rule.
    """
    dsn = (operational_dsn or "").strip()
    if not dsn:
        return f"sqlite:///heimdall{_DEMO_FILE_SUFFIX}.db"

    if ":memory:" in dsn:
        # Each in-memory connection is its own database already.
        return dsn

    if dsn.startswith("sqlite"):
        scheme, _, path = dsn.partition("///")
        if not path:
            return f"sqlite:///heimdall{_DEMO_FILE_SUFFIX}.db"
        root, dot, extension = path.rpartition(".")
        derived = (
            f"{root}{_DEMO_FILE_SUFFIX}.{extension}" if dot
            else f"{path}{_DEMO_FILE_SUFFIX}"
        )
        candidate = f"{scheme}///{derived}"
        if candidate == dsn:
            raise DemoIsolationError(
                f"could not derive a demo database distinct from {dsn!r}"
            )
        return candidate

    if dsn.startswith("postgres"):
        separator = "&" if "?" in dsn else "?"
        return f"{dsn}{separator}options=-csearch_path%3D{DEMO_SCHEMA}"

    raise DemoIsolationError(
        f"refusing to run a demo against {dsn!r}: no isolation strategy is known for this "
        f"database, and sharing the operational store is not an option"
    )


def assert_isolated(operational_dsn: str, candidate_dsn: str) -> None:
    """Refuse to proceed if a demo DSN is not actually separate.

    Called before any demo write and before any reset. The reset case is the
    important one: a reset pointed at the operational database would delete
    real alerts, so it must be impossible rather than merely discouraged.
    """
    if not candidate_dsn:
        raise DemoIsolationError("no demo database was configured")
    if ":memory:" in candidate_dsn and ":memory:" in (operational_dsn or ""):
        return
    if candidate_dsn.strip() == (operational_dsn or "").strip():
        raise DemoIsolationError(
            "the demo database is the same as the operational one; refusing to continue"
        )


def demo_source(name: str) -> str:
    """The ``source`` value for a demo scenario's alerts.

    Prefixed so a demo alert announces itself even outside the demo database.
    """
    cleaned = (name or "demo").strip().replace(" ", "-")
    if cleaned.startswith(DEMO_SOURCE_PREFIX):
        return cleaned
    return f"{DEMO_SOURCE_PREFIX}{cleaned}"


def is_demo_record(value: Any) -> bool:
    """Whether an alert (or its source string) came from a demo.

    Used by the renderers so a demo alert is marked wherever it appears, not
    only in the demo's own output.
    """
    source = value if isinstance(value, str) else (
        value.get("source") if isinstance(value, dict) else getattr(value, "source", "")
    )
    return str(source or "").startswith(DEMO_SOURCE_PREFIX)


def demo_requested_from_environment() -> bool:
    """Whether the launcher asked for demo mode.

    Read once at startup. The flag exists so `--demo` works, not so the mode
    can drift mid-session.
    """
    return os.environ.get("HEIMDALL_DEMO", "").strip().lower() in ("1", "true", "yes", "on")
