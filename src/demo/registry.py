"""The demonstration scenario registry (issue #152, QoL#1).

The issue asks for a centralised registry so that adding a demo does not mean
editing the REPL parser. Same reasoning as the command registry in #154: a
hand-maintained list beside a dispatcher drifts, and a `demo --list` that lies
about what exists is worse than none.

Each scenario declares what the issue specifies -- name, description, category,
expected severity, provenance, dependencies, duration, handler, cleanup and
where its results land -- and ``demo --list`` is generated from these objects.

**Only scenarios that actually work are registered.** The issue says to register
only what exists, and that is load-bearing: a listed scenario that cannot run
teaches an operator that the list is unreliable, after which they stop reading
it.
"""

from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from src.demo.mode import DataProvenance

logger = logging.getLogger(__name__)


class DemoCategory(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    INCIDENT = "incident"
    FORENSIC = "forensic"
    END_TO_END = "end-to-end"
    #: Degraded and failure behaviour, which the issue asks to demonstrate.
    DEGRADED = "degraded"


@dataclass
class Dependency:
    """Something a scenario needs, and how to tell whether it is there.

    Checked *before* execution begins, because reporting a missing dependency
    halfway through a demonstration is the worst time to find out.
    """

    name: str
    #: Returns (available, detail).
    check: Callable[[], tuple[bool, str]]
    #: False when the scenario degrades without it rather than failing.
    required: bool = True

    def evaluate(self) -> tuple[bool, str]:
        try:
            return self.check()
        except Exception as exc:  # noqa: BLE001
            return False, f"the check itself failed: {type(exc).__name__}: {exc}"


def binary_dependency(binary: str, *, required: bool = True) -> Dependency:
    def check() -> tuple[bool, str]:
        path = shutil.which(binary)
        return (bool(path), path or f"{binary} is not on PATH")

    return Dependency(name=binary, check=check, required=required)


def ollama_dependency(*, required: bool = False) -> Dependency:
    """A reachable model. Not required: scenarios degrade and say so."""

    def check() -> tuple[bool, str]:
        import socket
        from urllib.parse import urlparse

        from src.config.settings import get_settings

        host = getattr(get_settings(), "ollama_host", "http://localhost:11434")
        parsed = urlparse(host if "://" in host else f"http://{host}")
        try:
            with socket.create_connection(
                (parsed.hostname or "127.0.0.1", parsed.port or 11434), timeout=1.5
            ):
                return True, host
        except OSError:
            return False, f"no model reachable at {host}"

    return Dependency(name="ollama", check=check, required=required)


def detector_dependency(*, required: bool = False) -> Dependency:
    def check() -> tuple[bool, str]:
        missing = [
            str(path) for path in (
                Path("models/lstm/lstm_threat_model.keras"),
                Path("models/cnn/cnn_cicids.pt"),
            ) if not path.exists()
        ]
        if missing:
            return False, "missing model artifacts: " + ", ".join(missing)
        return True, "CNN and LSTM artifacts present"

    return Dependency(name="detectors", check=check, required=required)


@dataclass
class DemoScenario:
    """One registered demonstration."""

    name: str
    description: str
    category: DemoCategory
    #: What an operator should expect to see. Not a promise about a model's
    #: output -- the field says "expected", and the runner reports what happened.
    expected_severity: str
    provenance: DataProvenance
    #: Roughly how long it takes, for the listing. None when it varies.
    duration_seconds: Optional[int] = None
    dependencies: tuple[Dependency, ...] = ()
    #: What this demonstration is meant to show, in one sentence.
    demonstrates: str = ""
    #: run(context) -> DemoOutcome. Set by the scenario module.
    handler: Optional[Callable[[Any], Any]] = None
    #: Called after the run, whether or not it succeeded.
    cleanup: Optional[Callable[[Any], None]] = None
    #: Where results land, relative to the results directory.
    results_path: str = ""

    def check_dependencies(self) -> tuple[bool, list[str]]:
        """Whether this can run, and what is missing or degraded."""
        notes: list[str] = []
        runnable = True
        for dependency in self.dependencies:
            available, detail = dependency.evaluate()
            if available:
                continue
            if dependency.required:
                runnable = False
                notes.append(f"{dependency.name} is required but unavailable: {detail}")
            else:
                notes.append(f"{dependency.name} unavailable, the demo will degrade: {detail}")
        return runnable, notes

    def to_dict(self) -> dict[str, Any]:
        runnable, notes = self.check_dependencies()
        return {
            "name": self.name,
            "description": self.description,
            "category": self.category.value,
            "expected_severity": self.expected_severity,
            "provenance": self.provenance.value,
            "provenance_caution": self.provenance.caution,
            "duration_seconds": self.duration_seconds,
            "demonstrates": self.demonstrates,
            "dependencies": [d.name for d in self.dependencies],
            "runnable": runnable,
            "dependency_notes": notes,
            "results_path": self.results_path,
        }


class DemoRegistry:
    """Holds the scenarios and answers `demo --list`."""

    def __init__(self) -> None:
        self._scenarios: list[DemoScenario] = []
        self._by_name: dict[str, DemoScenario] = {}

    def register(self, scenario: DemoScenario) -> DemoScenario:
        if scenario.name in self._by_name:
            raise ValueError(f"a demo named {scenario.name!r} is already registered")
        if scenario.handler is None:
            raise ValueError(
                f"{scenario.name!r} has no handler; only scenarios that can actually run "
                f"may be registered"
            )
        self._scenarios.append(scenario)
        self._by_name[scenario.name] = scenario
        return scenario

    def extend(self, scenarios: Iterable[DemoScenario]) -> None:
        for scenario in scenarios:
            self.register(scenario)

    def __len__(self) -> int:
        return len(self._scenarios)

    def __contains__(self, name: str) -> bool:
        return name in self._by_name

    @property
    def scenarios(self) -> tuple[DemoScenario, ...]:
        return tuple(self._scenarios)

    def names(self) -> list[str]:
        return [scenario.name for scenario in self._scenarios]

    def resolve(self, name: str) -> Optional[DemoScenario]:
        return self._by_name.get((name or "").strip().lower())

    def by_category(self) -> dict[str, list[DemoScenario]]:
        grouped: dict[str, list[DemoScenario]] = {}
        for scenario in self._scenarios:
            grouped.setdefault(scenario.category.value, []).append(scenario)
        return grouped

    def suggest(self, name: str, limit: int = 3) -> list[str]:
        """Close matches for an unknown demo name."""
        import difflib

        candidate = (name or "").strip().lower()
        if not candidate:
            return []
        return difflib.get_close_matches(candidate, self.names(), n=limit, cutoff=0.5)

    def listing(self) -> list[dict[str, Any]]:
        """The data behind `demo --list`."""
        return [scenario.to_dict() for scenario in self._scenarios]
