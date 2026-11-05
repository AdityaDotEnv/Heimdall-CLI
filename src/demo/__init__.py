"""Demonstration mode (issue #152, QoL#1).

Two clearly distinguishable operating modes. NORMAL runs against configured
telemetry and the operational database; DEMO runs repeatable scenarios against
synthetic or replayed data in an isolated database, with the mode visible
everywhere an operator looks.

Nothing switches mode implicitly, and nothing a demo writes can reach the
operational store -- `demo_dsn` refuses to return the operational DSN, and every
demo alert carries a `demo:` source prefix as a second line of defence.
"""

from src.demo.mode import (
    DEMO_SOURCE_PREFIX,
    DataProvenance,
    DemoIsolationError,
    ModeState,
    ModeTransition,
    OperatingMode,
    assert_isolated,
    demo_dsn,
    demo_requested_from_environment,
    demo_source,
    enter_demo_mode,
    is_demo_record,
    leave_demo_mode,
)
from src.demo.registry import DemoCategory, DemoRegistry, DemoScenario
from src.demo.runner import DemoContext, DemoOutcome, DemoRunError, run_demo
from src.demo.scenarios import build_demo_registry

__all__ = [
    "DEMO_SOURCE_PREFIX",
    "DataProvenance",
    "DemoCategory",
    "DemoContext",
    "DemoIsolationError",
    "DemoOutcome",
    "DemoRegistry",
    "DemoRunError",
    "DemoScenario",
    "ModeState",
    "ModeTransition",
    "OperatingMode",
    "assert_isolated",
    "build_demo_registry",
    "demo_dsn",
    "demo_requested_from_environment",
    "demo_source",
    "enter_demo_mode",
    "is_demo_record",
    "leave_demo_mode",
    "run_demo",
]
