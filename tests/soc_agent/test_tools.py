"""The Heimdall tool interface (issue #104).

Tools are the agent's only route to real data and its only route to action,
so the contract is narrow on purpose: unknown names are refused, undeclared
arguments are dropped, and a failing tool reports failure rather than
returning something the model could read as "nothing is wrong".
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.models.alert import Alert, Severity
from src.soc_agent.tools import MAX_ALERT_LIMIT, Tool, ToolRegistry, ToolResult, build_registry

UTC = timezone.utc


def alert(alert_id: str, severity: Severity = Severity.HIGH) -> Alert:
    return Alert(
        id=alert_id,
        ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
        severity=severity,
        rule_id="5710",
        rule_description="SSH brute force",
        agent_name="web-01",
        source_ip="45.33.32.156",
        user="root",
    )


class FakeStore:
    def __init__(self, alerts: list[Alert] | None = None) -> None:
        self.alerts = list(alerts or [])

    def recent(self, limit=5, severity=None):
        rows = [a for a in self.alerts if severity is None or a.severity.value == severity]
        return rows[:limit]

    def get(self, alert_id):
        for a in self.alerts:
            if a.id == alert_id:
                class _R:
                    payload = a.model_dump(mode="json")
                return _R()
        return None

    def count(self):
        return len(self.alerts)

    def find_related(self, **kwargs):
        exclude = kwargs.get("exclude_alert_id")
        return [a for a in self.alerts if a.id != exclude][: kwargs.get("limit", 5)]


# --------------------------------------------------------------------------- #
# Registry contract                                                            #
# --------------------------------------------------------------------------- #


class TestRegistryContract:
    def test_an_unknown_tool_is_refused_with_a_reason(self) -> None:
        result = ToolRegistry().invoke("rm_rf_slash")
        assert result.ok is False
        assert "unknown tool" in result.error

    def test_a_raising_tool_becomes_a_failed_result(self) -> None:
        registry = ToolRegistry()

        def boom():
            raise RuntimeError("database is locked")

        registry.register(Tool(name="t", description="d", arguments={}, handler=boom))
        result = registry.invoke("t")

        assert result.ok is False
        assert "database is locked" in result.error

    def test_undeclared_arguments_are_dropped_not_forwarded(self) -> None:
        """The model does not get to pass arbitrary kwargs into Heimdall."""
        registry = ToolRegistry()
        seen = {}

        def handler(known=None):
            seen["known"] = known
            return "ok"

        registry.register(
            Tool(name="t", description="d", arguments={"known": "optional"}, handler=handler)
        )
        result = registry.invoke("t", {"known": "yes", "shell_command": "rm -rf /"})

        assert result.ok is True
        assert seen == {"known": "yes"}

    def test_bad_argument_types_fail_cleanly(self) -> None:
        registry = ToolRegistry()
        registry.register(
            Tool(name="t", description="d", arguments={"a": "required"}, handler=lambda a: a)
        )
        result = registry.invoke("t", {})
        assert result.ok is False
        assert "bad arguments" in result.error

    def test_the_catalog_describes_names_and_arguments(self) -> None:
        registry = build_registry(alert_store=FakeStore())
        catalog = registry.catalog()
        assert "list_alerts" in catalog
        assert "severity" in catalog

    def test_an_empty_registry_says_so(self) -> None:
        assert ToolRegistry().catalog() == "(no tools available)"


# --------------------------------------------------------------------------- #
# Observation rendering                                                        #
# --------------------------------------------------------------------------- #


class TestObservations:
    def test_structured_data_renders_as_json(self) -> None:
        """Python reprs use single quotes, which small models misread as prose."""
        observation = ToolResult(tool="t", ok=True, data=[{"id": "a1"}]).as_observation()
        assert '"id": "a1"' in observation
        assert "'" not in observation.split("returned:", 1)[1]

    def test_a_failure_is_labelled_as_a_failure(self) -> None:
        """An empty result reads as 'nothing is wrong'. A failure must not."""
        observation = ToolResult(tool="t", ok=False, error="timeout").as_observation()
        assert "FAILED" in observation
        assert "timeout" in observation

    def test_unserialisable_data_still_renders(self) -> None:
        observation = ToolResult(tool="t", ok=True, data={"when": datetime.now(UTC)}).as_observation()
        assert "t returned" in observation


# --------------------------------------------------------------------------- #
# Alert tools                                                                  #
# --------------------------------------------------------------------------- #


class TestAlertTools:
    def test_list_alerts_returns_stored_alerts(self) -> None:
        registry = build_registry(alert_store=FakeStore([alert("a1"), alert("a2")]))
        result = registry.invoke("list_alerts", {"limit": 5})
        assert result.ok is True
        assert [row["id"] for row in result.data] == ["a1", "a2"]

    def test_list_alerts_filters_by_severity(self) -> None:
        store = FakeStore([alert("high-1", Severity.HIGH), alert("low-1", Severity.LOW)])
        result = build_registry(alert_store=store).invoke("list_alerts", {"severity": "high"})
        assert [row["id"] for row in result.data] == ["high-1"]

    def test_an_empty_result_says_so_in_words(self) -> None:
        """`[]` is ambiguous to a model; a sentence is not."""
        result = build_registry(alert_store=FakeStore()).invoke("list_alerts")
        assert result.ok is True
        assert "no alerts" in str(result.data)

    def test_the_limit_is_clamped(self) -> None:
        store = FakeStore([alert(f"a{i}") for i in range(100)])
        result = build_registry(alert_store=store).invoke("list_alerts", {"limit": 9999})
        assert len(result.data) == MAX_ALERT_LIMIT

    def test_a_nonexistent_alert_is_reported_not_invented(self) -> None:
        """The single most important behaviour in this file."""
        result = build_registry(alert_store=FakeStore()).invoke("get_alert", {"alert_id": "nope"})
        assert result.ok is True
        assert "no alert with id nope is stored" in str(result.data)

    def test_get_alert_returns_detail_for_a_real_alert(self) -> None:
        registry = build_registry(alert_store=FakeStore([alert("a1")]))
        result = registry.invoke("get_alert", {"alert_id": "a1"})
        assert result.data["id"] == "a1"
        assert result.data["source_ip"] == "45.33.32.156"

    def test_correlate_alert_excludes_the_subject(self) -> None:
        store = FakeStore([alert("a1"), alert("a2")])
        result = build_registry(alert_store=store).invoke("correlate_alert", {"alert_id": "a1"})
        assert [row["id"] for row in result.data] == ["a2"]


# --------------------------------------------------------------------------- #
# Investigation tools                                                          #
# --------------------------------------------------------------------------- #


class TestInvestigationTools:
    def test_investigation_requires_both_a_store_and_a_runner(self) -> None:
        assert "investigate_alert" not in build_registry(alert_store=FakeStore())

    def test_investigating_an_unknown_alert_does_not_run_the_graph(self) -> None:
        class Runner:
            def __init__(self):
                self.ran = False

            def run(self, *a, **k):
                self.ran = True
                return {}

        runner = Runner()
        registry = build_registry(alert_store=FakeStore(), runner=runner)
        result = registry.invoke("investigate_alert", {"alert_id": "ghost"})

        assert runner.ran is False
        assert "cannot investigate" in str(result.data)

    def test_an_investigation_is_summarised_and_remembered(self) -> None:
        state = {
            "investigation_id": "inv-1",
            "alert": {"id": "a1"},
            "triage": {"verdict": "escalate", "confidence": 0.9},
            "timings": [{"node": "detect", "status": "ok"}],
            "report": {"report_id": "fr-1", "timeline": [{"phase": "execution"}]},
        }

        class Runner:
            def run(self, *a, **k):
                return state

        investigations: dict = {}
        registry = build_registry(
            alert_store=FakeStore([alert("a1")]), runner=Runner(), investigations=investigations
        )
        result = registry.invoke("investigate_alert", {"alert_id": "a1"})

        assert result.data["verdict"] == "escalate"
        assert result.data["report_id"] == "fr-1"
        assert "a1" in investigations, "follow-up questions need the investigation retained"

    def test_asking_for_a_report_before_any_investigation_says_so(self) -> None:
        result = build_registry().invoke("get_report")
        assert "no investigation report is available" in str(result.data)

    def test_get_investigation_defaults_to_the_latest(self) -> None:
        investigations = {"inv-1": {"investigation_id": "inv-1", "alert": {"id": "a1"}, "timings": []}}
        registry = build_registry(investigations=investigations)
        assert registry.invoke("get_investigation").data["investigation_id"] == "inv-1"


# --------------------------------------------------------------------------- #
# Status tools                                                                 #
# --------------------------------------------------------------------------- #


class TestStatusTools:
    def test_system_status_reports_real_counts(self) -> None:
        result = build_registry(alert_store=FakeStore([alert("a1")])).invoke("get_system_status")
        assert result.data["alerts_stored"] == 1

    def test_system_status_includes_ingestion_when_a_pipeline_exists(self) -> None:
        class FakePipeline:
            def status(self):
                return {
                    "running": True, "alerts_read": 7, "alerts_new": 5, "duplicates": 2,
                    "queue_depth": 1, "investigated": 4, "alerts_per_minute": 12.5,
                }

        result = build_registry(pipeline=FakePipeline()).invoke("get_system_status")
        assert result.data["ingestion"]["alerts_read"] == 7
        assert result.data["ingestion"]["queue_depth"] == 1

    def test_status_is_always_available(self) -> None:
        """An analyst must be able to ask what is wrong even when little works."""
        assert "get_system_status" in build_registry()
