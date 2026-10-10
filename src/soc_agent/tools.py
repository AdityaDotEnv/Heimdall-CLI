"""Heimdall tool interface for the SOC analyst agent (issue #104).

Every factual claim the agent makes about Heimdall's state has to come from
one of these tools. The model never reaches the filesystem, a shell or the
network -- it chooses a tool name and arguments, and this registry decides
whether that is allowed and what actually runs.

Tools are registered only when the capability behind them exists. An agent
built without an alert store simply has no `list_alerts`, which is better
than a tool that always fails and invites the model to work around it.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Callable

logger = logging.getLogger(__name__)

MAX_ALERT_LIMIT = 25


@dataclass
class ToolResult:
    """What a tool returned, or why it could not run.

    `ok=False` is a first-class outcome: the agent is told the tool failed and
    instructed to say so, rather than being handed an empty result it might
    read as "nothing is wrong".
    """

    tool: str
    ok: bool
    data: Any = None
    error: str | None = None

    def as_observation(self) -> str:
        """Render for the model.

        JSON rather than Python's repr: single-quoted dicts are noticeably
        harder for a small model to read as data, and a model that misreads
        the observation answers from its own assumptions instead -- which is
        the one failure this whole design exists to prevent.
        """
        if not self.ok:
            return f"{self.tool} FAILED: {self.error}"
        if isinstance(self.data, str):
            return f"{self.tool} returned: {self.data}"
        try:
            rendered = json.dumps(self.data, indent=2, default=str)
        except (TypeError, ValueError):
            rendered = str(self.data)
        return f"{self.tool} returned:\n{rendered}"


@dataclass
class Tool:
    name: str
    description: str
    arguments: dict[str, str]
    handler: Callable[..., Any]

    def catalog_entry(self) -> str:
        args = ", ".join(f"{k} ({v})" for k, v in self.arguments.items()) or "no arguments"
        return f"- {self.name}({args}): {self.description}"


class ToolRegistry:
    """The set of Heimdall capabilities the agent may invoke."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)

    @property
    def names(self) -> list[str]:
        return sorted(self._tools)

    def catalog(self) -> str:
        if not self._tools:
            return "(no tools available)"
        return "\n".join(self._tools[name].catalog_entry() for name in sorted(self._tools))

    def invoke(self, name: str, arguments: dict[str, Any] | None = None) -> ToolResult:
        """Run a tool by name. Never raises -- failure is data, not an exception."""
        tool = self._tools.get(name)
        if tool is None:
            # The model picked something that does not exist. Saying so beats
            # silently doing nothing, which reads to the model as an empty result.
            return ToolResult(tool=name, ok=False, error=f"unknown tool {name!r}")

        arguments = dict(arguments or {})
        unexpected = set(arguments) - set(tool.arguments)
        for key in unexpected:
            arguments.pop(key)
        if unexpected:
            logger.debug("dropped unsupported arguments for %s: %s", name, sorted(unexpected))

        try:
            return ToolResult(tool=name, ok=True, data=tool.handler(**arguments))
        except TypeError as exc:
            return ToolResult(tool=name, ok=False, error=f"bad arguments: {exc}")
        except Exception as exc:
            logger.warning("tool %s failed: %s: %s", name, type(exc).__name__, exc)
            return ToolResult(tool=name, ok=False, error=f"{type(exc).__name__}: {exc}")


# --------------------------------------------------------------------------- #
# Formatting                                                                   #
# --------------------------------------------------------------------------- #


def _alert_summary(alert: Any) -> dict[str, Any]:
    """A compact view of an alert. Small on purpose: the whole point is to fit
    several alerts into a small model's context without truncation."""
    return {
        "id": alert.id,
        "time": alert.ts.isoformat() if hasattr(alert.ts, "isoformat") else str(alert.ts),
        "severity": getattr(alert.severity, "value", str(alert.severity)),
        "rule": alert.rule_description,
        "agent": alert.agent_name,
        "source_ip": alert.source_ip,
        "user": alert.user,
    }


def _investigation_summary(state: dict[str, Any]) -> dict[str, Any]:
    triage = state.get("triage") or {}
    detection = state.get("detection") or {}
    classification = state.get("classification") or (detection.get("lstm") or detection.get("cnn")) or {}
    enrichment = state.get("enrichment") or {}
    report = state.get("report") or {}
    return {
        "investigation_id": state.get("investigation_id"),
        "alert_id": (state.get("alert") or {}).get("id"),
        "verdict": triage.get("verdict"),
        "confidence": triage.get("confidence"),
        "classification": classification.get("predicted_class"),
        "classification_confidence": classification.get("confidence"),
        "flagged_indicators": enrichment.get("flagged_indicators"),
        "report_id": report.get("report_id"),
        "timeline_events": len(report.get("timeline") or []),
        "nodes": {t["node"]: t["status"] for t in state.get("timings", [])},
        "skipped": state.get("skipped") or [],
        "errors": state.get("errors") or [],
    }


# --------------------------------------------------------------------------- #
# Construction                                                                 #
# --------------------------------------------------------------------------- #


def build_registry(
    *,
    alert_store: Any = None,
    runner: Any = None,
    ti_client: Any = None,
    pipeline: Any = None,
    nodes: Any = None,
    conflict_store: Any = None,
    investigations: dict[str, Any] | None = None,
) -> ToolRegistry:
    """Register the tools whose backing capability is actually present."""
    registry = ToolRegistry()
    investigations = investigations if investigations is not None else {}

    if alert_store is not None:
        def list_alerts(severity: str | None = None, limit: int = 5) -> Any:
            limit = max(1, min(int(limit), MAX_ALERT_LIMIT))
            alerts = alert_store.recent(limit=limit, severity=severity)
            if not alerts:
                scope = f" with severity {severity}" if severity else ""
                return f"no alerts{scope} are stored"
            return [_alert_summary(a) for a in alerts]

        registry.register(Tool(
            name="list_alerts",
            description="List the most recent alerts, newest first",
            arguments={"severity": "optional: critical|high|medium|low", "limit": "optional int, default 5"},
            handler=list_alerts,
        ))

        def get_alert(alert_id: str) -> Any:
            record = alert_store.get(alert_id)
            if record is None:
                return f"no alert with id {alert_id} is stored"
            from src.models.alert import Alert

            alert = Alert.model_validate(record.payload)
            summary = _alert_summary(alert)
            summary["rule_id"] = alert.rule_id
            summary["mitre_tactics"] = alert.mitre_tactics
            summary["raw_log"] = (alert.raw_log or "")[:400]
            return summary

        registry.register(Tool(
            name="get_alert",
            description="Full detail for one alert by id",
            arguments={"alert_id": "required: the alert id"},
            handler=get_alert,
        ))

        def correlate_alert(alert_id: str, limit: int = 5) -> Any:
            record = alert_store.get(alert_id)
            if record is None:
                return f"no alert with id {alert_id} is stored"
            from src.models.alert import Alert

            alert = Alert.model_validate(record.payload)
            related = alert_store.find_related(
                source_ip=alert.source_ip,
                user=alert.user,
                host=alert.agent_name,
                exclude_alert_id=alert.id,
                limit=max(1, min(int(limit), MAX_ALERT_LIMIT)),
            )
            if not related:
                return f"no other stored alerts share an IP, user or host with {alert_id}"
            return [_alert_summary(a) for a in related]

        registry.register(Tool(
            name="correlate_alert",
            description="Find stored alerts sharing a source IP, user or host with this one",
            arguments={"alert_id": "required: the alert id", "limit": "optional int, default 5"},
            handler=correlate_alert,
        ))

    if runner is not None and alert_store is not None:
        def investigate_alert(alert_id: str) -> Any:
            record = alert_store.get(alert_id)
            if record is None:
                return f"no alert with id {alert_id} is stored; cannot investigate"
            from uuid import uuid4

            from src.models.alert import Alert

            alert = Alert.model_validate(record.payload)
            state = runner.run(alert, investigation_id=f"inv-{alert.id}-{uuid4().hex[:8]}")
            investigations[alert.id] = state
            if state.get("investigation_id"):
                investigations[state["investigation_id"]] = state
            return _investigation_summary(state)

        registry.register(Tool(
            name="investigate_alert",
            description="Run the full investigation pipeline on an alert and return its outcome",
            arguments={"alert_id": "required: the alert id"},
            handler=investigate_alert,
        ))

    def get_investigation(investigation_id: str | None = None, alert_id: str | None = None) -> Any:
        key = investigation_id or alert_id
        if key is None:
            if not investigations:
                return "no investigations have been run in this session"
            key = next(reversed(list(investigations)))
        state = investigations.get(key)
        if state is None:
            return f"no investigation found for {key}"
        return _investigation_summary(state)

    registry.register(Tool(
        name="get_investigation",
        description="Results of an investigation run in this session; omit arguments for the latest",
        arguments={"investigation_id": "optional", "alert_id": "optional"},
        handler=get_investigation,
    ))

    def get_report(alert_id: str | None = None, investigation_id: str | None = None) -> Any:
        key = investigation_id or alert_id
        if key is None and investigations:
            key = next(reversed(list(investigations)))
        state = investigations.get(key) if key else None
        if state is None:
            return "no investigation report is available; run an investigation first"
        report = state.get("report")
        if not report:
            return f"investigation {key} produced no report"
        return {
            "report_id": report.get("report_id"),
            "alert_id": report.get("alert_id"),
            "status": report.get("status"),
            "confidence": report.get("confidence"),
            "iocs": report.get("iocs"),
            "timeline": [
                {"phase": e.get("phase"), "description": e.get("description")}
                for e in (report.get("timeline") or [])[:10]
            ],
        }

    registry.register(Tool(
        name="get_report",
        description="The forensic report from an investigation; omit arguments for the latest",
        arguments={"alert_id": "optional", "investigation_id": "optional"},
        handler=get_report,
    ))

    if ti_client is not None:
        def lookup_ip(ip: str) -> Any:
            result = ti_client.enrich_ip(ip)
            payload = result.model_dump(mode="json") if hasattr(result, "model_dump") else dict(result)
            return {
                "indicator": payload.get("indicator"),
                "verdict": payload.get("verdict"),
                "score": payload.get("score"),
                "sources": [s.get("source") for s in (payload.get("sources") or [])],
                "cache_hit": payload.get("cache_hit"),
            }

        registry.register(Tool(
            name="lookup_ip",
            description="Threat-intelligence reputation for an IP address",
            arguments={"ip": "required: the IP address"},
            handler=lookup_ip,
        ))

        def lookup_ioc(value: str) -> Any:
            from src.orchestration.enrichment import is_public_ip

            if is_public_ip(value):
                return lookup_ip(value)
            if value.lower().startswith(("http://", "https://")):
                result = ti_client.enrich_url(value)
            else:
                result = ti_client.enrich_hash(value)
            payload = result.model_dump(mode="json") if hasattr(result, "model_dump") else dict(result)
            return {
                "indicator": payload.get("indicator"),
                "verdict": payload.get("verdict"),
                "score": payload.get("score"),
                "cache_hit": payload.get("cache_hit"),
            }

        registry.register(Tool(
            name="lookup_ioc",
            description="Threat-intelligence lookup for a URL or file hash",
            arguments={"value": "required: the URL or hash"},
            handler=lookup_ioc,
        ))

    def get_system_status() -> Any:
        status: dict[str, Any] = {}
        if alert_store is not None:
            status["alerts_stored"] = alert_store.count()
        if nodes is not None:
            status["detection"] = "ready" if getattr(nodes, "detection_agent", None) and nodes.detection_agent.available else "unavailable"
            status["triage_llm"] = "ready" if getattr(nodes, "analysis_agent", None) and nodes.analysis_agent.available else "unavailable"
            status["forensics"] = "ready" if getattr(nodes, "forensics_agent", None) and nodes.forensics_agent.available else "unavailable"
            status["threat_intel"] = "ready" if getattr(nodes, "enrichment_agent", None) and nodes.enrichment_agent.available else "disabled"
            status["reporting"] = "ready" if getattr(nodes, "reporting_agent", None) and nodes.reporting_agent.available else "unavailable"
        if pipeline is not None:
            pipeline_status = pipeline.status()
            status["ingestion"] = {
                "running": pipeline_status["running"],
                "alerts_read": pipeline_status["alerts_read"],
                "alerts_new": pipeline_status["alerts_new"],
                "duplicates": pipeline_status["duplicates"],
                "queue_depth": pipeline_status["queue_depth"],
                "investigated": pipeline_status["investigated"],
                "alerts_per_minute": pipeline_status["alerts_per_minute"],
            }
        status["investigations_this_session"] = len(
            {k for k, v in investigations.items() if str(k).startswith("inv-")}
        )
        return status or "no subsystems are wired into this session"

    registry.register(Tool(
        name="get_system_status",
        description="Health of Heimdall's subsystems, ingestion throughput and queue state",
        arguments={},
        handler=get_system_status,
    ))

    if nodes is not None:
        def get_model_status() -> Any:
            service = getattr(nodes, "detection_service", None)
            return {
                "lstm": "loaded" if getattr(service, "lstm_detector", None) else "not loaded",
                "cnn": "loaded" if getattr(service, "cnn_detector", None) else "not loaded",
                "lstm_explainer": "loaded" if getattr(service, "lstm_explainer", None) else "not loaded",
                "triage_model": getattr(getattr(nodes, "triager", None), "model", None),
            }

        registry.register(Tool(
            name="get_model_status",
            description="Which detection and reasoning models are loaded",
            arguments={},
            handler=get_model_status,
        ))

    if conflict_store is not None:
        def get_conflicts(alert_id: str | None = None) -> Any:
            if alert_id:
                records = conflict_store.list_for_alert(alert_id)
                if not records:
                    return f"no model/LLM conflicts recorded for {alert_id}"
                return [
                    {"id": r.id, "alert_id": r.alert_id, "reason": getattr(r, "reason", None)}
                    for r in records
                ]
            return {"total_conflicts": conflict_store.count()}

        registry.register(Tool(
            name="get_conflicts",
            description="Recorded disagreements between the ML models and the LLM verdict",
            arguments={"alert_id": "optional: restrict to one alert"},
            handler=get_conflicts,
        ))

    return registry
