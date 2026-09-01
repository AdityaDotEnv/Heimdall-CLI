"""Shared data models for the SOC agent.

Import everything from here, e.g.:

    from src.models import Alert, Severity, ForensicReport, ThreatClassification, LLMResponse
"""

from .alert import Alert, Severity
from .antares_result import AntaresResult, AntaresToolCall
from .campaign_correlation import CampaignCorrelation
from .forensic_report import ForensicReport, IOC, InvestigationStatus, TimelineEvent
from .llm_response import LLMResponse, ReasoningStep, ToolCall
from .network_flow import NetworkFlow, Protocol
from .threat_classification import FeatureAttribution, ModelFamily, ThreatClassification
from .threat_intel import IndicatorType, SourceResult, ThreatIntelResult, Verdict

__all__ = [
    "Alert",
    "Severity",
    "AntaresResult",
    "AntaresToolCall",
    "CampaignCorrelation",
    "ForensicReport",
    "IOC",
    "InvestigationStatus",
    "TimelineEvent",
    "LLMResponse",
    "ReasoningStep",
    "ToolCall",
    "FeatureAttribution",
    "ModelFamily",
    "ThreatClassification",
    "NetworkFlow",
    "Protocol",
    "IndicatorType",
    "SourceResult",
    "ThreatIntelResult",
    "Verdict",
]
