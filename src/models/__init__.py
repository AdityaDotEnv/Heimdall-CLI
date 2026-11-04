"""Shared data models for the SOC agent.

Import everything from here, e.g.:

    from src.models import Alert, Severity, ForensicReport, ThreatClassification, LLMResponse
"""

from .alert import Alert, Severity
from .antares_result import AntaresResult, AntaresToolCall
from .campaign_correlation import CampaignCorrelation
from .disk_forensics import DiskForensicResult
from .conflict import (
    ConflictRecord,
    ConflictStatus,
    HallucinatedIOC,
    SecondaryValidation,
    SecondaryValidationVerdict,
)
from .forensic_report import PHASE_ORDER, AttackPhase, ForensicReport, IOC, InvestigationStatus, TimelineEvent
from .llm_response import LLMResponse, ReasoningStep, ToolCall
from .mitre import MappingBasis, MitreMapping
from .network_flow import NetworkFlow, Protocol
from .threat_classification import (
    ExplanationProvenance,
    ExplanationStatus,
    FeatureAttribution,
    ModelFamily,
    ThreatClassification,
)
from .approval import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    AuditRecord,
)
from .response_action import (
    ActionResult,
    ActionStatus,
    ActionType,
    RecommendedAction,
    RiskTier,
    ip_risk_tier,
)
from .threat_intel import IndicatorType, SourceResult, ThreatIntelResult, Verdict
from .trend_alert import (
    EntityVolume,
    TrendAlert,
    TrendSeverity,
    WatchlistEntry,
    WindowStats,
)
from .triage_result import ExtractedIOC, TriageResult, TriageVerdict

__all__ = [
    "ApprovalRequest",
    "ApprovalStatus",
    "AuditEvent",
    "AuditRecord",
    "ip_risk_tier",
    "RiskTier",
    "RecommendedAction",
    "ActionResult",
    "ActionStatus",
    "ActionType",
    "MappingBasis",
    "MitreMapping",
    "Alert",
    "Severity",
    "AntaresResult",
    "AntaresToolCall",
    "CampaignCorrelation",
    "DiskForensicResult",
    "ConflictRecord",
    "ConflictStatus",
    "HallucinatedIOC",
    "SecondaryValidation",
    "SecondaryValidationVerdict",
    "ExtractedIOC",
    "AttackPhase",
    "PHASE_ORDER",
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
    "ExplanationProvenance",
    "ExplanationStatus",
    "NetworkFlow",
    "Protocol",
    "IndicatorType",
    "SourceResult",
    "ThreatIntelResult",
    "EntityVolume",
    "TrendAlert",
    "TrendSeverity",
    "WatchlistEntry",
    "WindowStats",
    "TriageResult",
    "TriageVerdict",
    "Verdict",
]
