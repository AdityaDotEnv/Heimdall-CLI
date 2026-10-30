"""Containment response layer (issue #116, TG#1).

    triage verdict -> recommend_actions() -> [RecommendedAction]
                                                  |
                              (approval gate, issue #117)
                                                  v
                           ResponseExecutor -> ResponseBackend -> ActionResult

The executor is the only supported entry point for running an action: it
enforces the allow-list and idempotency that the individual backends do not.
``SimulatedBackend`` is the default everywhere, so nothing here can touch a
real system unless a deployment explicitly configures a backend that does.
"""

from src.response.actions import ResponseExecutor, risk_tier_for
from src.response.approval import (
    ApprovalError,
    ApprovalGate,
    ApprovalStore,
    GateOutcome,
    summarise_pending,
)
from src.response.audit import AuditLog, AuditVerification
from src.response.allowlist import AssetAllowlist, ProtectionVerdict
from src.response.backend import (
    BackendError,
    ResponseBackend,
    SimulatedBackend,
)
from src.response.recommend import LOW_CONFIDENCE_THRESHOLD, recommend_actions

__all__ = [
    "ApprovalError",
    "ApprovalGate",
    "ApprovalStore",
    "AssetAllowlist",
    "AuditLog",
    "AuditVerification",
    "GateOutcome",
    "BackendError",
    "LOW_CONFIDENCE_THRESHOLD",
    "ProtectionVerdict",
    "ResponseBackend",
    "ResponseExecutor",
    "SimulatedBackend",
    "recommend_actions",
    "summarise_pending",
    "risk_tier_for",
]
