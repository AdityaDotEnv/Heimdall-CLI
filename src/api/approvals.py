"""Inbound approval decisions from an external system (issue #121, TG#6).

The approval gate (issue #117) assumes a human at a terminal. A SOC that runs a
SOAR wants the decision to arrive from wherever the analyst already works, so
this is the other half of the webhook: Heimdall publishes
``approval.requested``, something presents it, and the decision comes back here
against the ``request_id`` that event carried.

Mounted on the existing FastAPI service rather than given a server of its own,
so there is one process, one port and one place to configure TLS.

The authentication is a bearer token, compared in constant time, and the rules
around it are deliberately strict because this endpoint can isolate a host:

* **No token configured means no remote approvals.** An unset
  ``APPROVAL_API_TOKEN`` makes every request fail. The default posture of an
  unconfigured deployment is that this door is shut, not that it is open.
* **503 for unconfigured, 401 for wrong.** An operator debugging a deployment
  needs to tell "I forgot to set the token" from "the caller sent the wrong
  one", and neither answer tells an attacker anything they could not learn by
  trying.
* **The actor is recorded, and required.** Every decision lands in the
  hash-chained audit log naming who made it. A decision from an integration
  carries the integration's name and the operator it claims, because "approved
  by api" is not an answer to "who isolated that host".
"""

from __future__ import annotations

import hmac
import logging
from typing import Annotated, Any, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Path, status
from pydantic import BaseModel, Field

from src.config.settings import get_settings
from src.response.approval import ApprovalError, ApprovalGate, summarise_pending

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/approvals", tags=["approvals"])


# ── Schemas ─────────────────────────────────────────────────────────────────


class DecisionRequest(BaseModel):
    """A decision on one pending containment action."""

    decision: Literal["approve", "reject"] = Field(
        ..., description="Whether to run the action or refuse it."
    )
    actor: str = Field(
        ..., min_length=1, max_length=200,
        description=(
            "Who decided. Recorded verbatim in the audit log, so it should name a person "
            "or a named service account, not the integration."
        ),
    )
    reason: Optional[str] = Field(
        default=None, max_length=2000,
        description="Why. Optional for an approval, strongly advised for a rejection.",
    )


class DecisionResponse(BaseModel):
    request_id: str
    status: str
    executed: bool = Field(
        ...,
        description=(
            "Whether the containment action ran. An approval can be recorded and still "
            "not execute -- a protected asset refuses the action at the allow-list."
        ),
    )
    action: Optional[str] = None
    target: Optional[str] = None
    execution_status: Optional[str] = None
    decided_by: Optional[str] = None
    detail: str = ""


class PendingItem(BaseModel):
    request_id: str
    investigation_id: Optional[str] = None
    alert_id: Optional[str] = None
    action: Optional[str] = None
    target: Optional[str] = None
    risk_tier: Optional[str] = None
    rationale: Optional[str] = None
    approval_reasons: list[str] = Field(default_factory=list)
    created_at: Optional[str] = None
    expires_at: Optional[str] = None


class PendingResponse(BaseModel):
    count: int
    pending: list[PendingItem]
    summary: list[str] = Field(
        default_factory=list, description="One human-readable line per pending request."
    )


# ── Wiring ──────────────────────────────────────────────────────────────────

#: Replaced in tests and by an embedding application via
#: ``app.dependency_overrides[get_gate]``. A module-level singleton would make
#: every test share one SQLite file.
_gate: Optional[ApprovalGate] = None


def get_gate() -> ApprovalGate:
    """The approval gate these endpoints act through."""
    global _gate
    if _gate is None:
        from src.response.factory import build_response_executor

        _gate = ApprovalGate(executor=build_response_executor(get_settings()))
    return _gate


def set_gate(gate: Optional[ApprovalGate]) -> None:
    """Install a gate explicitly. Passing None restores the lazy default."""
    global _gate
    _gate = gate


def require_token(
    authorization: Annotated[Optional[str], Header()] = None,
) -> str:
    """Authenticate a bearer token against ``APPROVAL_API_TOKEN``.

    Returns the token so FastAPI treats this as a dependency with a value; the
    value is not used, the side effect of not raising is the point.
    """
    configured = (getattr(get_settings(), "approval_api_token", "") or "").strip()
    if not configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "remote approvals are not configured: APPROVAL_API_TOKEN is unset, so this "
                "endpoint accepts nothing"
            ),
        )

    scheme, _, presented = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not presented:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="expected an Authorization: Bearer <token> header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not hmac.compare_digest(presented.strip(), configured):
        logger.warning("rejected an approval decision with an invalid token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return presented


# ── Endpoints ───────────────────────────────────────────────────────────────


@router.get(
    "/pending",
    response_model=PendingResponse,
    summary="List containment actions awaiting a human decision",
    responses={
        401: {"description": "Missing or invalid bearer token"},
        503: {"description": "APPROVAL_API_TOKEN is not configured"},
    },
)
def pending(
    _: Annotated[str, Depends(require_token)],
    gate: Annotated[ApprovalGate, Depends(get_gate)],
) -> PendingResponse:
    # Expiring first means a caller never sees a request it cannot act on.
    # The gate fails closed on expiry, so this is also the path that makes
    # "nobody answered" a recorded outcome rather than a silent one.
    gate.expire_due()
    requests = gate.pending()
    return PendingResponse(
        count=len(requests),
        pending=[
            PendingItem(
                request_id=request.id,
                investigation_id=request.investigation_id,
                alert_id=request.alert_id,
                action=_value(request.action),
                target=request.target,
                risk_tier=_value(request.risk_tier),
                rationale=request.rationale,
                approval_reasons=list(request.approval_reasons or []),
                created_at=_iso(request.created_at),
                expires_at=_iso(request.expires_at),
            )
            for request in requests
        ],
        summary=summarise_pending(requests),
    )


@router.post(
    "/{request_id}/decision",
    response_model=DecisionResponse,
    summary="Approve or reject a pending containment action",
    responses={
        401: {"description": "Missing or invalid bearer token"},
        404: {"description": "No such approval request"},
        409: {"description": "The request was already decided or has expired"},
        503: {"description": "APPROVAL_API_TOKEN is not configured"},
    },
)
def decide(
    body: DecisionRequest,
    _: Annotated[str, Depends(require_token)],
    gate: Annotated[ApprovalGate, Depends(get_gate)],
    request_id: Annotated[str, Path(description="The id from the approval.requested event")],
) -> DecisionResponse:
    if gate.get(request_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"no such request: {request_id}")

    try:
        if body.decision == "approve":
            outcome = gate.approve(request_id, actor=body.actor, reason=body.reason)
        else:
            outcome = gate.reject(request_id, actor=body.actor, reason=body.reason)
    except ApprovalError as exc:
        # Already decided, or expired between the listing and the decision.
        # A conflict, not a server error: the caller's view was simply stale.
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    result = outcome.result
    logger.info(
        "approval decision via API: %s %s by %s", body.decision, request_id, body.actor
    )
    return DecisionResponse(
        request_id=outcome.request.id,
        status=_value(outcome.request.status) or "",
        executed=bool(outcome.executed),
        action=_value(outcome.request.action),
        target=outcome.request.target,
        execution_status=_value(getattr(result, "status", None)),
        decided_by=outcome.request.decided_by,
        detail=(
            getattr(result, "reason", None)
            or ("action executed" if outcome.executed else "no action was executed")
        ),
    )


def _value(value: Any) -> Optional[str]:
    if value is None:
        return None
    return str(getattr(value, "value", value))


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)
