"""The human-in-the-loop gate (issue #117, TG#2).

Nothing executes a containment action except through ``ApprovalGate``. The
gate decides one of three things for each recommendation:

* **auto-approve and run** -- LOW tier, confident verdict, guard clean;
* **ask a human** -- HIGH tier, or any recommendation policy flagged;
* **refuse** -- the decision was rejected, or nobody answered in time.

The central guarantee is that a HIGH-risk action cannot run without an
approval recorded in the audit log. ``execute`` re-checks that against the
*log*, not against the request object it was handed, so a caller holding a
mutated request cannot talk its way past the gate. An attempt to do so is
itself recorded, as a ``BLOCKED`` event: a bypass attempt is exactly the thing
a reviewer needs to see, so it is never silently dropped.

Expiry fails closed. A request nobody answers becomes ``EXPIRED`` and the
action does not run, because silence from an unattended console is not
consent to take a host off the network.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from sqlalchemy import JSON, Column, DateTime, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Session

from src.models.approval import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    AuditRecord,
)
from src.models.response_action import (
    ActionResult,
    ActionStatus,
    ActionType,
    RecommendedAction,
    RiskTier,
)
from src.response.actions import ResponseExecutor
from src.response.audit import AuditLog

logger = logging.getLogger(__name__)

DEFAULT_DSN = "sqlite:///approvals.db"


class Base(DeclarativeBase):
    pass


class ApprovalRow(Base):
    __tablename__ = "approval_requests"

    id = Column(String, primary_key=True)
    investigation_id = Column(String, index=True)
    alert_id = Column(String, index=True)
    status = Column(String, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, index=True)
    payload = Column(JSON, nullable=False)


class ApprovalStore:
    """Persistence for pending and decided requests.

    Unlike the audit log, this *is* mutable: a request moves from pending to
    decided. The immutable record of that transition lives in the audit log.
    """

    def __init__(self, dsn: str = DEFAULT_DSN) -> None:
        self.engine = create_engine(dsn, future=True)
        Base.metadata.create_all(self.engine)

    def save(self, request: ApprovalRequest) -> None:
        with Session(self.engine) as session:
            row = session.get(ApprovalRow, request.id)
            payload = request.model_dump(mode="json")
            if row is None:
                session.add(
                    ApprovalRow(
                        id=request.id,
                        investigation_id=request.investigation_id,
                        alert_id=request.alert_id,
                        status=request.status.value,
                        created_at=request.created_at,
                        payload=payload,
                    )
                )
            else:
                row.status = request.status.value
                row.payload = payload
            session.commit()

    def get(self, request_id: str) -> Optional[ApprovalRequest]:
        with Session(self.engine) as session:
            row = session.get(ApprovalRow, request_id)
            return ApprovalRequest.model_validate(row.payload) if row else None

    def pending(self) -> list[ApprovalRequest]:
        with Session(self.engine) as session:
            rows = session.execute(
                select(ApprovalRow)
                .where(ApprovalRow.status == ApprovalStatus.PENDING.value)
                .order_by(ApprovalRow.created_at.asc())
            ).scalars().all()
            return [ApprovalRequest.model_validate(r.payload) for r in rows]

    def all_requests(self) -> list[ApprovalRequest]:
        with Session(self.engine) as session:
            rows = session.execute(
                select(ApprovalRow).order_by(ApprovalRow.created_at.asc())
            ).scalars().all()
            return [ApprovalRequest.model_validate(r.payload) for r in rows]


class GateOutcome:
    """What the gate did with one recommendation."""

    def __init__(
        self,
        request: ApprovalRequest,
        result: Optional[ActionResult] = None,
    ) -> None:
        self.request = request
        self.result = result

    @property
    def executed(self) -> bool:
        return self.result is not None and self.result.executed

    @property
    def awaiting_approval(self) -> bool:
        return self.request.status is ApprovalStatus.PENDING


class ApprovalGate:
    """Decides whether a recommended action runs, and records every decision."""

    def __init__(
        self,
        executor: Optional[ResponseExecutor] = None,
        store: Optional[ApprovalStore] = None,
        audit: Optional[AuditLog] = None,
        *,
        timeout_seconds: int = DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        on_approval_requested: Optional[Callable[[ApprovalRequest], None]] = None,
    ) -> None:
        self.executor = executor or ResponseExecutor()
        self.store = store or ApprovalStore()
        self.audit = audit or AuditLog()
        self.timeout_seconds = timeout_seconds
        self.on_approval_requested = on_approval_requested

    # -- intake ---------------------------------------------------------

    def submit(
        self,
        recommendation: RecommendedAction,
        *,
        investigation_id: Optional[str] = None,
        alert_id: Optional[str] = None,
        verdict: Optional[str] = None,
        confidence: Optional[float] = None,
        guard_status: Optional[str] = None,
        alert_summary: Optional[str] = None,
    ) -> GateOutcome:
        """Route one recommendation: run it now, or queue it for a human."""
        request = ApprovalRequest(
            id=f"apr-{uuid.uuid4().hex[:10]}",
            investigation_id=investigation_id,
            alert_id=alert_id,
            action=recommendation.action,
            target=recommendation.target,
            risk_tier=recommendation.risk_tier,
            rationale=recommendation.rationale,
            mitre_refs=list(recommendation.mitre_refs),
            approval_reasons=list(recommendation.approval_reasons),
            verdict=verdict,
            confidence=confidence,
            guard_status=guard_status,
            alert_summary=alert_summary,
        )
        request.expires_at = ApprovalRequest.expiry_from(request.created_at, self.timeout_seconds)

        self._record(AuditEvent.RECOMMENDED, request, actor="auto", reason=recommendation.rationale)

        if recommendation.requires_approval:
            request.status = ApprovalStatus.PENDING
            self.store.save(request)
            self._record(
                AuditEvent.APPROVAL_REQUESTED, request, actor="auto",
                reason="; ".join(recommendation.approval_reasons) or f"{request.risk_tier.value} risk tier",
            )
            if self.on_approval_requested is not None:
                try:
                    self.on_approval_requested(request)
                except Exception as exc:  # noqa: BLE001 - notifications cannot block the gate
                    logger.warning(
                        "approval-request notification failed for %s: %s: %s",
                        request.id,
                        type(exc).__name__,
                        exc,
                    )
            logger.info("approval required for %s %s (%s)", request.action.value, request.target, request.id)
            return GateOutcome(request)

        # Policy allows it. The auto-approval is still an audit record, so
        # "nobody approved this" is never a gap in the history.
        request.status = ApprovalStatus.AUTO_APPROVED
        request.decided_by = "auto"
        request.decided_at = datetime.now(timezone.utc)
        request.decision_reason = "low risk tier, confident verdict, guard clean"
        self.store.save(request)
        self._record(AuditEvent.AUTO_APPROVED, request, actor="auto", reason=request.decision_reason)

        return GateOutcome(request, self.execute(request.id, actor="auto"))

    # -- human decisions ------------------------------------------------

    def approve(self, request_id: str, *, actor: str, reason: Optional[str] = None) -> GateOutcome:
        """Approve and immediately execute."""
        request = self._require(request_id)
        if request.is_expired():
            return self._expire(request)
        if request.status.is_final:
            raise ApprovalError(f"{request_id} is already {request.status.value}")

        request.status = ApprovalStatus.APPROVED
        request.decided_by = actor
        request.decided_at = datetime.now(timezone.utc)
        request.decision_reason = reason
        self.store.save(request)
        self._record(AuditEvent.APPROVED, request, actor=actor, reason=reason)

        return GateOutcome(request, self.execute(request_id, actor=actor))

    def reject(self, request_id: str, *, actor: str, reason: Optional[str] = None) -> GateOutcome:
        """Refuse the action. Nothing is executed."""
        request = self._require(request_id)
        if request.status.is_final:
            raise ApprovalError(f"{request_id} is already {request.status.value}")

        request.status = ApprovalStatus.REJECTED
        request.decided_by = actor
        request.decided_at = datetime.now(timezone.utc)
        request.decision_reason = reason
        self.store.save(request)
        self._record(AuditEvent.REJECTED, request, actor=actor, reason=reason)
        logger.info("rejected %s by %s: %s", request_id, actor, reason or "no reason given")
        return GateOutcome(request)

    def expire_due(self, now: Optional[datetime] = None) -> list[ApprovalRequest]:
        """Expire every pending request past its deadline. Fails closed."""
        expired = []
        for request in self.store.pending():
            if request.is_expired(now):
                self._expire(request)
                expired.append(request)
        return expired

    # -- execution ------------------------------------------------------

    def execute(self, request_id: str, *, actor: str = "auto") -> ActionResult:
        """Run the action behind `request_id`, if it is permitted to run.

        The permission check reads the audit log rather than the request
        object, so a caller holding a request it mutated in memory cannot use
        it to get past the gate.
        """
        request = self._require(request_id)

        if not self.audit.has_approval(request_id):
            # Recorded, not merely refused: an execution attempt with no
            # approval behind it is the single most important thing for a
            # reviewer to be able to see.
            self._record(
                AuditEvent.BLOCKED, request, actor=actor,
                reason="execution attempted without a recorded approval",
            )
            logger.error(
                "BLOCKED execution of %s %s: no approval recorded for %s",
                request.action.value, request.target, request_id,
            )
            return ActionResult(
                action=request.action,
                target=request.target,
                status=ActionStatus.REFUSED,
                risk_tier=request.risk_tier,
                reversible=False,
                reason="no recorded approval for this action",
                actor=actor,
                investigation_id=request.investigation_id,
            )

        result = self._run(request, actor=actor)
        self._record(
            AuditEvent.EXECUTED, request, actor=actor,
            reason=result.reason, execution_status=result.status.value,
        )
        return result

    def rollback(self, request_id: str, *, actor: str) -> ActionResult:
        """Undo an executed action and record it."""
        request = self._require(request_id)
        result = self.executor.rollback(
            ActionResult(
                action=request.action,
                target=request.target,
                status=ActionStatus.SUCCEEDED,
                risk_tier=request.risk_tier,
                rollback_ref=f"{request.action.value}:{request.target}",
            ),
            investigation_id=request.investigation_id,
            actor=actor,
        )
        self._record(
            AuditEvent.ROLLED_BACK, request, actor=actor,
            execution_status=result.status.value,
        )
        return result

    # -- queries --------------------------------------------------------

    def pending(self) -> list[ApprovalRequest]:
        """Pending requests, with anything past its deadline expired first."""
        self.expire_due()
        return self.store.pending()

    def get(self, request_id: str) -> Optional[ApprovalRequest]:
        return self.store.get(request_id)

    def resolve(self, prefix: str) -> Optional[ApprovalRequest]:
        """Find a request by id or unambiguous prefix, for typing at a prompt."""
        exact = self.store.get(prefix)
        if exact is not None:
            return exact
        matches = [r for r in self.store.all_requests() if r.id.startswith(prefix)]
        return matches[0] if len(matches) == 1 else None

    # -- internals ------------------------------------------------------

    def _run(self, request: ApprovalRequest, *, actor: str) -> ActionResult:
        verb = {
            ActionType.BLOCK_IP: self.executor.block_ip,
            ActionType.ISOLATE_HOST: self.executor.isolate_host,
            ActionType.DISABLE_ACCOUNT: self.executor.disable_account,
            ActionType.UNBLOCK_IP: self.executor.unblock_ip,
            ActionType.RESTORE_HOST: self.executor.restore_host,
            ActionType.ENABLE_ACCOUNT: self.executor.enable_account,
        }[request.action]
        return verb(request.target, investigation_id=request.investigation_id, actor=actor)

    def _expire(self, request: ApprovalRequest) -> GateOutcome:
        request.status = ApprovalStatus.EXPIRED
        request.decided_by = "timeout"
        request.decided_at = datetime.now(timezone.utc)
        request.decision_reason = (
            f"no decision within {self.timeout_seconds}s; not acting and escalating"
        )
        self.store.save(request)
        self._record(AuditEvent.EXPIRED, request, actor="timeout", reason=request.decision_reason)
        logger.warning(
            "approval %s expired without a decision; action NOT taken", request.id
        )
        return GateOutcome(request)

    def _require(self, request_id: str) -> ApprovalRequest:
        request = self.store.get(request_id)
        if request is None:
            raise ApprovalError(f"no approval request with id {request_id}")
        return request

    def _record(
        self,
        event: AuditEvent,
        request: ApprovalRequest,
        *,
        actor: str,
        reason: Optional[str] = None,
        execution_status: Optional[str] = None,
    ) -> AuditRecord:
        return self.audit.append(
            AuditRecord(
                sequence=0,  # assigned by the log
                event=event,
                investigation_id=request.investigation_id,
                alert_id=request.alert_id,
                request_id=request.id,
                action=request.action,
                target=request.target,
                risk_tier=request.risk_tier,
                actor=actor,
                reason=reason,
                verdict=request.verdict,
                confidence=request.confidence,
                guard_status=request.guard_status,
                execution_status=execution_status,
            )
        )


class ApprovalError(RuntimeError):
    """The requested approval operation is not valid."""


def summarise_pending(requests: list[ApprovalRequest]) -> list[str]:
    """Readable lines for the REPL's `pending` command."""
    if not requests:
        return ["no actions are waiting for approval"]
    lines: list[str] = []
    for r in requests:
        remaining = r.seconds_remaining()
        clock = f"{int(remaining // 60)}m{int(remaining % 60):02d}s left" if remaining is not None else "no timeout"
        lines.append(f"  {r.id}  [{r.risk_tier.value.upper()}]  {r.action.value} {r.target}  ({clock})")
        lines.append(f"      why     : {r.rationale}")
        lines.append(f"      impact  : {r.blast_radius}")
        if r.verdict:
            confidence = f" @ {r.confidence:.0%}" if r.confidence is not None else ""
            lines.append(f"      verdict : {r.verdict}{confidence}")
        if r.guard_status:
            lines.append(f"      guard   : {r.guard_status}")
        if r.mitre_refs:
            lines.append(f"      ATT&CK  : {', '.join(r.mitre_refs)}")
        if r.approval_reasons:
            lines.append(f"      flagged : {'; '.join(r.approval_reasons)}")
    return lines
