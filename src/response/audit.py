"""Append-only, hash-chained decision log (issue #117, TG#2).

Every decision about a response action lands here: what was recommended,
whether policy allowed it or a human did, who that human was, what they said,
and what happened when it ran. The log is the answer to "why is that host off
the network", and it has to stay trustworthy when the person asking is a
reviewer rather than the operator.

**Append-only** is enforced in code: there is no update or delete path. A
change of mind is a new record, so the history keeps both.

**Tamper-evident** comes from chaining: each record's hash covers its own
content plus the previous record's hash, so editing or removing any entry
invalidates every hash after it. ``verify()`` recomputes the chain and names
the first record that does not match.

This does not make the log tamper-*proof* -- anyone with database access can
still edit a row. It makes the edit detectable, which is the honest claim and
the one the acceptance criteria ask for.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import JSON, Column, DateTime, Integer, String, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Session

from src.models.approval import AuditEvent, AuditRecord

logger = logging.getLogger(__name__)

DEFAULT_DSN = "sqlite:///audit.db"


class Base(DeclarativeBase):
    pass


class AuditRow(Base):
    __tablename__ = "decision_audit"

    sequence = Column(Integer, primary_key=True, autoincrement=False)
    event = Column(String, nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)

    investigation_id = Column(String, index=True)
    alert_id = Column(String, index=True)
    request_id = Column(String, index=True)

    action = Column(String, index=True)
    target = Column(String, index=True)
    risk_tier = Column(String)

    actor = Column(String, nullable=False, index=True)
    reason = Column(String)

    verdict = Column(String)
    confidence = Column(String)
    guard_status = Column(String)
    execution_status = Column(String)

    previous_hash = Column(String)
    record_hash = Column(String, nullable=False, unique=True)

    #: The record as hashed. Kept so verification does not depend on the
    #: column mapping staying identical forever -- the bytes that produced the
    #: digest are the bytes checked against it.
    content = Column(JSON, nullable=False)


class AuditVerification:
    """Result of checking the chain."""

    def __init__(self, ok: bool, checked: int, problems: list[str]) -> None:
        self.ok = ok
        self.checked = checked
        self.problems = problems

    def __bool__(self) -> bool:
        return self.ok

    def summary(self) -> str:
        if self.ok:
            return f"audit chain intact: {self.checked} record(s) verified"
        return f"audit chain BROKEN after {self.checked} record(s): " + "; ".join(self.problems[:3])


class AuditLog:
    """The decision history. Writes only ever append."""

    def __init__(self, dsn: str = DEFAULT_DSN) -> None:
        self.engine = create_engine(dsn, future=True)
        Base.metadata.create_all(self.engine)

    # -- writing --------------------------------------------------------

    def append(self, record: AuditRecord) -> AuditRecord:
        """Seal `record` onto the end of the chain and store it.

        The caller supplies content; sequence, previous_hash and record_hash
        are assigned here so a caller cannot choose its own position or forge
        a link.
        """
        with Session(self.engine) as session:
            tail = session.execute(
                select(AuditRow).order_by(AuditRow.sequence.desc()).limit(1)
            ).scalars().first()
            sequence = (tail.sequence + 1) if tail else 1
            previous_hash = tail.record_hash if tail else None

            sealed = record.sealed(previous_hash=previous_hash, sequence=sequence)

            session.add(
                AuditRow(
                    sequence=sealed.sequence,
                    event=sealed.event.value,
                    timestamp=sealed.timestamp,
                    investigation_id=sealed.investigation_id,
                    alert_id=sealed.alert_id,
                    request_id=sealed.request_id,
                    action=sealed.action.value if sealed.action else None,
                    target=sealed.target,
                    risk_tier=sealed.risk_tier.value if sealed.risk_tier else None,
                    actor=sealed.actor,
                    reason=sealed.reason,
                    verdict=sealed.verdict,
                    confidence=None if sealed.confidence is None else str(sealed.confidence),
                    guard_status=sealed.guard_status,
                    execution_status=sealed.execution_status,
                    previous_hash=sealed.previous_hash,
                    record_hash=sealed.record_hash,
                    content=sealed.content_for_hash(),
                )
            )
            session.commit()

        logger.info(
            "audit seq=%d event=%s actor=%s action=%s target=%s",
            sealed.sequence, sealed.event.value, sealed.actor,
            sealed.action.value if sealed.action else "-", sealed.target or "-",
        )
        return sealed

    # -- reading --------------------------------------------------------

    def count(self) -> int:
        with Session(self.engine) as session:
            return session.query(AuditRow).count()

    def all_records(self) -> list[AuditRecord]:
        with Session(self.engine) as session:
            rows = session.execute(
                select(AuditRow).order_by(AuditRow.sequence.asc())
            ).scalars().all()
            return [_to_record(row) for row in rows]

    def for_case(
        self,
        *,
        investigation_id: Optional[str] = None,
        alert_id: Optional[str] = None,
    ) -> list[AuditRecord]:
        """Every decision belonging to one investigation or alert."""
        if investigation_id is None and alert_id is None:
            return self.all_records()
        with Session(self.engine) as session:
            stmt = select(AuditRow)
            if investigation_id is not None:
                stmt = stmt.where(AuditRow.investigation_id == investigation_id)
            if alert_id is not None:
                stmt = stmt.where(AuditRow.alert_id == alert_id)
            rows = session.execute(stmt.order_by(AuditRow.sequence.asc())).scalars().all()
            return [_to_record(row) for row in rows]

    def has_approval(self, request_id: str) -> bool:
        """Whether an approval was recorded for `request_id`.

        This is the check that stands between a HIGH-risk action and
        execution, so it asks the stored history rather than any in-memory
        state the caller might have.
        """
        with Session(self.engine) as session:
            hit = session.execute(
                select(func.count())
                .select_from(AuditRow)
                .where(AuditRow.request_id == request_id)
                .where(AuditRow.event.in_((AuditEvent.APPROVED.value, AuditEvent.AUTO_APPROVED.value)))
            ).scalar_one()
            return bool(hit)

    # -- integrity ------------------------------------------------------

    def verify(self) -> AuditVerification:
        """Recompute the chain and report the first break, if any."""
        problems: list[str] = []
        checked = 0
        previous_hash: Optional[str] = None
        expected_sequence = 1

        with Session(self.engine) as session:
            rows = session.execute(
                select(AuditRow).order_by(AuditRow.sequence.asc())
            ).scalars().all()

        for row in rows:
            if row.sequence != expected_sequence:
                problems.append(
                    f"sequence gap: expected {expected_sequence}, found {row.sequence} "
                    f"(record removed or inserted)"
                )
                expected_sequence = row.sequence
            if row.previous_hash != previous_hash:
                problems.append(
                    f"record {row.sequence} does not link to the one before it"
                )
            recomputed = _hash_of(row.content)
            if recomputed != row.record_hash:
                problems.append(f"record {row.sequence} content does not match its hash")
            previous_hash = row.record_hash
            expected_sequence += 1
            checked += 1
            if problems:
                # The first break is the useful one; everything after it is
                # downstream noise.
                break

        return AuditVerification(ok=not problems, checked=checked, problems=problems)

    # -- export ---------------------------------------------------------

    def export(
        self,
        *,
        investigation_id: Optional[str] = None,
        alert_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """A reviewable report of every decision for a case."""
        records = self.for_case(investigation_id=investigation_id, alert_id=alert_id)
        verification = self.verify()
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scope": {"investigation_id": investigation_id, "alert_id": alert_id},
            "chain_verified": verification.ok,
            "chain_summary": verification.summary(),
            "decision_count": len(records),
            "decisions": [r.model_dump(mode="json") for r in records],
        }

    def render(
        self,
        *,
        investigation_id: Optional[str] = None,
        alert_id: Optional[str] = None,
    ) -> list[str]:
        """The same report as readable lines, for the REPL."""
        records = self.for_case(investigation_id=investigation_id, alert_id=alert_id)
        if not records:
            return ["no decisions recorded for this scope"]
        lines = []
        for r in records:
            when = r.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            what = f"{r.action.value} {r.target}" if r.action else "-"
            detail = f" ({r.reason})" if r.reason else ""
            outcome = f" -> {r.execution_status}" if r.execution_status else ""
            lines.append(f"  #{r.sequence:<4} {when}  {r.event.value:<18} {what:<34} by {r.actor}{outcome}{detail}")
        return lines


def _hash_of(content: dict[str, Any]) -> str:
    import hashlib
    import json

    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _to_record(row: AuditRow) -> AuditRecord:
    """Rebuild from the hashed content, so a read reflects what was sealed."""
    return AuditRecord.model_validate(dict(row.content, record_hash=row.record_hash))
