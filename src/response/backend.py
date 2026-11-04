"""Where containment state actually lives (issue #116, TG#1).

``ResponseBackend`` is the seam between deciding to contain something and
touching a real system. The default implementation writes to a local database
and nothing else, so a demo, a test and a CI run can exercise the whole
response path -- including rollback -- without a firewall, a domain controller
or a Wazuh manager being present, and without any possibility of acting on a
real host by accident.

Issue #121 (TG#6) adds ``WazuhActiveResponseBackend`` against this same
interface. Keeping the interface here, in the issue that introduces actions,
means the real backend is a drop-in rather than a refactor.

Persistence matches ``ConflictStore``: SQLAlchemy over the same DSN the rest
of the app uses, so SQLite works with zero configuration and Postgres works by
changing one setting.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Column, DateTime, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Session

from src.models.response_action import ActionType

logger = logging.getLogger(__name__)

DEFAULT_DSN = "sqlite:///response_state.db"


class Base(DeclarativeBase):
    pass


class ContainmentRecord(Base):
    """One target currently held in a contained state.

    A row exists only while the containment is in force; a rollback deletes
    it. That makes "is this host isolated?" a primary-key lookup, which is
    what idempotency needs on every call.
    """

    __tablename__ = "containment_state"

    #: "<action>:<target>", e.g. "isolate_host:web-01". Composite identity as
    #: one key so the uniqueness constraint does the idempotency check.
    id = Column(String, primary_key=True)
    action = Column(String, nullable=False, index=True)
    target = Column(String, nullable=False, index=True)
    applied_at = Column(DateTime(timezone=True), nullable=False)
    investigation_id = Column(String, nullable=True, index=True)
    details = Column(JSON, nullable=False, default=dict)


class BackendError(RuntimeError):
    """The backend could not carry out the request."""


class ResponseBackend(ABC):
    """Applies and reverses containment against some environment.

    Implementations are expected to be idempotent: ``apply`` on an already
    contained target returns False rather than raising, and ``revert`` on a
    target that is not contained does the same. The action layer turns that
    into an ``ActionStatus.NOOP`` so the audit trail stays honest about which
    decision actually changed something.
    """

    #: Short identifier recorded on every ActionResult.
    name: str = "abstract"

    @abstractmethod
    def apply(
        self,
        action: ActionType,
        target: str,
        *,
        investigation_id: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> bool:
        """Contain `target`. Returns True if state changed, False if already applied."""

    @abstractmethod
    def revert(self, action: ActionType, target: str) -> bool:
        """Release `target`. Returns True if state changed, False if not contained.

        `action` is the *original* containment verb, not the rollback verb:
        the caller asks to undo ``isolate_host``, not to perform
        ``restore_host``, so the backend does not have to know the pairing.
        """

    @abstractmethod
    def is_contained(self, action: ActionType, target: str) -> bool:
        """Whether `target` is currently held by `action`."""

    @abstractmethod
    def active(self) -> list[dict]:
        """Everything currently contained, for `status` and the demo."""


class SimulatedBackend(ResponseBackend):
    """Records containment in a local database and touches nothing else.

    This is the default everywhere. Running a demo must not be able to change
    a firewall, and a test must not depend on one existing.
    """

    name = "simulated"

    def __init__(self, dsn: str = DEFAULT_DSN) -> None:
        self.engine = create_engine(dsn, future=True)
        Base.metadata.create_all(self.engine)

    @staticmethod
    def _key(action: ActionType, target: str) -> str:
        return f"{action.value}:{target}"

    def apply(
        self,
        action: ActionType,
        target: str,
        *,
        investigation_id: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> bool:
        key = self._key(action, target)
        with Session(self.engine) as session:
            if session.get(ContainmentRecord, key) is not None:
                logger.debug("containment already in force: %s", key)
                return False
            session.add(
                ContainmentRecord(
                    id=key,
                    action=action.value,
                    target=target,
                    applied_at=datetime.now(timezone.utc),
                    investigation_id=investigation_id,
                    details=details or {},
                )
            )
            session.commit()
        logger.info("simulated containment applied: %s", key)
        return True

    def revert(self, action: ActionType, target: str) -> bool:
        key = self._key(action, target)
        with Session(self.engine) as session:
            row = session.get(ContainmentRecord, key)
            if row is None:
                logger.debug("nothing to revert: %s", key)
                return False
            session.delete(row)
            session.commit()
        logger.info("simulated containment reverted: %s", key)
        return True

    def is_contained(self, action: ActionType, target: str) -> bool:
        with Session(self.engine) as session:
            return session.get(ContainmentRecord, self._key(action, target)) is not None

    def active(self) -> list[dict]:
        with Session(self.engine) as session:
            rows = session.execute(
                select(ContainmentRecord).order_by(ContainmentRecord.applied_at.asc())
            ).scalars().all()
            return [
                {
                    "action": r.action,
                    "target": r.target,
                    "applied_at": r.applied_at.isoformat() if r.applied_at else None,
                    "investigation_id": r.investigation_id,
                }
                for r in rows
            ]

    def clear(self) -> int:
        """Drop all containment state. For demo resets and test teardown."""
        with Session(self.engine) as session:
            removed = session.query(ContainmentRecord).delete()
            session.commit()
        return int(removed)
