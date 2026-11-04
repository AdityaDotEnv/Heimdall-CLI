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
from typing import Any, Optional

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


class ContainmentStateStore:
    """The local record of what is currently contained.

    Split out from ``SimulatedBackend`` for issue #121: a backend that talks to
    a real system still needs this. Wazuh's active-response API is fire and
    forget -- it has no "is this host isolated?" query -- so idempotency has to
    be answered from state we keep ourselves, and the remote command is the
    side effect rather than the source of truth.
    """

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
        logger.info("containment state recorded: %s", key)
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
        logger.info("containment state cleared: %s", key)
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


class SimulatedBackend(ResponseBackend):
    """Records containment in a local database and touches nothing else.

    This is the default everywhere. Running a demo must not be able to change
    a firewall, and a test must not depend on one existing.
    """

    name = "simulated"

    def __init__(self, dsn: str = DEFAULT_DSN) -> None:
        self.state = ContainmentStateStore(dsn)
        #: Kept so existing callers that reached for ``backend.engine`` keep
        #: working after the state store was split out.
        self.engine = self.state.engine

    def apply(
        self,
        action: ActionType,
        target: str,
        *,
        investigation_id: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> bool:
        return self.state.apply(
            action, target, investigation_id=investigation_id, details=details
        )

    def revert(self, action: ActionType, target: str) -> bool:
        return self.state.revert(action, target)

    def is_contained(self, action: ActionType, target: str) -> bool:
        return self.state.is_contained(action, target)

    def active(self) -> list[dict]:
        return self.state.active()

    def clear(self) -> int:
        return self.state.clear()


# ── Wazuh active response (issue #121, TG#6) ────────────────────────────────


#: Containment verb -> the active-response command name to invoke, and the
#: command that undoes it. These are names as configured in the manager's
#: ``ossec.conf``; the ``!`` prefix tells the Wazuh API to run the command
#: directly rather than matching it against a rule.
#:
#: ``firewall-drop`` and ``disable-account`` ship with Wazuh.
#: ``heimdall-isolate`` does not: host isolation has no bundled script, so a
#: deployment that wants it must add one. An action with no configured command
#: is refused rather than silently mapped onto something that looks close.
DEFAULT_ACTIVE_RESPONSE_COMMANDS: dict[ActionType, str] = {
    ActionType.BLOCK_IP: "!firewall-drop0",
    ActionType.ISOLATE_HOST: "!heimdall-isolate0",
    ActionType.DISABLE_ACCOUNT: "!disable-account0",
}

#: How to undo each containment. Wazuh active response has no generic undo, so
#: a rollback is its own command. An action absent here cannot be rolled back
#: through this backend, and ``revert`` says so instead of dropping the local
#: state and claiming a rollback that never reached the host.
DEFAULT_ROLLBACK_COMMANDS: dict[ActionType, str] = {
    ActionType.BLOCK_IP: "!firewall-drop-delete0",
    ActionType.ISOLATE_HOST: "!heimdall-restore0",
    ActionType.DISABLE_ACCOUNT: "!enable-account0",
}


class WazuhActiveResponseBackend(ResponseBackend):
    """Carries out containment by asking the Wazuh manager to run a command.

    The manager addresses active response to an *agent*, while a containment
    target is whatever the alert named -- a hostname, an address, an account.
    So each verb needs to know which agent should act:

    * ``isolate_host`` -- the agent registered under that hostname. Resolved
      through the manager; an unknown hostname is refused.
    * ``block_ip`` -- ``enforcement_agent_id``, the agent on the firewall or
      gateway that holds the network's drop rules.
    * ``disable_account`` -- ``identity_agent_id``, the agent on the domain
      controller or directory server that owns the account.

    Those two are configuration, and an unconfigured one is a refusal rather
    than a guess. Running a firewall-drop on an arbitrary workstation because
    it was the only agent to hand is exactly the class of mistake the approval
    gate exists to prevent, and it should not be reachable by accident.

    **What a success here means.** ``PUT /active-response`` returns once the
    manager has *queued* the command. It does not report what the agent did, or
    whether the agent was even online. So a True from ``apply`` means "the
    manager accepted the command and we recorded the containment", not "the
    host is off the network". The honest claim is the weaker one, and
    ``ActionResult.details`` carries the manager's response so a reviewer can
    see exactly what was returned.
    """

    name = "wazuh-active-response"

    def __init__(
        self,
        client: Any,
        *,
        dsn: str = DEFAULT_DSN,
        enforcement_agent_id: Optional[str] = None,
        identity_agent_id: Optional[str] = None,
        commands: Optional[dict[ActionType, str]] = None,
        rollback_commands: Optional[dict[ActionType, str]] = None,
    ) -> None:
        self.client = client
        self.state = ContainmentStateStore(dsn)
        self.enforcement_agent_id = enforcement_agent_id
        self.identity_agent_id = identity_agent_id
        # `None` means "use the defaults"; an empty mapping means "no verb is
        # permitted". Collapsing those with `or` would hand a deployment that
        # tried to disable every command the full default set instead --
        # including host isolation, which is the worst possible direction for
        # that mistake to go.
        self.commands = (
            dict(DEFAULT_ACTIVE_RESPONSE_COMMANDS) if commands is None else dict(commands)
        )
        self.rollback_commands = (
            dict(DEFAULT_ROLLBACK_COMMANDS)
            if rollback_commands is None
            else dict(rollback_commands)
        )

    # -- agent routing ---------------------------------------------------

    def _agent_for(self, action: ActionType, target: str) -> str:
        if action in (ActionType.ISOLATE_HOST, ActionType.RESTORE_HOST):
            agent_id = self.client.resolve_agent_id(target)
            if not agent_id:
                raise BackendError(
                    f"no Wazuh agent is registered under hostname {target!r}, so there is "
                    "nothing to send an isolation command to"
                )
            return str(agent_id)

        if action in (ActionType.BLOCK_IP, ActionType.UNBLOCK_IP):
            if not self.enforcement_agent_id:
                raise BackendError(
                    "blocking an address needs enforcement_agent_id -- the agent on the "
                    "firewall or gateway that holds the drop rules. Refusing rather than "
                    "running a firewall command on an arbitrary agent."
                )
            return str(self.enforcement_agent_id)

        if action in (ActionType.DISABLE_ACCOUNT, ActionType.ENABLE_ACCOUNT):
            if not self.identity_agent_id:
                raise BackendError(
                    "disabling an account needs identity_agent_id -- the agent on the "
                    "directory server that owns the account. Refusing rather than guessing."
                )
            return str(self.identity_agent_id)

        raise BackendError(f"no agent routing is defined for {action.value}")

    def _command_for(self, action: ActionType, table: dict[ActionType, str], what: str) -> str:
        command = table.get(action)
        if not command:
            raise BackendError(
                f"no Wazuh active-response command is configured to {what} {action.value}; "
                "add one to the manager's ossec.conf and map it here"
            )
        return command

    # -- interface -------------------------------------------------------

    def apply(
        self,
        action: ActionType,
        target: str,
        *,
        investigation_id: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> bool:
        if self.state.is_contained(action, target):
            logger.debug("containment already in force, not re-sending: %s:%s", action.value, target)
            return False

        command = self._command_for(action, self.commands, "apply")
        agent_id = self._agent_for(action, target)

        response = self.client.send_active_response(
            agent_id=agent_id,
            command=command,
            arguments=[target],
            alert=self._alert_context(action, target, investigation_id),
        )

        # Recorded only after the manager accepted it. Recording first would
        # leave a containment in our state that was never sent, and the next
        # call would treat it as already in force.
        self.state.apply(
            action, target,
            investigation_id=investigation_id,
            details={
                **(details or {}),
                "backend": self.name,
                "agent_id": agent_id,
                "command": command,
                "manager_response": response,
            },
        )
        logger.info(
            "wazuh active response queued: command=%s agent=%s target=%s", command, agent_id, target
        )
        return True

    def revert(self, action: ActionType, target: str) -> bool:
        if not self.state.is_contained(action, target):
            logger.debug("nothing to revert: %s:%s", action.value, target)
            return False

        command = self._command_for(action, self.rollback_commands, "roll back")
        agent_id = self._agent_for(action, target)

        self.client.send_active_response(
            agent_id=agent_id,
            command=command,
            arguments=[target],
            alert=self._alert_context(action, target, None),
        )
        # Local state is dropped only once the manager has taken the rollback.
        # If the call raises, the containment stays on the books -- which is
        # correct, because as far as anyone knows it is still in force.
        self.state.revert(action, target)
        logger.info(
            "wazuh rollback queued: command=%s agent=%s target=%s", command, agent_id, target
        )
        return True

    def is_contained(self, action: ActionType, target: str) -> bool:
        return self.state.is_contained(action, target)

    def active(self) -> list[dict]:
        return self.state.active()

    @staticmethod
    def _alert_context(
        action: ActionType, target: str, investigation_id: Optional[str]
    ) -> dict[str, Any]:
        """The ``alert`` block Wazuh passes through to the AR script.

        Wazuh's bundled scripts read ``srcip`` from here, so a firewall-drop
        gets the address to drop from this block rather than from the command
        line. Including why it ran means the agent-side log says what the
        decision was, not just that something arrived.
        """
        return {
            "data": {"srcip": target},
            "rule": {
                "description": f"Heimdall containment: {action.value} {target}",
                "id": "heimdall",
            },
            **({"investigation_id": investigation_id} if investigation_id else {}),
        }
