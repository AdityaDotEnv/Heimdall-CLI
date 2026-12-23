"""The inbound approval endpoint (issue #121, TG#6).

This endpoint can isolate a host over HTTP, so the authentication tests are the
important ones. The acceptance criteria ask specifically for unauthorised
access to be tested; the cases below also cover the posture of an
*unconfigured* deployment, which is the state a real one spends its first day
in.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.approvals import get_gate, router, set_gate
from src.models.response_action import ActionType, RecommendedAction, RiskTier
from src.response.actions import ResponseExecutor
from src.response.approval import ApprovalGate, ApprovalStore
from src.response.audit import AuditLog
from src.response.backend import SimulatedBackend

TOKEN = "test-approval-token"


class FakeSettings:
    def __init__(self, token: str = TOKEN) -> None:
        self.approval_api_token = token


@pytest.fixture
def gate(tmp_path) -> ApprovalGate:
    return ApprovalGate(
        executor=ResponseExecutor(
            backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 'state.db'}")
        ),
        store=ApprovalStore(f"sqlite:///{tmp_path / 'approvals.db'}"),
        audit=AuditLog(f"sqlite:///{tmp_path / 'audit.db'}"),
    )


@pytest.fixture
def client(gate, monkeypatch) -> TestClient:
    """A minimal app with just this router.

    Mounted standalone rather than importing the inference service, which
    would pull torch and tensorflow in for an authentication test.
    """
    monkeypatch.setattr("src.api.approvals.get_settings", lambda: FakeSettings())
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_gate] = lambda: gate
    return TestClient(app)


def pending_request(gate: ApprovalGate, *, target: str = "web-01"):
    """Queue one action that needs a human, and return its id."""
    outcome = gate.submit(
        RecommendedAction(
            action=ActionType.ISOLATE_HOST,
            target=target,
            risk_tier=RiskTier.HIGH,
            rationale="lateral movement observed",
            requires_approval=True,
            approval_reasons=["high risk tier"],
        ),
        investigation_id="INV-1",
        alert_id="alert-1",
    )
    assert outcome.awaiting_approval
    return outcome.request.id


AUTH = {"Authorization": f"Bearer {TOKEN}"}


# ── Authentication ──────────────────────────────────────────────────────────


def test_a_decision_without_a_token_is_rejected(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision", json={"decision": "approve", "actor": "mallory"}
    )
    assert response.status_code == 401
    assert gate.get(request_id).status.value == "pending", "the action must not have run"


def test_a_decision_with_the_wrong_token_is_rejected(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "approve", "actor": "mallory"},
        headers={"Authorization": "Bearer not-the-token"},
    )
    assert response.status_code == 401
    assert gate.get(request_id).status.value == "pending"


def test_a_non_bearer_scheme_is_rejected(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "approve", "actor": "mallory"},
        headers={"Authorization": f"Basic {TOKEN}"},
    )
    assert response.status_code == 401


def test_listing_pending_also_requires_a_token(client):
    assert client.get("/approvals/pending").status_code == 401


def test_a_401_advertises_the_scheme(client):
    assert client.get("/approvals/pending").headers.get("WWW-Authenticate") == "Bearer"


def test_an_unconfigured_deployment_accepts_nothing(gate, monkeypatch):
    """No token set must mean the door is shut, not that it is open."""
    monkeypatch.setattr("src.api.approvals.get_settings", lambda: FakeSettings(token=""))
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_gate] = lambda: gate
    unconfigured = TestClient(app)

    request_id = pending_request(gate)
    for headers in ({}, AUTH, {"Authorization": "Bearer "}):
        response = unconfigured.post(
            f"/approvals/{request_id}/decision",
            json={"decision": "approve", "actor": "anyone"},
            headers=headers,
        )
        assert response.status_code == 503
        assert "APPROVAL_API_TOKEN" in response.json()["detail"]
    assert gate.get(request_id).status.value == "pending"


def test_a_whitespace_only_token_is_treated_as_unconfigured(gate, monkeypatch):
    monkeypatch.setattr("src.api.approvals.get_settings", lambda: FakeSettings(token="   "))
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_gate] = lambda: gate
    assert TestClient(app).get("/approvals/pending").status_code == 503


def test_default_approval_api_gate_uses_configured_response_backend(monkeypatch):
    from src.api import approvals
    from src.response import factory
    from src.response.actions import ResponseExecutor

    class ConfiguredBackend:
        name = "configured-test-backend"

    executor = ResponseExecutor(backend=ConfiguredBackend())
    monkeypatch.setattr(factory, "build_response_executor", lambda settings: executor)

    set_gate(None)
    settings = FakeSettings()
    monkeypatch.setattr(approvals, "get_settings", lambda: settings)

    try:
        assert get_gate().executor is executor
    finally:
        set_gate(None)


# ── Deciding ────────────────────────────────────────────────────────────────


def test_an_approval_executes_the_action(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "approve", "actor": "akshay", "reason": "confirmed by host owner"},
        headers=AUTH,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "approved"
    assert body["executed"] is True
    assert body["action"] == "isolate_host"
    assert body["decided_by"] == "akshay"
    assert gate.executor.backend.is_contained(ActionType.ISOLATE_HOST, "web-01")


def test_a_rejection_executes_nothing(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "reject", "actor": "akshay", "reason": "expected maintenance"},
        headers=AUTH,
    )
    assert response.status_code == 200
    assert response.json()["status"] == "rejected"
    assert response.json()["executed"] is False
    assert not gate.executor.backend.is_contained(ActionType.ISOLATE_HOST, "web-01")


def test_the_decider_is_recorded_in_the_audit_log(client, gate):
    """"Approved by api" is not an answer to "who isolated that host"."""
    request_id = pending_request(gate)
    client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "approve", "actor": "akshay", "reason": "confirmed"},
        headers=AUTH,
    )
    approvals = [
        record for record in gate.audit.all_records()
        if record.event.value == "approved"
    ]
    assert [record.actor for record in approvals] == ["akshay"]
    assert gate.audit.verify().ok


def test_an_unknown_request_is_a_404(client):
    response = client.post(
        "/approvals/apr-doesnotexist/decision",
        json={"decision": "approve", "actor": "akshay"},
        headers=AUTH,
    )
    assert response.status_code == 404


def test_deciding_twice_is_a_conflict(client, gate):
    """A stale SOAR view must not be able to re-run a decided action."""
    request_id = pending_request(gate)
    first = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "approve", "actor": "akshay"},
        headers=AUTH,
    )
    assert first.status_code == 200
    second = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "reject", "actor": "someone-else"},
        headers=AUTH,
    )
    assert second.status_code == 409


def test_an_actor_is_required(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision", json={"decision": "approve"}, headers=AUTH
    )
    assert response.status_code == 422


def test_an_unknown_decision_verb_is_rejected(client, gate):
    request_id = pending_request(gate)
    response = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "maybe", "actor": "akshay"},
        headers=AUTH,
    )
    assert response.status_code == 422


# ── Listing ─────────────────────────────────────────────────────────────────


def test_pending_lists_what_is_waiting(client, gate):
    request_id = pending_request(gate)
    body = client.get("/approvals/pending", headers=AUTH).json()
    assert body["count"] == 1
    item = body["pending"][0]
    assert item["request_id"] == request_id
    assert item["action"] == "isolate_host"
    assert item["risk_tier"] == "high"
    assert item["approval_reasons"] == ["high risk tier"]
    assert body["summary"]


def test_pending_is_empty_once_decided(client, gate):
    request_id = pending_request(gate)
    client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "reject", "actor": "akshay"},
        headers=AUTH,
    )
    assert client.get("/approvals/pending", headers=AUTH).json()["count"] == 0


def test_expired_requests_do_not_appear_as_pending(client, gate):
    """A caller should never be offered a request it cannot act on.

    The deadline is pushed into the past rather than waiting one out: a
    timeout_seconds of 0 disables expiry entirely rather than expiring
    immediately, so a short timeout would not produce this state.
    """
    request_id = pending_request(gate)
    request = gate.get(request_id)
    request.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    gate.store.save(request)

    body = client.get("/approvals/pending", headers=AUTH).json()
    assert body["count"] == 0
    assert gate.get(request_id).status.value == "expired"


def test_deciding_an_expired_request_is_a_conflict(client, gate):
    """Fail closed: a decision that arrives too late must not run the action."""
    request_id = pending_request(gate)
    request = gate.get(request_id)
    request.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    gate.store.save(request)

    response = client.post(
        f"/approvals/{request_id}/decision",
        json={"decision": "approve", "actor": "akshay"},
        headers=AUTH,
    )
    assert response.status_code == 200
    assert response.json()["status"] == "expired"
    assert response.json()["executed"] is False
    assert not gate.executor.backend.is_contained(ActionType.ISOLATE_HOST, "web-01")


# ── Mounting ────────────────────────────────────────────────────────────────


def test_the_router_is_mounted_on_the_service():
    """The issue asks for this on the existing FastAPI service, not a new one."""
    pytest.importorskip("torch")
    pytest.importorskip("tensorflow")
    from src.api.inference_service import app as service

    # Read from the OpenAPI schema rather than walking app.routes: FastAPI
    # wraps an included router in an opaque object, and the schema is both
    # stable across versions and the thing a SOAR integrator actually reads.
    paths = service.openapi()["paths"]
    assert "/approvals/{request_id}/decision" in paths
    assert "/approvals/pending" in paths
    assert "approvals" in paths["/approvals/pending"]["get"]["tags"]
