from __future__ import annotations

import time
from pathlib import Path

import pytest

from enterprise_ai_security.adapters.spire import workload_id
from enterprise_ai_security.audit import AuditLog
from enterprise_ai_security.circuit_breaker import CircuitBreaker
from enterprise_ai_security.cli import main
from enterprise_ai_security.exceptions import (
    GuardrailError,
    KillSwitchError,
    TenantIsolationError,
    UnauthenticatedError,
)
from enterprise_ai_security.guardrails import inspect_output
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.rag import Document

ROOT = Path(__file__).resolve().parents[1]
SECRET = "enterprise-ai-security-test-secret-key"


def test_token_expiry_and_revocation(issuer: TokenIssuer) -> None:
    token = issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["records:read"],
        max_amount_cents=1000,
        spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
        run_id="run-exp",
        ttl_seconds=1,
    )
    issuer.verify(token)
    time.sleep(1.1)
    with pytest.raises(UnauthenticatedError):
        issuer.verify(token)

    live = issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["records:read"],
        max_amount_cents=1000,
        spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
        run_id="run-rev",
    )
    issuer.revoke(live)
    with pytest.raises(UnauthenticatedError):
        issuer.verify(live)


def test_parent_revocation_cascades(plane, agent_token, issuer) -> None:
    child = plane.delegate_session(
        agent_token,
        child_agent_id="agent-child",
        child_spiffe_id="spiffe://example.local/ns/agents/sa/agent-child",
        scopes=["records:read"],
        max_amount_cents=1000,
    )
    issuer.verify(child)
    issuer.revoke(agent_token)
    with pytest.raises(UnauthenticatedError):
        issuer.verify(child)


def test_audit_chain_detects_tamper() -> None:
    log = AuditLog()
    details = {"code": "ALLOW"}
    event = log.append(action="get_record", decision="allow", actor="agent-a", tenant_id="tenant-a", details=details)
    details["code"] = "CHANGED"
    assert event.details["code"] == "ALLOW"
    assert log.verify_chain()
    object.__setattr__(log.events()[0], "decision", "deny")
    assert not log.verify_chain()


def test_circuit_breaker_half_open() -> None:
    breaker = CircuitBreaker(failure_threshold=1, reset_seconds=1)
    breaker.record_failure()
    with pytest.raises(KillSwitchError):
        breaker.before_call()
    time.sleep(1.1)
    breaker.before_call()
    breaker.record_success()
    breaker.before_call()


def test_circuit_breaker_rejects_zero_threshold() -> None:
    with pytest.raises(ValueError):
        CircuitBreaker(failure_threshold=0)


def test_jwt_output_is_blocked() -> None:
    with pytest.raises(GuardrailError):
        inspect_output("token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb")


def test_spire_rejects_path_segment() -> None:
    with pytest.raises(ValueError):
        workload_id("example.local", "agents/../admin", "agent-a")


def test_complete_blocks_confidential_document(plane, issuer) -> None:
    token = issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["rag:read", "rag:confidential"],
        max_amount_cents=1000,
        spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
        run_id="run-1",
    )
    document = plane.retrieve(token, "secret-a")
    with pytest.raises(TenantIsolationError):
        plane.complete(token, model_id="mock", user_text="summarize", document=document)


def test_cli_check_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["eas-gate", "check-files", "--root", str(ROOT)])
    assert main() == 0


def test_internal_document_still_exportable(plane, agent_token) -> None:
    document = plane.retrieve_for_model(agent_token, "doc-a")
    assert isinstance(document, Document)
    output = plane.complete(agent_token, model_id="mock", user_text="summarize", document=document)
    assert output.startswith("mock-completion:")
