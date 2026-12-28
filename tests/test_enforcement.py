from __future__ import annotations

from pathlib import Path

import pytest

from enterprise_ai_security.exceptions import (
    ApprovalRequiredError,
    KillSwitchError,
    PolicyDeniedError,
    SandboxError,
    TenantIsolationError,
)
from enterprise_ai_security.govern import govern
from enterprise_ai_security.models import ToolCall
from enterprise_ai_security.rag import Document
from enterprise_ai_security.sandbox import ExecutionSandbox

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies" / "tool-allowlist.yaml"


def test_float_amount_is_rejected(plane, agent_token) -> None:
    decision = plane.authorize_tool(
        agent_token,
        ToolCall(
            name="post_action",
            arguments={"record_id": "REC-1", "amount_cents": 100.5},
            amount_cents=100.5,  # type: ignore[arg-type]
        ),
    )
    assert decision.disposition == "deny"


def test_mismatched_argument_amount_is_rejected(plane, agent_token) -> None:
    decision = plane.authorize_tool(
        agent_token,
        ToolCall(
            name="post_action",
            arguments={"record_id": "REC-1", "amount_cents": 40000},
            amount_cents=1,
        ),
    )
    assert decision.disposition == "deny"


def test_negative_amount_is_rejected(plane, agent_token) -> None:
    decision = plane.authorize_tool(
        agent_token,
        ToolCall(
            name="post_action",
            arguments={"record_id": "REC-1", "amount_cents": -1},
            amount_cents=-1,
        ),
    )
    assert decision.disposition == "deny"


def test_approval_path(plane, agent_token, approver_token) -> None:
    below = ToolCall(
        name="post_action",
        arguments={"record_id": "REC-0", "amount_cents": 9999},
        amount_cents=9999,
    )
    assert plane.authorize_tool(agent_token, below).allowed

    at_threshold = ToolCall(
        name="post_action",
        arguments={"record_id": "REC-T", "amount_cents": 10000},
        amount_cents=10000,
    )
    assert plane.authorize_tool(agent_token, at_threshold).disposition == "ask"

    call = ToolCall(
        name="post_action",
        arguments={"record_id": "REC-1", "amount_cents": 20000},
        amount_cents=20000,
    )
    decision = plane.authorize_tool(agent_token, call)
    assert decision.disposition == "ask"
    with pytest.raises(ApprovalRequiredError):
        plane.invoke_tool(agent_token, call)
    plane.approve("approval-1", token=agent_token, approver_token=approver_token, call=call)
    allowed, result = plane.invoke_tool(agent_token, call, approval_id="approval-1")
    assert allowed.allowed
    assert result["posted"] is True
    reused = plane.authorize_tool(agent_token, call, approval_id="approval-1")
    assert reused.disposition == "ask"


def test_kill_switch_blocks_retrieve_and_delegate(plane, agent_token) -> None:
    plane.breaker.kill()
    with pytest.raises(KillSwitchError):
        plane.retrieve(agent_token, "doc-a")
    with pytest.raises(KillSwitchError):
        plane.delegate_session(
            agent_token,
            child_agent_id="agent-child",
            child_spiffe_id="spiffe://example.local/ns/agents/sa/agent-child",
            scopes=["records:read"],
            max_amount_cents=1000,
        )
    with pytest.raises(KillSwitchError):
        plane.complete(agent_token, model_id="mock", user_text="hello")


def test_restricted_document_requires_scope(plane, agent_token) -> None:
    plane.rag.add(
        Document(
            doc_id="restricted-a",
            tenant_id="tenant-a",
            classification="Restricted",
            body="restricted",
            readers=frozenset({"user-a"}),
        )
    )
    with pytest.raises(TenantIsolationError):
        plane.retrieve(agent_token, "restricted-a")


def test_unknown_classification_fails_closed(plane, agent_token) -> None:
    plane.rag.add(
        Document(
            doc_id="mystery-a",
            tenant_id="tenant-a",
            classification="secret-plus",
            body="unknown",
            readers=frozenset({"user-a"}),
        )
    )
    with pytest.raises(TenantIsolationError):
        plane.retrieve(agent_token, "mystery-a")


def test_confidential_document_cannot_export_to_model(plane, agent_token, issuer) -> None:
    token = issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["records:read", "rag:read", "rag:confidential"],
        max_amount_cents=50000,
        spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
        run_id="run-1",
    )
    document = plane.retrieve(token, "secret-a")
    assert document.classification == "confidential"
    with pytest.raises(TenantIsolationError):
        plane.retrieve_for_model(token, "secret-a")


def test_empty_sandbox_allowlist_denies(tmp_path: Path) -> None:
    sandbox = ExecutionSandbox(frozenset())
    with pytest.raises(SandboxError):
        sandbox.run(["python3", "-c", "print(1)"], cwd=tmp_path)


def test_sandbox_rejects_foreign_executable_path() -> None:
    sandbox = ExecutionSandbox(frozenset({"python3"}))
    with pytest.raises(SandboxError):
        sandbox.run(["/tmp/evil/python3", "-c", "print(1)"])


def test_govern_rejects_float_amount(issuer, agent_token) -> None:
    def post_action(amount_cents: float, record_id: str) -> dict[str, object]:
        return {"amount_cents": amount_cents, "record_id": record_id}

    wrapped = govern(
        post_action,
        policy=POLICY,
        issuer=issuer,
        token=agent_token,
        tool_name="post_action",
    )
    with pytest.raises(PolicyDeniedError):
        wrapped(record_id="REC-1", amount_cents=99999.99)
