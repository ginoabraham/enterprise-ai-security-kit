from __future__ import annotations

from pathlib import Path

import pytest

from enterprise_ai_security.control_plane import ControlPlane
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.rag import Document, SecureRag

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies" / "tool-allowlist.yaml"
SECRET = "enterprise-ai-security-test-secret-key"


@pytest.fixture
def issuer() -> TokenIssuer:
    return TokenIssuer(SECRET)


@pytest.fixture
def plane(issuer: TokenIssuer) -> ControlPlane:
    rag = SecureRag(
        [
            Document(
                doc_id="doc-a",
                tenant_id="tenant-a",
                classification="internal",
                body="record for tenant a",
                readers=frozenset({"user-a", "agent-a"}),
            ),
            Document(
                doc_id="doc-b",
                tenant_id="tenant-b",
                classification="internal",
                body="record for tenant b",
                readers=frozenset({"user-b", "agent-b"}),
            ),
            Document(
                doc_id="secret-a",
                tenant_id="tenant-a",
                classification="confidential",
                body="confidential payroll",
                readers=frozenset({"user-a"}),
            ),
        ],
        classification_policy_path=ROOT / "policies" / "data-classification.yaml",
    )
    control = ControlPlane(policy_path=POLICY, issuer=issuer, rag=rag)

    def get_record(_claims: object, arguments: dict[str, object]) -> dict[str, object]:
        return {"record_id": arguments["record_id"]}

    def post_action(_claims: object, arguments: dict[str, object]) -> dict[str, object]:
        return {"posted": True, "amount_cents": arguments["amount_cents"]}

    control.register_tool("get_record", get_record)
    control.register_tool("post_action", post_action)
    return control


@pytest.fixture
def agent_token(issuer: TokenIssuer) -> str:
    return issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["records:read", "records:draft", "records:write_limited", "rag:read"],
        max_amount_cents=50000,
        spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
        run_id="run-1",
    )


@pytest.fixture
def approver_token(issuer: TokenIssuer) -> str:
    return issuer.issue(
        subject="reviewer-a",
        agent_id="approval-ui",
        tenant_id="tenant-a",
        scopes=["approvals:grant"],
        max_amount_cents=0,
        spiffe_id="spiffe://example.local/ns/approvers/sa/reviewer-a",
        run_id="approval-run-1",
    )
