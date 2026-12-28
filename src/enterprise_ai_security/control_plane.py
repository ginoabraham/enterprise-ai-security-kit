"""Independent runtime enforcement for tools, models, retrieval, and delegation."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from enterprise_ai_security.amounts import bound_amount_cents
from enterprise_ai_security.audit import AuditLog
from enterprise_ai_security.circuit_breaker import CircuitBreaker
from enterprise_ai_security.delegation import delegate
from enterprise_ai_security.exceptions import (
    ApprovalRequiredError,
    PolicyDeniedError,
    SecurityError,
)
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.model_gateway import ModelGateway
from enterprise_ai_security.models import Decision, SessionClaims, ToolCall
from enterprise_ai_security.policy import PolicyEngine, load_policy
from enterprise_ai_security.rag import Document, SecureRag
from enterprise_ai_security.sandbox import ExecutionSandbox

ToolHandler = Callable[[SessionClaims, dict[str, Any]], Any]

__all__ = ["ControlPlane", "Decision", "ToolHandler"]


@dataclass
class ApprovalRecord:
    approval_id: str
    tool: str
    actor: str
    tenant_id: str
    amount_cents: int | None
    args_hash: str
    expires_at: int
    used: bool = False


def _args_hash(arguments: dict[str, Any]) -> str:
    encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class ControlPlane:
    def __init__(
        self,
        *,
        policy_path: Path,
        issuer: TokenIssuer,
        rag: SecureRag | None = None,
        sandbox: ExecutionSandbox | None = None,
        breaker: CircuitBreaker | None = None,
        approval_ttl_seconds: int = 86400,
    ) -> None:
        self.issuer = issuer
        self.policy = PolicyEngine(load_policy(policy_path))
        self.audit = AuditLog()
        self.rag = rag or SecureRag()
        self.sandbox = sandbox or ExecutionSandbox()
        self.breaker = breaker or CircuitBreaker()
        self.models = ModelGateway(self.policy)
        self._tools: dict[str, ToolHandler] = {}
        self._approvals: dict[str, ApprovalRecord] = {}
        self._approval_ttl_seconds = self._load_approval_ttl(policy_path, approval_ttl_seconds)
        if self.policy.bundle.kill_switch:
            self.breaker.kill()

    def _load_approval_ttl(self, policy_path: Path, fallback: int) -> int:
        approval_path = policy_path.parent / "human-approval-policy.yaml"
        if not approval_path.is_file():
            return fallback
        import yaml

        raw = yaml.safe_load(approval_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return fallback
        section = raw.get("human_approval", {})
        if not isinstance(section, dict):
            return fallback
        timeout = section.get("timeout_seconds", fallback)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            return fallback
        return timeout

    def _audit(
        self,
        *,
        claims: SessionClaims | None,
        action: str,
        decision: str,
        details: dict[str, Any],
        tenant_id: str = "",
    ) -> Any:
        return self.audit.append(
            action=action,
            decision=decision,
            actor=claims.agent_id if claims else "anonymous",
            tenant_id=claims.tenant_id if claims else tenant_id,
            subject=claims.subject if claims else "",
            spiffe_id=claims.spiffe_id if claims else "",
            run_id=claims.run_id if claims else "",
            details=details,
        )

    def register_tool(self, name: str, handler: ToolHandler) -> None:
        self._tools[name] = handler

    def approve(self, approval_id: str, *, token: str, call: ToolCall) -> None:
        claims = self.issuer.verify(token)
        amount = bound_amount_cents(call.amount_cents, call.arguments)
        self._approvals[approval_id] = ApprovalRecord(
            approval_id=approval_id,
            tool=call.name,
            actor=claims.agent_id,
            tenant_id=claims.tenant_id,
            amount_cents=amount,
            args_hash=_args_hash(call.arguments),
            expires_at=int(time.time()) + self._approval_ttl_seconds,
        )

    def _approval_matches(self, approval_id: str | None, claims: SessionClaims, call: ToolCall) -> bool:
        if approval_id is None:
            return False
        record = self._approvals.get(approval_id)
        if record is None or record.used or record.expires_at < int(time.time()):
            return False
        amount = bound_amount_cents(call.amount_cents, call.arguments)
        return (
            record.tool == call.name
            and record.actor == claims.agent_id
            and record.tenant_id == claims.tenant_id
            and record.amount_cents == amount
            and record.args_hash == _args_hash(call.arguments)
        )

    def _deny(
        self,
        *,
        claims: SessionClaims | None,
        action: str,
        error: SecurityError,
        tenant_id: str = "",
    ) -> Decision:
        event = self._audit(
            claims=claims,
            action=action,
            decision="deny",
            tenant_id=tenant_id,
            details={"code": error.code, "reason": str(error)},
        )
        return Decision(disposition="deny", code=error.code, reason=str(error), audit_id=event.event_id)

    def authorize_tool(self, token: str, call: ToolCall, *, approval_id: str | None = None) -> Decision:
        claims: SessionClaims | None = None
        try:
            self.breaker.before_call()
            claims = self.issuer.verify(token)
            policy = self.policy.evaluate_tool(claims, call)
            amount = bound_amount_cents(call.amount_cents, call.arguments)
            if (
                policy.require_approval_above_cents is not None
                and amount is not None
                and amount > policy.require_approval_above_cents
                and not self._approval_matches(approval_id, claims, call)
            ):
                event = self._audit(
                    claims=claims,
                    action=call.name,
                    decision="ask",
                    details={"amount_cents": amount},
                )
                return Decision(
                    disposition="ask",
                    code="APPROVAL_REQUIRED",
                    reason="human approval is required",
                    audit_id=event.event_id,
                    obligations=("human_approval",),
                )
            if approval_id is not None and approval_id in self._approvals:
                self._approvals[approval_id].used = True
            event = self._audit(
                claims=claims,
                action=call.name,
                decision="allow",
                details={"arguments": sorted(call.arguments)},
            )
            return Decision(disposition="allow", code="ALLOW", reason="policy allowed", audit_id=event.event_id)
        except SecurityError as exc:
            return self._deny(claims=claims, action=call.name, error=exc)

    def invoke_tool(
        self,
        token: str,
        call: ToolCall,
        *,
        approval_id: str | None = None,
    ) -> tuple[Decision, Any]:
        decision = self.authorize_tool(token, call, approval_id=approval_id)
        if decision.disposition == "ask":
            raise ApprovalRequiredError(decision.reason)
        if not decision.allowed:
            raise PolicyDeniedError(decision.reason, code=decision.code)
        handler = self._tools.get(call.name)
        if handler is None:
            error = PolicyDeniedError(f"tool {call.name} has no registered handler")
            self._deny(claims=self.issuer.verify(token), action=call.name, error=error)
            raise error
        claims = self.issuer.verify(token)
        try:
            result = handler(claims, call.arguments)
        except Exception:
            self.breaker.record_failure()
            self._audit(
                claims=claims,
                action=call.name,
                decision="error",
                details={"outcome": "failure"},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action=call.name,
            decision="allow",
            details={"outcome": "success"},
        )
        return decision, result

    def complete(
        self,
        token: str,
        *,
        model_id: str,
        user_text: str,
        untrusted_document: str | None = None,
        document: Document | None = None,
    ) -> str:
        claims: SessionClaims | None = None
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            document_text = untrusted_document
            if document is not None:
                self.rag.assert_model_export(document)
                document_text = document.body
            output = self.models.complete(
                model_id=model_id,
                user_text=user_text,
                untrusted_document=document_text,
            )
        except SecurityError as exc:
            self._deny(claims=claims, action="model.complete", error=exc)
            raise
        self._audit(
            claims=claims,
            action="model.complete",
            decision="allow",
            details={"model_id": model_id},
        )
        return output

    def retrieve(self, token: str, doc_id: str) -> Document:
        claims: SessionClaims | None = None
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            document = self.rag.retrieve(claims, doc_id)
        except SecurityError as exc:
            self._deny(claims=claims, action="rag.retrieve", error=exc)
            raise
        self._audit(
            claims=claims,
            action="rag.retrieve",
            decision="allow",
            details={"doc_id": doc_id},
        )
        return document

    def retrieve_for_model(self, token: str, doc_id: str) -> Document:
        document = self.retrieve(token, doc_id)
        try:
            self.rag.assert_model_export(document)
        except SecurityError as exc:
            claims = self.issuer.verify(token)
            self._deny(claims=claims, action="rag.model_export", error=exc)
            raise
        return document

    def delegate_session(
        self,
        token: str,
        *,
        child_agent_id: str,
        child_spiffe_id: str,
        scopes: list[str],
        max_amount_cents: int,
    ) -> str:
        claims: SessionClaims | None = None
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            child = delegate(
                self.issuer,
                claims,
                child_agent_id=child_agent_id,
                child_spiffe_id=child_spiffe_id,
                scopes=scopes,
                max_amount_cents=max_amount_cents,
                run_id=claims.run_id,
            )
        except SecurityError as exc:
            self._deny(claims=claims, action="agent.delegate", error=exc)
            raise
        self._audit(
            claims=claims,
            action="agent.delegate",
            decision="allow",
            details={"child_agent_id": child_agent_id, "scopes": scopes},
        )
        return child
