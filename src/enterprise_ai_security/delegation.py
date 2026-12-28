"""Agent-to-agent delegation cannot escalate scopes or amount limits."""

from __future__ import annotations

import time

from enterprise_ai_security.amounts import require_amount_cents
from enterprise_ai_security.exceptions import DelegationError, PolicyDeniedError
from enterprise_ai_security.identity import TokenIssuer, parse_spiffe_id
from enterprise_ai_security.models import SessionClaims

MAX_DELEGATION_DEPTH = 3


def delegate(
    issuer: TokenIssuer,
    parent: SessionClaims,
    *,
    child_agent_id: str,
    child_spiffe_id: str,
    scopes: list[str],
    max_amount_cents: int,
    run_id: str,
) -> str:
    requested = frozenset(scopes)
    if not requested.issubset(parent.scopes):
        raise DelegationError("delegated scopes must be a subset of the parent session")
    if "agent:admin" in requested or any(
        scope.endswith(":admin") or scope.startswith("admin:") for scope in requested
    ):
        raise DelegationError("administrative scopes cannot be delegated")
    try:
        checked_amount = require_amount_cents(max_amount_cents, "max_amount_cents")
    except PolicyDeniedError as exc:
        raise DelegationError("max_amount_cents must be a non-negative integer") from exc
    if checked_amount > parent.max_amount_cents:
        raise DelegationError("delegated amount limit cannot exceed the parent limit")
    parent_domain, _parent_path = parse_spiffe_id(parent.spiffe_id)
    child_domain, _child_path = parse_spiffe_id(child_spiffe_id)
    if child_domain != parent_domain:
        raise DelegationError("delegated SPIFFE ID must stay in the parent trust domain")
    if run_id != parent.run_id:
        raise DelegationError("delegation must stay inside the parent run")
    if parent.delegation_depth >= MAX_DELEGATION_DEPTH:
        raise DelegationError("delegation depth limit reached")
    remaining = parent.expires_at - int(time.time())
    if remaining <= 0:
        raise DelegationError("parent session has expired")
    return issuer.issue(
        subject=parent.subject,
        agent_id=child_agent_id,
        tenant_id=parent.tenant_id,
        scopes=sorted(requested),
        max_amount_cents=checked_amount,
        spiffe_id=child_spiffe_id,
        run_id=run_id,
        ttl_seconds=min(900, remaining),
        delegated_by=parent.agent_id,
        parent_jti=parent.jti,
        delegation_depth=parent.delegation_depth + 1,
    )
