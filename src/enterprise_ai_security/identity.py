"""Session identity: signed tokens plus SPIFFE ID binding."""

from __future__ import annotations

import time
import uuid
from typing import Any

import jwt

from enterprise_ai_security.amounts import require_amount_cents
from enterprise_ai_security.exceptions import PolicyDeniedError, UnauthenticatedError
from enterprise_ai_security.models import SessionClaims

SPIFFE_PREFIX = "spiffe://"


def parse_spiffe_id(spiffe_id: str) -> tuple[str, str]:
    if not spiffe_id.startswith(SPIFFE_PREFIX):
        raise UnauthenticatedError("SPIFFE ID must start with spiffe://")
    remainder = spiffe_id[len(SPIFFE_PREFIX) :]
    if "/" not in remainder:
        raise UnauthenticatedError("SPIFFE ID must include a trust domain and path")
    trust_domain, path = remainder.split("/", 1)
    if not trust_domain or not path:
        raise UnauthenticatedError("SPIFFE ID is incomplete")
    if any(marker in spiffe_id for marker in (" ", "\t", "?", "#", "@", "..")):
        raise UnauthenticatedError("SPIFFE ID contains a forbidden character")
    segments = [trust_domain, *path.split("/")]
    if any(not segment or segment in {".", ".."} for segment in segments):
        raise UnauthenticatedError("SPIFFE ID path is invalid")
    return trust_domain, path


class TokenIssuer:
    """HS256 issuer for local and test deployments.

    Production deployments should replace this with SPIRE-issued JWTs or
    X.509 SVIDs and keep the signing key off the agent host.
    """

    def __init__(self, secret: str, *, issuer: str = "enterprise-ai-security") -> None:
        if len(secret) < 32:
            raise ValueError("signing secret must be at least 32 characters")
        self._secret = secret
        self._issuer = issuer
        self._active_jti: dict[str, tuple[str, int]] = {}
        self._children: dict[str, set[str]] = {}

    def issue(
        self,
        *,
        subject: str,
        agent_id: str,
        tenant_id: str,
        scopes: list[str],
        max_amount_cents: int,
        spiffe_id: str,
        run_id: str,
        ttl_seconds: int = 900,
        delegated_by: str | None = None,
        parent_jti: str | None = None,
        delegation_depth: int = 0,
    ) -> str:
        try:
            require_amount_cents(max_amount_cents, "max_amount_cents")
        except PolicyDeniedError as exc:
            raise TypeError("max_amount_cents must be a non-negative integer") from exc
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if not subject or not agent_id or not tenant_id or not run_id:
            raise ValueError("subject, agent_id, tenant_id, and run_id are required")
        parse_spiffe_id(spiffe_id)
        now = int(time.time())
        jti = str(uuid.uuid4())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "scopes": scopes,
            "max_amount_cents": max_amount_cents,
            "spiffe_id": spiffe_id,
            "run_id": run_id,
            "jti": jti,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        if delegated_by is not None:
            payload["delegated_by"] = delegated_by
        payload["delegation_depth"] = delegation_depth
        token = jwt.encode(payload, self._secret, algorithm="HS256")
        self._prune_expired(now)
        self._active_jti[jti] = (run_id, now + ttl_seconds)
        if parent_jti is not None:
            self._children.setdefault(parent_jti, set()).add(jti)
        return token

    def _prune_expired(self, now: int | None = None) -> None:
        current = int(time.time()) if now is None else now
        expired = [jti for jti, (_run_id, expires_at) in self._active_jti.items() if expires_at <= current]
        for jti in expired:
            self._drop_jti(jti)

    def _drop_jti(self, jti: str) -> None:
        self._active_jti.pop(jti, None)
        for child in list(self._children.pop(jti, set())):
            self._drop_jti(child)

    def verify(self, token: str, *, expected_run_id: str | None = None) -> SessionClaims:
        if not token:
            raise UnauthenticatedError("missing session token")
        try:
            payload = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._issuer,
                options={"require": ["exp", "iat", "sub", "jti"]},
            )
        except jwt.PyJWTError as exc:
            raise UnauthenticatedError("session token is invalid") from exc
        self._prune_expired()
        jti = str(payload["jti"])
        run_id = str(payload.get("run_id", ""))
        recorded = self._active_jti.get(jti)
        if recorded is None or recorded[0] != run_id:
            raise UnauthenticatedError("session token is not bound to an active run")
        if expected_run_id is not None and expected_run_id != run_id:
            raise UnauthenticatedError("session token run mismatch")
        scopes_raw = payload.get("scopes", [])
        if not isinstance(scopes_raw, list):
            raise UnauthenticatedError("session token scopes are invalid")
        max_amount = payload.get("max_amount_cents")
        if not isinstance(max_amount, int) or isinstance(max_amount, bool) or max_amount < 0:
            raise UnauthenticatedError("session token amount limit is invalid")
        spiffe_id = str(payload.get("spiffe_id", ""))
        parse_spiffe_id(spiffe_id)
        delegated = payload.get("delegated_by")
        depth = payload.get("delegation_depth", 0)
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            raise UnauthenticatedError("session token delegation depth is invalid")
        expires_at = payload.get("exp")
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise UnauthenticatedError("session token expiry is invalid")
        return SessionClaims(
            subject=str(payload["sub"]),
            agent_id=str(payload.get("agent_id", "")),
            tenant_id=str(payload.get("tenant_id", "")),
            scopes=frozenset(str(scope) for scope in scopes_raw),
            max_amount_cents=max_amount,
            spiffe_id=spiffe_id,
            run_id=run_id,
            jti=jti,
            expires_at=expires_at,
            delegation_depth=depth,
            delegated_by=str(delegated) if delegated else None,
        )

    def revoke(self, token: str) -> None:
        try:
            payload = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._issuer,
                options={"verify_exp": False},
            )
        except jwt.PyJWTError:
            return
        self._drop_jti(str(payload.get("jti", "")))
