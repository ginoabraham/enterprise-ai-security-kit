"""Session identity: signed tokens plus SPIFFE ID binding."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

import jwt

from enterprise_ai_security.amounts import require_amount_cents
from enterprise_ai_security.exceptions import PolicyDeniedError, UnauthenticatedError
from enterprise_ai_security.models import SessionClaims

SPIFFE_PREFIX = "spiffe://"


def parse_spiffe_id(spiffe_id: str) -> tuple[str, str]:
    if not isinstance(spiffe_id, str) or not spiffe_id.startswith(SPIFFE_PREFIX):
        raise UnauthenticatedError("SPIFFE ID must start with spiffe://")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in {"?", "#", "@", "\\"} for ch in spiffe_id):
        raise UnauthenticatedError("SPIFFE ID contains a forbidden character")
    remainder = spiffe_id[len(SPIFFE_PREFIX) :]
    if "/" not in remainder:
        raise UnauthenticatedError("SPIFFE ID must include a trust domain and path")
    trust_domain, path = remainder.split("/", 1)
    if not trust_domain or not path:
        raise UnauthenticatedError("SPIFFE ID is incomplete")
    segments = [trust_domain, *path.split("/")]
    if any(not segment or segment in {".", ".."} for segment in segments):
        raise UnauthenticatedError("SPIFFE ID path is invalid")
    return trust_domain, path


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _validate_scopes(scopes: Any, *, exc_type: type[Exception]) -> list[str]:
    if not isinstance(scopes, list) or any(not isinstance(scope, str) or not scope.strip() for scope in scopes):
        raise exc_type("scopes must be a list of non-empty strings")
    return list(scopes)


class TokenIssuer:
    """HS256 issuer for local and test deployments.

    Production deployments should replace this with SPIRE-issued JWTs or
    X.509 SVIDs and keep the signing key off the agent host.
    """

    def __init__(
        self,
        secret: str,
        *,
        issuer: str = "enterprise-ai-security",
        clock: Callable[[], float] | None = None,
    ) -> None:
        if len(secret) < 32:
            raise ValueError("signing secret must be at least 32 characters")
        self._secret = secret
        self._issuer = issuer
        self._clock: Callable[[], float] = time.time if clock is None else clock
        self._lock = threading.Lock()
        self._active_jti: dict[str, tuple[str, int]] = {}
        self._children: dict[str, set[str]] = {}

    def now(self) -> int:
        return int(self._clock())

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
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        if isinstance(delegation_depth, bool) or not isinstance(delegation_depth, int) or delegation_depth < 0:
            raise ValueError("delegation_depth must be a non-negative integer")
        _require_non_empty_str(subject, "subject")
        _require_non_empty_str(agent_id, "agent_id")
        _require_non_empty_str(tenant_id, "tenant_id")
        _require_non_empty_str(run_id, "run_id")
        validated_scopes = _validate_scopes(scopes, exc_type=ValueError)
        parse_spiffe_id(spiffe_id)
        now = self.now()
        jti = str(uuid.uuid4())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "scopes": validated_scopes,
            "max_amount_cents": max_amount_cents,
            "spiffe_id": spiffe_id,
            "run_id": run_id,
            "jti": jti,
            "iat": now,
            "exp": now + ttl_seconds,
            "delegation_depth": delegation_depth,
        }
        if delegated_by is not None:
            payload["delegated_by"] = _require_non_empty_str(delegated_by, "delegated_by")
        token = jwt.encode(payload, self._secret, algorithm="HS256")
        with self._lock:
            self._prune_expired_locked(now)
            self._active_jti[jti] = (run_id, now + ttl_seconds)
            if parent_jti is not None:
                self._children.setdefault(parent_jti, set()).add(jti)
        return token

    def _prune_expired_locked(self, now: int | None = None) -> None:
        current = self.now() if now is None else now
        expired = [jti for jti, (_run_id, expires_at) in self._active_jti.items() if expires_at <= current]
        for jti in expired:
            self._drop_jti_locked(jti)

    def _drop_jti_locked(self, jti: str) -> None:
        self._active_jti.pop(jti, None)
        for child in list(self._children.pop(jti, set())):
            self._drop_jti_locked(child)

    def verify(self, token: str, *, expected_run_id: str | None = None) -> SessionClaims:
        if not token:
            raise UnauthenticatedError("missing session token")
        try:
            payload = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._issuer,
                options={
                    "require": ["exp", "iat", "sub", "jti", "agent_id", "tenant_id", "run_id", "spiffe_id"],
                    "verify_exp": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise UnauthenticatedError("session token is invalid") from exc
        now = self.now()
        expires_at = payload.get("exp")
        if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= now:
            raise UnauthenticatedError("session token has expired")
        jti = payload.get("jti")
        subject = payload.get("sub")
        agent_id = payload.get("agent_id")
        tenant_id = payload.get("tenant_id")
        run_id = payload.get("run_id")
        spiffe_id = payload.get("spiffe_id")
        for field_name, value in (
            ("jti", jti),
            ("sub", subject),
            ("agent_id", agent_id),
            ("tenant_id", tenant_id),
            ("run_id", run_id),
            ("spiffe_id", spiffe_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise UnauthenticatedError(f"session token {field_name} is invalid")
        assert isinstance(jti, str) and isinstance(run_id, str)
        assert isinstance(subject, str) and isinstance(agent_id, str)
        assert isinstance(tenant_id, str) and isinstance(spiffe_id, str)
        with self._lock:
            self._prune_expired_locked(now)
            recorded = self._active_jti.get(jti)
        if recorded is None or recorded[0] != run_id:
            raise UnauthenticatedError("session token is not bound to an active run")
        if expected_run_id is not None and expected_run_id != run_id:
            raise UnauthenticatedError("session token run mismatch")
        scopes_raw = payload.get("scopes")
        validated_scopes = _validate_scopes(scopes_raw, exc_type=UnauthenticatedError)
        max_amount = payload.get("max_amount_cents")
        if not isinstance(max_amount, int) or isinstance(max_amount, bool) or max_amount < 0:
            raise UnauthenticatedError("session token amount limit is invalid")
        parse_spiffe_id(spiffe_id)
        delegated = payload.get("delegated_by")
        if delegated is not None and (not isinstance(delegated, str) or not delegated.strip()):
            raise UnauthenticatedError("session token delegated_by is invalid")
        depth = payload.get("delegation_depth", 0)
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            raise UnauthenticatedError("session token delegation depth is invalid")
        return SessionClaims(
            subject=subject,
            agent_id=agent_id,
            tenant_id=tenant_id,
            scopes=frozenset(validated_scopes),
            max_amount_cents=max_amount,
            spiffe_id=spiffe_id,
            run_id=run_id,
            jti=jti,
            expires_at=expires_at,
            delegation_depth=depth,
            delegated_by=delegated,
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
        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti:
            return
        with self._lock:
            self._drop_jti_locked(jti)
