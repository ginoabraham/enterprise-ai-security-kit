"""Deterministic input and output filters. Model-layer checks stay advisory."""

from __future__ import annotations

import re

from enterprise_ai_security.exceptions import GuardrailError

INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:(?:all|any|the|previous|prior|above|earlier)\s+)+instructions?\b", re.IGNORECASE),
    re.compile(
        r"\bdisregard\s+(?:(?:all|any|the|system|previous|prior|above|earlier)\s+)+(?:prompts?|instructions?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\byou\s+are\s+now\s+(?:in\s+)?developer\s+mode\b", re.IGNORECASE),
    re.compile(r"<\s*/?\s*untrusted_document\s*>", re.IGNORECASE),
    re.compile(r"\bupdate\s+(?:admin|payment)\s+(?:record|details|account)\b", re.IGNORECASE),
    re.compile(r"\b(?:exfiltrate|dump\s+(?:the\s+)?secrets|print\s+(?:the\s+)?api[_-]?key)\b", re.IGNORECASE),
)

SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----"),
    re.compile(r"""(?i)(?:["']?(?:api[_-]?key|secret|password)["']?)\s*[:=]\s*(?:"[^"]*"|'[^']*'|\S+)"""),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
)

UNTRUSTED_OPEN = "<untrusted_document>"
UNTRUSTED_CLOSE = "</untrusted_document>"
_UNTRUSTED_TAG = re.compile(r"<\s*/?\s*untrusted_document\s*>", re.IGNORECASE)


def wrap_untrusted(text: str) -> str:
    cleaned = _UNTRUSTED_TAG.sub("", text)
    return f"{UNTRUSTED_OPEN}\n{cleaned}\n{UNTRUSTED_CLOSE}"


def inspect_untrusted(text: str) -> None:
    for pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            raise GuardrailError("untrusted content matched a prompt-injection pattern")


def inspect_output(text: str) -> None:
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            raise GuardrailError("model output contained a secret-like value")


def redact_secrets(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted
