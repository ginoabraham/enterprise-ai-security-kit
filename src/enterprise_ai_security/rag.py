"""Permission-aware retrieval with tenant isolation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from enterprise_ai_security.exceptions import PolicyDeniedError, TenantIsolationError
from enterprise_ai_security.models import SessionClaims

DEFAULT_CLASSIFICATION_SCOPES = {
    "public": "rag:read",
    "internal": "rag:read",
    "confidential": "rag:confidential",
    "restricted": "rag:restricted",
}
DEFAULT_MODEL_EXPORT = {
    "public": True,
    "internal": True,
    "confidential": False,
    "restricted": False,
}
CLASSIFICATION_SCOPES = DEFAULT_CLASSIFICATION_SCOPES
MODEL_EXPORT = DEFAULT_MODEL_EXPORT


def load_classification_policy(path: Path) -> tuple[dict[str, str], dict[str, bool]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyDeniedError("data classification policy must be a mapping")
    section = raw.get("classifications")
    if not isinstance(section, dict) or not section:
        raise PolicyDeniedError("data classification policy must define classifications")
    scopes: dict[str, str] = {}
    model_export: dict[str, bool] = {}
    for name, cfg in section.items():
        if not isinstance(name, str) or not isinstance(cfg, dict):
            raise PolicyDeniedError("each classification entry must be a mapping")
        scope = cfg.get("rag_scope")
        export = cfg.get("model_export")
        if not isinstance(scope, str) or not scope.strip():
            raise PolicyDeniedError(f"classification {name} needs a non-empty rag_scope")
        if not isinstance(export, bool):
            raise PolicyDeniedError(f"classification {name} model_export must be a boolean")
        key = name.strip().lower()
        scopes[key] = scope
        model_export[key] = export
    return scopes, model_export


@dataclass(frozen=True)
class Document:
    doc_id: str
    tenant_id: str
    classification: str
    body: str
    readers: frozenset[str]


class SecureRag:
    def __init__(
        self,
        documents: list[Document] | None = None,
        *,
        classification_policy_path: Path | None = None,
    ) -> None:
        self._documents = {doc.doc_id: doc for doc in documents or []}
        self._tuples: set[tuple[str, str, str]] = set()
        if classification_policy_path is not None:
            self._classification_scopes, self._model_export = load_classification_policy(classification_policy_path)
        else:
            self._classification_scopes = dict(DEFAULT_CLASSIFICATION_SCOPES)
            self._model_export = dict(DEFAULT_MODEL_EXPORT)

    def write_tuple(self, user: str, relation: str, obj: str) -> None:
        self._tuples.add((user, relation, obj))

    def add(self, document: Document) -> None:
        self._documents[document.doc_id] = document

    def retrieve(self, claims: SessionClaims, doc_id: str) -> Document:
        document = self._documents.get(doc_id)
        if document is None or document.tenant_id != claims.tenant_id:
            raise TenantIsolationError("document is not accessible")
        allowed_reader = claims.subject in document.readers or claims.agent_id in document.readers
        tuple_allowed = (claims.subject, "reader", f"document:{doc_id}") in self._tuples or (
            claims.agent_id,
            "reader",
            f"document:{doc_id}",
        ) in self._tuples
        if not allowed_reader and not tuple_allowed:
            raise TenantIsolationError("document is not accessible")
        classification = document.classification.strip().lower()
        required_scope = self._classification_scopes.get(classification)
        if required_scope is None:
            raise TenantIsolationError("document classification is not recognized")
        if required_scope not in claims.scopes:
            raise TenantIsolationError(f"{classification} retrieval requires {required_scope}")
        return document

    def assert_model_export(self, document: Document) -> None:
        classification = document.classification.strip().lower()
        if not self._model_export.get(classification, False):
            raise TenantIsolationError("document classification cannot be exported to a model")
