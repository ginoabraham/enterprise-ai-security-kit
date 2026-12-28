"""Permission-aware retrieval with tenant isolation."""

from __future__ import annotations

from dataclasses import dataclass

from enterprise_ai_security.exceptions import TenantIsolationError
from enterprise_ai_security.models import SessionClaims

CLASSIFICATION_SCOPES = {
    "public": "rag:read",
    "internal": "rag:read",
    "confidential": "rag:confidential",
    "restricted": "rag:restricted",
}
MODEL_EXPORT = {
    "public": True,
    "internal": True,
    "confidential": False,
    "restricted": False,
}


@dataclass(frozen=True)
class Document:
    doc_id: str
    tenant_id: str
    classification: str
    body: str
    readers: frozenset[str]


class SecureRag:
    def __init__(self, documents: list[Document] | None = None) -> None:
        self._documents = {doc.doc_id: doc for doc in documents or []}
        self._tuples: set[tuple[str, str, str]] = set()

    def write_tuple(self, user: str, relation: str, obj: str) -> None:
        self._tuples.add((user, relation, obj))

    def add(self, document: Document) -> None:
        self._documents[document.doc_id] = document

    def retrieve(self, claims: SessionClaims, doc_id: str) -> Document:
        document = self._documents.get(doc_id)
        if document is None:
            raise TenantIsolationError("document is not visible")
        if document.tenant_id != claims.tenant_id:
            raise TenantIsolationError("cross-tenant retrieval is denied")
        allowed_reader = claims.subject in document.readers or claims.agent_id in document.readers
        tuple_allowed = (claims.subject, "reader", f"document:{doc_id}") in self._tuples or (
            claims.agent_id,
            "reader",
            f"document:{doc_id}",
        ) in self._tuples
        if not allowed_reader and not tuple_allowed:
            raise TenantIsolationError("caller is not a reader of this document")
        classification = document.classification.strip().lower()
        required_scope = CLASSIFICATION_SCOPES.get(classification)
        if required_scope is None:
            raise TenantIsolationError("document classification is not recognized")
        if required_scope not in claims.scopes:
            raise TenantIsolationError(f"{classification} retrieval requires {required_scope}")
        return document

    def assert_model_export(self, document: Document) -> None:
        classification = document.classification.strip().lower()
        if not MODEL_EXPORT.get(classification, False):
            raise TenantIsolationError("document classification cannot be exported to a model")
