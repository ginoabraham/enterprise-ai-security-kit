"""Optional Open Policy Agent HTTP adapter."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from enterprise_ai_security.exceptions import PolicyDeniedError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _require_http_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise PolicyDeniedError("OPA URL must be http or https")


def evaluate(opa_url: str, path: str, input_doc: dict[str, Any], *, timeout_seconds: int = 2) -> Any:
    _require_http_url(opa_url)
    if ".." in path or path.startswith("/") or "\\" in path:
        raise PolicyDeniedError("OPA path is invalid")
    request = urllib.request.Request(  # noqa: S310
        f"{opa_url.rstrip('/')}/v1/data/{path}",
        data=json.dumps({"input": input_doc}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise PolicyDeniedError("OPA evaluation failed closed") from exc
    if not isinstance(payload, dict) or "result" not in payload:
        raise PolicyDeniedError("OPA returned no result; failing closed")
    return payload["result"]
