"""Optional Open Policy Agent HTTP adapter."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import unquote, urlparse

from enterprise_ai_security.exceptions import PolicyDeniedError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _require_http_url(url: str, *, require_tls: bool = False) -> None:
    parsed = urlparse(url)
    allowed = {"https"} if require_tls else {"http", "https"}
    if parsed.scheme not in allowed or not parsed.netloc:
        raise PolicyDeniedError("OPA URL must use https" if require_tls else "OPA URL must be http or https")


def _validate_path(path: str) -> str:
    if not path or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in path):
        raise PolicyDeniedError("OPA path is invalid")
    decoded = unquote(path)
    for candidate in (path, decoded):
        if (
            candidate.startswith("/")
            or candidate.endswith("/")
            or "\\" in candidate
            or "?" in candidate
            or "#" in candidate
            or "%" in candidate
        ):
            raise PolicyDeniedError("OPA path is invalid")
        segments = candidate.split("/")
        if any(not segment or segment in {".", ".."} for segment in segments):
            raise PolicyDeniedError("OPA path is invalid")
    return path


def evaluate(
    opa_url: str,
    path: str,
    input_doc: dict[str, Any],
    *,
    timeout_seconds: int = 2,
    require_tls: bool = False,
) -> Any:
    _require_http_url(opa_url, require_tls=require_tls)
    safe_path = _validate_path(path)
    request = urllib.request.Request(  # noqa: S310
        f"{opa_url.rstrip('/')}/v1/data/{safe_path}",
        data=json.dumps({"input": input_doc}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", 200)
            if not (200 <= status < 300):
                raise PolicyDeniedError("OPA returned a non-2xx status")
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyDeniedError("OPA evaluation failed closed") from exc
    if not isinstance(payload, dict) or "result" not in payload:
        raise PolicyDeniedError("OPA returned no result; failing closed")
    return payload["result"]
