"""Optional OpenFGA check adapter."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from enterprise_ai_security.exceptions import PolicyDeniedError

_STORE_ID = re.compile(r"^[A-Za-z0-9_-]+$")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def check(
    api_url: str,
    store_id: str,
    *,
    user: str,
    relation: str,
    obj: str,
    timeout_seconds: int = 2,
    require_tls: bool = False,
) -> bool:
    parsed = urlparse(api_url)
    allowed_schemes = {"https"} if require_tls else {"http", "https"}
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise PolicyDeniedError("OpenFGA URL must use https" if require_tls else "OpenFGA URL must be http or https")
    if not _STORE_ID.fullmatch(store_id):
        raise PolicyDeniedError("OpenFGA store_id is invalid")
    body: dict[str, Any] = {"tuple_key": {"user": user, "relation": relation, "object": obj}}
    request = urllib.request.Request(  # noqa: S310
        f"{api_url.rstrip('/')}/stores/{store_id}/check",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", 200)
            if not (200 <= status < 300):
                raise PolicyDeniedError("OpenFGA returned a non-2xx status")
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyDeniedError("OpenFGA check failed closed") from exc
    if not isinstance(payload, dict):
        return False
    allowed = payload.get("allowed")
    return isinstance(allowed, bool) and allowed is True
