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
) -> bool:
    parsed = urlparse(api_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise PolicyDeniedError("OpenFGA URL must be http or https")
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
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise PolicyDeniedError("OpenFGA check failed closed") from exc
    if not isinstance(payload, dict) or payload.get("allowed") is not True:
        return False
    return True
