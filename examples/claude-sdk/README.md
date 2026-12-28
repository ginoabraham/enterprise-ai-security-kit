# Claude SDK

Pattern guide (not a standalone runnable app). Wrap every tool the
Claude SDK or Claude Agent SDK can call with `govern()` or
`ControlPlane.invoke_tool()`, and route model calls through
`ControlPlane.complete()` so session checks, guardrails, and the audit
chain stay on the execution path.

```python
from pathlib import Path

from enterprise_ai_security import ControlPlane, govern
from enterprise_ai_security.models import ToolCall

# 1. Govern individual callables exposed as SDK tools.
safe_lookup = govern(
    lookup_record,
    policy="policies/tool-allowlist.yaml",
    issuer=issuer,
    token=session_token,
    tool_name="get_record",
)

# 2. Route model prompts (and optional retrieved documents) through complete().
# Add the approved model ID to `allowed_models` in policies/tool-allowlist.yaml first.
# Pass your real provider callable via `model=` (omit for the default mock backend).
plane = ControlPlane(
    policy_path=Path("policies/tool-allowlist.yaml"),
    issuer=issuer,
    model=my_provider_callable,
)
plane.register_tool("get_record", lambda _claims, args: lookup_record(**args))

reply = plane.complete(
    session_token,
    model_id="mock",
    user_text="Summarize the requested record.",
    untrusted_document=retrieved_text,
)

# 3. In a tool-use loop, dispatch SDK tool_use blocks through invoke_tool().
def dispatch_tool_use(tool_name: str, tool_input: dict[str, object]) -> object:
    amount = tool_input.get("amount_cents")
    call = ToolCall(name=tool_name, arguments=dict(tool_input), amount_cents=amount)  # type: ignore[arg-type]
    _decision, result = plane.invoke_tool(session_token, call)
    return result
```

The SDK may propose a tool call. The control plane decides whether it
runs. Do not give the model an unwrapped tool handle.
