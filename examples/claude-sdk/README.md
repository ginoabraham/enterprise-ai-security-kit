# Claude SDK

Wrap every tool the Claude SDK or Claude Agent SDK can call with
`govern()`. Send model requests through `complete()` so the session,
guardrails, and audit chain stay on the execution path.

```python
from enterprise_ai_security import govern

safe_lookup = govern(
    lookup_record,
    policy="policies/tool-allowlist.yaml",
    issuer=issuer,
    token=session_token,
    tool_name="get_record",
)
```

The SDK may propose a tool call. The wrapper decides whether it runs.
Do not give the model an unwrapped tool.
