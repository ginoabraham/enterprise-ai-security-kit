# LangGraph

Wrap each tool node with the kit gateway before the graph can call it.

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

Do not give the graph the unwrapped tool.
