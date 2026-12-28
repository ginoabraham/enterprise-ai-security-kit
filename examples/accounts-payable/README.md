# Example: accounts-payable agent

This example shows how an accounts-payable agent can adopt the kit.
The application keeps its own tools and ledger. The kit supplies the
session, policy, and audit path.

| Application control | Kit control |
|---|---|
| Session JWT with run-bound `jti` | `identity.TokenIssuer` |
| Tool policy gateway | `ControlPlane.invoke_tool` |
| Scope and amount limits | `policies/tool-allowlist.yaml` |
| Administrative tools denied | `admin: true` tools |
| Untrusted document tags | `guardrails.wrap_untrusted` |
| Independent verification | Release gate and policy checks |
| Human approval hold | `ask` disposition + `ControlPlane.approve()` with distinct `approver_token` (`approvals:grant`) |
| Prompt-injection scenario | `security-tests/prompt-injection` |
