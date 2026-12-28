# Enterprise AI Security Kit

This repository is the generic enterprise AI security kit. It is
framework-independent and skill-first. Use it with any agent stack:
MCP servers, LangGraph, OpenAI Agents, Claude SDK, Microsoft Agent
Framework, CrewAI, or a custom runtime.

The kit combines design-time skills with independent runtime
enforcement. It does not vendor upstream projects. Optional adapters
call those projects only when an operator installs them under their
own licenses.

## Skills

Start with the master skill:

- [`skills/enterprise-ai-security/SKILL.md`](skills/enterprise-ai-security/SKILL.md)

That skill runs an eight-step security engineering workflow: discover
architecture, classify risk, threat-model with MAESTRO, design
controls, implement security, verify, enforce gates, and generate
evidence. Supporting references live next to the skill.

A skill cannot guarantee model behavior. Keep the runtime control
plane on the execution path.

## What it includes

- A master `SKILL.md` and security references
- A fail-closed local control plane using YAML policies (`tool-allowlist.yaml`, `human-approval-policy.yaml`, `delegation-policy.yaml`, `data-classification.yaml`), HS256 session tokens, in-memory `SecureRag`, `ControlPlane.run_command()` sandboxed subprocess execution, and hash-chained audit logging
- An optional OPA Rego policy (`policies/agent-authorization.rego`), OpenFGA model (`runtime/secure-rag/authorization-model.fga`), and thin optional adapters for AGT, OPA, OpenFGA, SPIRE, NeMo Guardrails, Agentgateway, and Promptfoo
- Security tests for injection, leakage, privilege escalation, unauthorized tools, cross-tenant access, and delegation
- Governance files: risk register, control matrix, production readiness, incident response
- Pattern guides (not standalone runnable apps) under `examples/` for LangGraph, OpenAI Agents, Claude SDK, Microsoft Agent Governance Toolkit (via the `microsoft-agent-framework/` guide), CrewAI, MCP servers, and an accounts-payable agent

## Licensing

Read [LICENSE](LICENSE), [NOTICE](NOTICE),
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and
[ATTRIBUTION.md](ATTRIBUTION.md) before use.

Original kit material is under the MIT License. Upstream licenses
include MIT, Apache-2.0, CC-BY-4.0, and CC-BY-SA-4.0. ShareAlike
material is cited and not adapted.

## Use this kit in a project

1. Copy the kit into the application repository, or install it from this
   repository with `python3 -m pip install -e ".[dev]"`.
2. Copy the policy files in `policies/` (`tool-allowlist.yaml`,
   `human-approval-policy.yaml`, `delegation-policy.yaml`,
   `data-classification.yaml`) and replace the sample tools, scopes,
   and integer amount limits with the project's real values.
3. Put `skills/enterprise-ai-security/SKILL.md` where the project's agent
   can load it, and follow that skill before changing agent code.
4. Issue a short-lived session token for each agent run. Bind the token
   to the subject, agent, tenant, SPIFFE ID, scopes, and run ID.
5. Register every tool on `ControlPlane` and call tools only through
   `invoke_tool()` or `govern()`. Do not give the agent a direct tool handle.
   For OS subprocess execution, opt in via `run_command()` (allowlisted
   tool + `ExecutionSandbox`); Python handlers registered with
   `register_tool()` execute in-process unless they delegate to
   `run_command()` or `sandbox.run()`.
6. Use human approvals when `authorize_tool()` returns `disposition="ask"`
   or `invoke_tool()` raises `ApprovalRequiredError`. Grant a single-use,
   call-bound approval with `plane.approve(approval_id, token=agent_token,
   approver_token=human_token, call=call)`, where `approver_token` belongs
   to a distinct same-tenant principal holding the `approvals:grant` scope.
   Approval thresholds are inclusive (`>=`) and expire after
   `human_approval.timeout_seconds`.
7. Send model calls through `complete()`, and retrieve documents through
   `retrieve()` or `retrieve_for_model()` before they reach a model.
8. Keep monetary values as integer cents. Floats, strings, and negative
   amounts are denied.
9. Run `make test` and `make gate` in CI. A release fails closed if the
   security tests or required policy files are missing.

```python
from pathlib import Path

from enterprise_ai_security import ControlPlane
from enterprise_ai_security.exceptions import ApprovalRequiredError
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.models import ToolCall

issuer = TokenIssuer("replace-this-with-a-32-char-secret!!")
plane = ControlPlane(policy_path=Path("policies/tool-allowlist.yaml"), issuer=issuer)

def get_record(_claims, arguments):
    return {"record_id": arguments["record_id"]}

def post_action(_claims, arguments):
    return {"posted": True, "amount_cents": arguments["amount_cents"]}

plane.register_tool("get_record", get_record)
plane.register_tool("post_action", post_action)

agent_token = issuer.issue(
    subject="user-a",
    agent_id="agent-a",
    tenant_id="tenant-a",
    scopes=["records:read", "records:write_limited"],
    max_amount_cents=50000,
    spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
    run_id="run-1",
)
decision, result = plane.invoke_tool(
    agent_token,
    ToolCall(name="get_record", arguments={"record_id": "REC-1"}),
)

# High-value calls require a distinct same-tenant approver with approvals:grant.
high_value = ToolCall(
    name="post_action",
    arguments={"record_id": "REC-1", "amount_cents": 20000},
    amount_cents=20000,
)
try:
    plane.invoke_tool(agent_token, high_value)
except ApprovalRequiredError:
    approver_token = issuer.issue(
        subject="reviewer-a",
        agent_id="approval-ui",
        tenant_id="tenant-a",
        scopes=["approvals:grant"],
        max_amount_cents=0,
        spiffe_id="spiffe://example.local/ns/approvers/sa/reviewer-a",
        run_id="approval-run-1",
    )
    plane.approve("approval-1", token=agent_token, approver_token=approver_token, call=high_value)
    decision, result = plane.invoke_tool(agent_token, high_value, approval_id="approval-1")
```

Framework pattern guides live in `examples/` (these are concise wiring
snippets, not standalone runnable projects). Default local enforcement
uses YAML policies, in-memory `SecureRag`, and HS256 `TokenIssuer`.
Optional OPA, OpenFGA, SPIRE, AGT, NeMo, Agentgateway, and Promptfoo
integrations live under `src/enterprise_ai_security/adapters/` and
`runtime/`; they are not on the default execution path unless an
operator wires and deploys them.

## Quick start

```bash
python3 -m pip install -e ".[dev]"
make test
make gate
```

```python
from pathlib import Path
from enterprise_ai_security import ControlPlane, govern
from enterprise_ai_security.identity import TokenIssuer

issuer = TokenIssuer("replace-this-with-a-32-char-secret!!")
token = issuer.issue(
    subject="user-a",
    agent_id="agent-a",
    tenant_id="tenant-a",
    scopes=["records:read"],
    max_amount_cents=50000,
    spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
    run_id="run-1",
)
```

## Maturity

| Level | What this kit provides |
|---|---|
| 1 Advisory | `SKILL.md`, `AGENTS.md`, references |
| 2 Development-time | Security tests and `make gate` |
| 3 Runtime prevention | Control plane, default-deny policy, model and tool gateways |
| 4 Defense in depth | Identity binding, sandbox, audit chain, incident response |

A skill cannot guarantee model behavior. A CI gate cannot authorize
every production action. A policy engine cannot protect a path that
bypasses it. Use all four levels.

## Attribution

Credit for related prior work is recorded in
[ATTRIBUTION.md](ATTRIBUTION.md).
