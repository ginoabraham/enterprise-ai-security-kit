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
- A fail-closed control plane for identity, tools, models, RAG, delegation, sandboxing, and audit
- Default-deny policies, including an OPA Rego policy
- Security tests for injection, leakage, privilege escalation, unauthorized tools, cross-tenant access, and delegation
- Governance files: risk register, control matrix, production readiness, incident response
- Examples for LangGraph, OpenAI Agents, Claude SDK, Microsoft Agent Framework, CrewAI, and MCP servers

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
2. Copy `policies/tool-allowlist.yaml` and replace the sample tools with
   the project's real tools, scopes, and integer amount limits.
3. Put `skills/enterprise-ai-security/SKILL.md` where the project's agent
   can load it, and follow that skill before changing agent code.
4. Issue a short-lived session token for each agent run. Bind the token
   to the subject, agent, tenant, SPIFFE ID, scopes, and run ID.
5. Register every tool on `ControlPlane` and call tools only through
   `invoke_tool` or `govern()`. Do not give the agent a direct tool handle.
6. Send model calls through `complete()`, and retrieve documents through
   `retrieve()` or `retrieve_for_model()` before they reach a model.
7. Keep monetary values as integer cents. Floats, strings, and negative
   amounts are denied.
8. Run `make test` and `make gate` in CI. A release fails closed if the
   security tests or required policy files are missing.

```python
from pathlib import Path

from enterprise_ai_security import ControlPlane
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.models import ToolCall

issuer = TokenIssuer("replace-this-with-a-32-char-secret!!")
plane = ControlPlane(policy_path=Path("policies/tool-allowlist.yaml"), issuer=issuer)

def get_record(_claims, arguments):
    return {"record_id": arguments["record_id"]}

plane.register_tool("get_record", get_record)
token = issuer.issue(
    subject="user-a",
    agent_id="agent-a",
    tenant_id="tenant-a",
    scopes=["records:read"],
    max_amount_cents=50000,
    spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
    run_id="run-1",
)
decision, result = plane.invoke_tool(
    token,
    ToolCall(name="get_record", arguments={"record_id": "REC-1"}),
)
```

Framework examples live in `examples/`. Optional OPA, OpenFGA, SPIRE,
NeMo, and Agentgateway adapters are under `src/enterprise_ai_security/adapters/`
and `runtime/`. Use them only after the local control plane is on the
execution path.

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
