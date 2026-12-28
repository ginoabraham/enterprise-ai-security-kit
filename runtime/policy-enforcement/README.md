# Policy enforcement

The native engine loads `policies/tool-allowlist.yaml` and denies by
default.

`policies/agent-authorization.rego` is the OPA equivalent. Use
`adapters.opa.evaluate` when an OPA server is available. If OPA fails,
deny the action.

Required input fields for `enterprise.agent.authz.allow`: `token.valid`,
`kill_switch`, `session.tenant_id`, `session.scopes`,
`session.max_amount_cents`, `resource.tenant_id`, `tool.admin`,
`tool.scopes`, `tool.amount_cents`, `tool.max_amount_cents`, and
(when `tool.arguments` is present) `tool.allowed_arguments`.
