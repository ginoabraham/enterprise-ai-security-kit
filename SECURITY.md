# Security policy

## Reporting

Report suspected vulnerabilities in this kit privately to the
repository owner. Do not open a public issue that includes exploit
details, tokens, or customer data.

## Supported controls

The runtime fails closed. A missing session token, an unknown tool, a
policy evaluation error, a tenant mismatch, or a denied model
identifier blocks the action and writes an audit event.

## Out of scope for this starter kit

- Independent penetration testing of upstream frameworks
- Production SPIRE, OPA, OpenFGA, Agentgateway, or NeMo deployments
- Certification against OWASP AISVS, MAESTRO, or the OWASP Agentic Top 10

Those integrations are documented so an enterprise can attach them.
The default local runtime is a reference enforcement path, not a
certified production control plane.
