# Microsoft Agent Governance Toolkit (optional adapter)

Pattern guide (not a standalone runnable app). This directory covers
wrapping tools with the optional Microsoft Agent Governance Toolkit
(`agent-governance-toolkit` / `agentmesh`) adapter rather than direct
Microsoft Agent Framework SDK hosting.

If `agent-governance-toolkit` is installed under its MIT license, use
`enterprise_ai_security.adapters.agt.govern_with_agt`. Otherwise use
the kit's native `govern()` wrapper.

When pairing this kit with Microsoft Agent Framework, wrap every tool
registered with the framework using `govern()` (or `govern_with_agt`
when installed). Pin the toolkit version—its policy engine interfaces
have changed across releases.
