"""Development-time release gate. Mandatory files and security tests must pass."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REQUIRED_PATHS = (
    "LICENSE",
    "NOTICE",
    "ATTRIBUTION.md",
    "THIRD_PARTY_NOTICES.md",
    "AGENTS.md",
    "SECURITY.md",
    "skills/README.md",
    "skills/enterprise-ai-security/SKILL.md",
    "skills/kit-runtime-integration/SKILL.md",
    "skills/kit-human-approval/SKILL.md",
    "skills/kit-identity-delegation/SKILL.md",
    "skills/kit-secure-rag/SKILL.md",
    "skills/kit-sandbox-operations/SKILL.md",
    "skills/kit-nist-atlas-review/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/LICENSE.md",
    "skills/third-party/owasp-secure-agent-playbook/UPSTREAM.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agent-security-audit/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/llm-risk-assess/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agentic-ai-risk-assess/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/mcp-server-review/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/prompt-injection-test/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/multi-agentic-threat-model/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/ai-security-verification/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/agent-security-audit.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/agentic-ai-risk-assess.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/ai-security-verification.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/llm-risk-assess.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/mcp-server-review.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/multi-agentic-threat-model.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/prompt-injection-testing.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/templates/finding.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/templates/report.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/secrets-scan/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/sca-audit/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/code-review-security/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/plays/code-review-security.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/plays/sca-audit.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/plays/secrets-scan.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/templates/finding.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/templates/report.md",
    "skills/third-party/securityskills/LICENSE",
    "skills/third-party/securityskills/UPSTREAM.md",
    "skills/third-party/securityskills/schemas/finding.schema.json",
    "skills/third-party/securityskills/skills/ai-security/prompt-injection/SKILL.md",
    "skills/third-party/securityskills/skills/ai-security/ai-data-privacy/SKILL.md",
    "skills/third-party/securityskills/skills/ai-security/model-supply-chain/SKILL.md",
    "skills/third-party/genai-security-advisor/LICENSE",
    "skills/third-party/genai-security-advisor/UPSTREAM.md",
    "skills/third-party/genai-security-advisor/SKILL.md",
    "policies/tool-allowlist.yaml",
    "policies/agent-authorization.rego",
    "policies/human-approval-policy.yaml",
    "policies/data-classification.yaml",
    "policies/delegation-policy.yaml",
    "governance/control-matrix.yaml",
    "governance/risk-register.yaml",
    "runtime/secure-rag/authorization-model.fga",
    "runtime/model-gateway/agentgateway.yaml",
)


def check_required_files(root: Path) -> list[str]:
    missing = [path for path in REQUIRED_PATHS if not (root / path).is_file()]
    license_path = root / "LICENSE"
    license_text = license_path.read_text(encoding="utf-8") if license_path.is_file() else ""
    if "MIT License" not in license_text:
        missing.append("LICENSE missing MIT License marking")
    return missing


def run_security_tests(root: Path) -> int:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "tests", "security-tests", "-q"],
        cwd=root,
        check=False,
    )
    return completed.returncode


def default_root() -> Path:
    packaged = Path(__file__).resolve().parents[2]
    if (packaged / "LICENSE").is_file():
        return packaged
    return Path.cwd()


def main(root: Path | None = None) -> int:
    root = default_root() if root is None else root
    missing = check_required_files(root)
    if missing:
        print("release gate failed; missing:")
        for item in missing:
            print(f"  - {item}")
        return 1
    return run_security_tests(root)


if __name__ == "__main__":
    raise SystemExit(main())
