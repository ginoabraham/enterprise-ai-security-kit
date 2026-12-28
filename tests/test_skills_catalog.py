from __future__ import annotations

import re
from pathlib import Path

import yaml

from enterprise_ai_security.control_plane import ControlPlane
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.policy import ALLOWED_AUTONOMY_LEVELS

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"
THIRD_PARTY = SKILLS / "third-party"
POLICY = ROOT / "policies" / "tool-allowlist.yaml"
SECRET = "enterprise-ai-security-test-secret-key"


def _frontmatter(path: Path) -> dict[str, object]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} missing YAML frontmatter start"
    parts = text.split("---", 2)
    assert len(parts) >= 3, f"{path} missing YAML frontmatter end"
    parsed = yaml.safe_load(parts[1])
    assert isinstance(parsed, dict), f"{path} frontmatter must be a mapping"
    return parsed


def test_master_skill_links_all_exist() -> None:
    master = (SKILLS / "enterprise-ai-security" / "SKILL.md").read_text(encoding="utf-8")
    referenced = re.findall(r"`(skills/[^`]+SKILL\.md)`", master)
    assert len(referenced) >= 19
    for rel in referenced:
        assert (ROOT / rel).is_file(), f"missing skill referenced by SKILL.md: {rel}"


def test_all_skills_have_valid_frontmatter_and_safe_tools() -> None:
    skill_files = sorted(SKILLS.rglob("SKILL.md"))
    assert len(skill_files) == 20
    forbidden_tools = {"Bash", "WebFetch", "Agent"}
    for path in skill_files:
        fm = _frontmatter(path)
        for key in ("name", "description", "license"):
            val = fm.get(key)
            assert isinstance(val, str) and val.strip(), f"{path} missing {key}"
        allowed = fm.get("allowed-tools")
        if isinstance(allowed, str):
            tokens = {tok.strip() for tok in allowed.split(",")}
            assert not (tokens & forbidden_tools), f"{path} pre-approves risky tools: {tokens & forbidden_tools}"


def test_vendored_sources_have_license_and_pinned_sha() -> None:
    vendor_dirs = sorted(p for p in THIRD_PARTY.iterdir() if p.is_dir())
    assert {p.name for p in vendor_dirs} == {
        "owasp-secure-agent-playbook",
        "securityskills",
        "genai-security-advisor",
    }
    sha_pattern = re.compile(r"\b[0-9a-f]{40}\b")
    for vendor in vendor_dirs:
        assert (vendor / "LICENSE").is_file() or (vendor / "LICENSE.md").is_file(), f"{vendor} missing LICENSE"
        upstream = vendor / "UPSTREAM.md"
        assert upstream.is_file(), f"{vendor} missing UPSTREAM.md"
        assert sha_pattern.search(upstream.read_text(encoding="utf-8")), f"{vendor} UPSTREAM.md missing pinned SHA"


def test_no_sharealike_data_or_broken_links_in_vendored_skills() -> None:
    assert not list(THIRD_PARTY.rglob("corpus"))
    assert not list(THIRD_PARTY.rglob("data"))
    assert not list(THIRD_PARTY.rglob("*.py"))

    # Verify OWASP play/template references resolve inside each plugin folder.
    owasp = THIRD_PARTY / "owasp-secure-agent-playbook"
    for plugin in ("ai-security-skills", "code-security-skills"):
        plugin_dir = owasp / plugin
        for skill in (plugin_dir / "skills").glob("*/SKILL.md"):
            text = skill.read_text(encoding="utf-8")
            for rel in re.findall(r"`((?:plays|templates)/[^`]+\.md)`", text):
                assert (plugin_dir / rel).is_file(), f"{skill} references missing {rel}"

    # Verify SecuritySkills relative schema links resolve.
    ss = THIRD_PARTY / "securityskills"
    for skill in (ss / "skills" / "ai-security").glob("*/SKILL.md"):
        text = skill.read_text(encoding="utf-8")
        for rel in re.findall(r"\((\.\./\.\./\.\./schemas/[^)]+)\)", text):
            assert (skill.parent / rel).resolve().is_file(), f"{skill} broken schema link {rel}"


def test_autonomy_levels_yaml_matches_runtime_constant() -> None:
    raw = yaml.safe_load((ROOT / "policies" / "autonomy-levels.yaml").read_text(encoding="utf-8"))
    assert isinstance(raw, dict) and isinstance(raw.get("levels"), dict)
    assert set(raw["levels"].keys()) == set(ALLOWED_AUTONOMY_LEVELS)


def test_control_plane_accepts_public_model_callable() -> None:
    issuer = TokenIssuer(SECRET)
    plane = ControlPlane(
        policy_path=POLICY,
        issuer=issuer,
        model=lambda prompt: f"custom:{len(prompt)}",
    )
    token = issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["records:read"],
        max_amount_cents=0,
        spiffe_id="spiffe://example.local/ns/agents/sa/agent-a",
        run_id="run-model",
    )
    assert plane.complete(token, model_id="mock", user_text="hello") == "custom:5"
