"""Meta-tests on `seif-skills` SKILL.md — invariants required by the contract.

SKILL.md is the skill manifest consumed by Claude Code, Cursor, Codex, Gemini,
and other AI agents (`feedback_cross_agent_skill_md_no_adapter`). These tests
validate its structural and contractual invariants without executing the skill
itself.

Auto-skip when SEIF_SKILL_PATH is unset or the file is missing.
"""

from __future__ import annotations

import re

import pytest

pytestmark = [pytest.mark.needs_skill]


# ---------------------------- structural invariants ----------------------


def test_skill_md_starts_with_frontmatter(skill_md_text):
    """SKILL.md MUST open with YAML front-matter (---\\n...\\n---)."""
    assert skill_md_text is not None
    assert skill_md_text.startswith("---\n"), (
        "SKILL.md must start with `---\\n` front-matter delimiter"
    )
    closing = skill_md_text.find("\n---", 4)
    assert closing > 0, "SKILL.md front-matter missing closing `---`"


def test_skill_md_declares_name_and_description(skill_md_text):
    """Front-matter MUST declare `name:` and `description:` keys."""
    assert skill_md_text is not None
    end = skill_md_text.find("\n---", 4)
    fm = skill_md_text[4:end] if end > 0 else ""
    assert re.search(r"^name:\s*\S", fm, re.MULTILINE), "SKILL.md front-matter missing `name:`"
    assert re.search(r"^description:\s*\S", fm, re.MULTILINE), (
        "SKILL.md front-matter missing `description:`"
    )


def test_skill_md_references_v1_sign_endpoint(skill_md_text):
    """Skill body MUST mention POST /v1/sign so an agent knows where signing lives."""
    assert skill_md_text is not None
    assert "/v1/sign" in skill_md_text, "SKILL.md body must reference /v1/sign endpoint"


def test_skill_md_references_x_seif_client_header(skill_md_text):
    """Skill body MUST instruct agents to set X-Seif-Client header (spec §2.3)."""
    assert skill_md_text is not None
    assert "X-Seif-Client" in skill_md_text, (
        "SKILL.md must instruct agents to set X-Seif-Client header"
    )


# ---------------------------- contract size sanity -----------------------


def test_skill_md_is_not_empty(skill_md_text):
    """Sanity: SKILL.md is more than just the front-matter."""
    assert skill_md_text is not None
    end = skill_md_text.find("\n---", 4)
    body = skill_md_text[end + 4 :] if end > 0 else ""
    # Strip whitespace; need at least a paragraph (50+ chars).
    assert len(body.strip()) >= 50, "SKILL.md body is suspiciously short (<50 chars)"


def test_skill_md_size_within_budget(skill_md_text):
    """Skill files >50KB tend to blow context windows; warn early."""
    assert skill_md_text is not None
    size_kb = len(skill_md_text.encode("utf-8")) / 1024
    assert size_kb < 50, (
        f"SKILL.md is {size_kb:.1f}KB — over the 50KB soft cap; consider splitting"
    )
