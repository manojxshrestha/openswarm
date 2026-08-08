#!/usr/bin/env python3
"""Inline a hunt-* agent's SKILL.md body into its agent file so the skill
becomes part of the agent's system prompt (no runtime Read).

Usage:
    python3 scripts/inline_skills.py hunt-xss          # inline one agent
    python3 scripts/inline_skills.py --all             # inline every loader agent

The SKILL.md files are the source of truth and are always left untouched.
"""

import re
import sys
from pathlib import Path

AGENTS_DIR = Path(".opencode/agents")
SKILLS_DIR = Path("skills")

STEP0_RE = re.compile(r"^## Step 0.*?(?=^## (?:Prompt Injection Protection|Structured Reasoning))", re.MULTILINE | re.DOTALL)


def inline_agent(skill_dir: str) -> bool:
    agent_path = AGENTS_DIR / f"{skill_dir}.md"
    skill_path = SKILLS_DIR / skill_dir / "SKILL.md"
    if not agent_path.exists():
        print(f"  [SKIP] {skill_dir}: no agent file")
        return False
    if not skill_path.exists():
        print(f"  [SKIP] {skill_dir}: no skill file")
        return False
    # idempotence: already inlined
    if "## Skill Methodology (Inlined from" in agent_path.read_text(encoding="utf-8"):
        print(f"  [SKIP] {skill_dir}: already inlined")
        return False

    agent = agent_path.read_text(encoding="utf-8")
    skill = skill_path.read_text(encoding="utf-8")

    # --- split agent frontmatter ---
    parts = agent.split("---", 2)
    if len(parts) < 3:
        print(f"  [WARN] {skill_dir}: no agent frontmatter")
        return False
    frontmatter = parts[1]
    body = parts[2]

    # --- remove Step 0 loader block (heading -> next structural heading) ---
    new_body, n = STEP0_RE.subn("\n", body)
    if n == 0:
        print(f"  [WARN] {skill_dir}: no Step 0 block found")
    # fix Gate-0 reference in Identity block
    new_body = new_body.replace(
        "Every impact claim must still clear Gate 0 in SKILL.md before being\nreported.",
        "Every impact claim must still clear Gate 0 in the inlined Skill\nMethodology below before being reported.",
    )
    new_body = new_body.replace(
        "Every impact claim must still clear Gate 0 in SKILL.md before being reported.",
        "Every impact claim must still clear Gate 0 in the inlined Skill Methodology below before being reported.",
    )

    # --- strip skill frontmatter + READ COMPLETENESS banner, keep END-OF-SKILL ---
    sparts = skill.split("---", 2)
    if len(sparts) >= 3:
        skill_body = sparts[2]
    else:
        skill_body = skill
    skill_body = re.sub(
        r"^> ## READ COMPLETENESS \(MANDATORY\)\n.*?(?=^# |^## )", "", skill_body, flags=re.MULTILINE | re.DOTALL
    ).strip()

    new_text = "---" + frontmatter + "---\n" + new_body.rstrip() + "\n\n## Skill Methodology (Inlined from skills/" + skill_dir + "/SKILL.md)\n\n" + skill_body.rstrip() + "\n"
    agent_path.write_text(new_text, encoding="utf-8")
    print(f"  [OK] {skill_dir} -> inlined ({len(new_text.splitlines())} lines)")
    return True


def main() -> None:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)
    if args == ["--all"]:
        targets = sorted(p.stem for p in AGENTS_DIR.glob("hunt-*.md"))
    else:
        targets = args
    done = 0
    for t in targets:
        if inline_agent(t):
            done += 1
    print(f"\nInlined {done} agent(s).")


if __name__ == "__main__":
    main()