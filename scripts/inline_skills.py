#!/usr/bin/env python3
"""Inline a hunt-* agent's SKILL.md body into its agent file so the skill
becomes part of the agent's system prompt (no runtime Read), and sync the
agent's frontmatter description to the skill's original description.

Usage:
    python3 scripts/inline_skills.py hunt-xss          # process one agent
    python3 scripts/inline_skills.py --all             # process every hunt-* agent
    python3 scripts/inline_skills.py --all --force-desc-only   # only sync descriptions

The SKILL.md files are the source of truth and are always left untouched.
"""

import re
import sys
from pathlib import Path

from lib_skills import skills_dir

AGENTS_DIR = Path(".opencode/agents")

STEP0_RE = re.compile(r"^## Step 0.*?(?=^## (?:Prompt Injection Protection|Structured Reasoning))", re.MULTILINE | re.DOTALL)


def skill_description(skill: str) -> str:
    """Extract the description from the skill's YAML frontmatter (verbatim)."""
    m = re.search(r"^---\s*\n(.*?)^---\s*\n", skill, re.MULTILINE | re.DOTALL)
    if not m:
        return ""
    fm = m.group(1)
    dm = re.search(r"^description:\s*(.+)$", fm, re.MULTILINE)
    if not dm:
        return ""
    return dm.group(1).strip()


def sync_description(agent_path: Path, desc: str) -> bool:
    """Replace the description line in the agent's frontmatter. Returns True if changed."""
    if not desc:
        return False
    text = agent_path.read_text(encoding="utf-8")
    new_text, n = re.subn(r"(?m)^description:.*$", lambda _: f"description: {desc}", text, count=1)
    if n == 1 and new_text != text:
        agent_path.write_text(new_text, encoding="utf-8")
        return True
    return False


def inline_agent(skill_dir: str, desc_only: bool = False) -> tuple[bool, bool]:
    """Returns (inlined_new, desc_updated)."""
    agent_path = AGENTS_DIR / f"{skill_dir}.md"
    skills_dir_p = skills_dir()
    skill_path = skills_dir_p / skill_dir / "SKILL.md" if skills_dir_p else None
    if not agent_path.exists():
        print(f"  [SKIP] {skill_dir}: no agent file")
        return False, False
    if not skill_path.exists():
        print(f"  [SKIP] {skill_dir}: no skill file")
        return False, False

    skill = skill_path.read_text(encoding="utf-8")
    desc = skill_description(skill)
    desc_changed = sync_description(agent_path, desc)

    already_inlined = "## Skill Methodology (Inlined from" in agent_path.read_text(encoding="utf-8")
    if desc_only:
        print(f"  {'[DESC]' if desc_changed else '[SAME]'} {skill_dir} desc synced" if desc_changed else f"  [SAME] {skill_dir} desc unchanged")
        return False, desc_changed
    if already_inlined:
        print(f"  [SKIP] {skill_dir}: already inlined (desc {'synced' if desc_changed else 'unchanged'})")
        return False, desc_changed

    agent = agent_path.read_text(encoding="utf-8")

    # --- split agent frontmatter ---
    parts = agent.split("---", 2)
    if len(parts) < 3:
        print(f"  [WARN] {skill_dir}: no agent frontmatter")
        return False, desc_changed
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
    return True, desc_changed


def main() -> None:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)
    desc_only = "--description-desc-only" in args
    desc_only = "--desc-only" in args or desc_only
    if "--all" in args:
        targets = sorted(p.stem for p in AGENTS_DIR.glob("hunt-*.md"))
    else:
        targets = [a for a in args if not a.startswith("--")]
    done = 0
    synced = 0
    for t in targets:
        inlined, desc_changed = inline_agent(t, desc_only=desc_only)
        if inlined:
            done += 1
        if desc_changed:
            synced += 1
    print(f"\nInlined {done}, desc synced {synced} agent(s).")


if __name__ == "__main__":
    main()