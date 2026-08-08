"""Shared resolver for the openswarm skills sources.

Raw skill methodology files do not live in this repo. Tools that need skill
content (regeneration, linting, CVE indexing) resolve them from
`$OPENSWARM_SKILLS` — an explicit path to a checkout containing
`skills/<name>/SKILL.md`.

Returns None when no checkout is configured so callers can degrade gracefully.
"""

import os
from pathlib import Path


def skills_dir() -> Path | None:
    env = os.environ.get("OPENSWARM_SKILLS", "")
    if env and Path(env).exists():
        return Path(env)
    return None


def skills_dir_or_prompt(label: str = "skills") -> Path:
    d = skills_dir()
    if d is not None:
        return d
    raise FileNotFoundError(
        f"skills sources not found (needed for {label}). "
        "Set $OPENSWARM_SKILLS to a path containing skills/<name>/SKILL.md."
    )