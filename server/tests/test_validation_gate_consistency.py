"""Doc-lint: the validation gate must be described consistently as 11 questions.

Regression test for OSS-016 — the pipeline docs, the phase script, the
``/validate`` command, the ``validate`` agent, and ``PHASE_NAMES`` previously
disagreed (7 vs 10 vs 11 questions). The canonical gate is 11 questions.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# Files that define or reference the canonical validation gate.
GATE_FILES = [
    REPO / "docs" / "pipeline.md",
    REPO / "docs" / "phases" / "validate.md",
    REPO / ".opencode" / "commands" / "validate.md",
    REPO / ".opencode" / "agents" / "validate.md",
    REPO / "scripts" / "tools" / "phase-validate.sh",
]

STALE = ("7-Question Gate", "10-Question Gate")
CANONICAL = "11-Question Gate"


def test_gate_files_use_canonical_name():
    for path in GATE_FILES:
        text = path.read_text(encoding="utf-8")
        assert CANONICAL in text, f"{path} does not mention {CANONICAL!r}"
        for stale in STALE:
            assert stale not in text, f"{path} still references {stale!r}"


def test_pipeline_gate_lists_all_eleven_questions():
    text = (REPO / "docs" / "pipeline.md").read_text(encoding="utf-8")
    for n in range(1, 12):
        assert f"Q{n}:" in text, f"docs/pipeline.md is missing Q{n}"


def test_phase_script_prints_all_eleven_questions():
    text = (REPO / "scripts" / "tools" / "phase-validate.sh").read_text(encoding="utf-8")
    for n in range(1, 12):
        assert f'echo "Q{n}:' in text, f"phase-validate.sh is missing Q{n}"


def test_phase_names_label_is_canonical():
    import server_data

    assert "11-Question Gate" in server_data.PHASE_NAMES[11]
