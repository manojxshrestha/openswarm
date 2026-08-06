# Skill-Read Completeness — The Truncation Guard

How the openswarm skills (all 77: 75 `hunt-*` + `osint-methodology` + `bb-local-toolkit`)
are protected against the ~50 KB skill-file read cap, and how to apply the same fix to
**any future skill file** that grows large.

> **Why "77" and not "75" or "130"?** The repo has **130** `SKILL.md` files in total.
> The truncation guard is applied to **77** of them: the **75** `hunt-*/SKILL.md` files,
> plus **`osint-methodology`** (93 KB — over the cap, loaded by the hunt workflow) and
> **`bb-local-toolkit`** (71 KB — borderline, also loaded by hunt agents). The other **53**
> skill files (all `waf-bypass-*`, `waf-evasion-*`, `web2-*`, `web3-audit`, and the
> pipeline/utility agents) are small or not part of the hunt dispatch flow, so they were
> left untouched. The same guard can be applied to them later via Prompt B below — just
> extend the file globs to include those directories.

---

## The Problem

The agent runtime reads `SKILL.md` with a tool that **caps output at ~50 KB**. Any skill
file larger than that is shown truncated, and the reader stops at the cutoff — silently.

Before the fix, a truncated read looked exactly like a successful one. An agent running
`hunt-rce` would load the first ~884 lines of a 1,654-line file and never see the payload
tables, root causes, or citations that live near the bottom.

### How big is too big?

Measured at the time of the fix (commits `2163cb3`, `d39ba24`, `d73b8a5`):

| Size | Files |
|---|---|
| > 50 KB (WILL truncate) | `hunt-xss` (242 KB), `hunt-rce` (109 KB), `osint-methodology` (93 KB), `hunt-business-logic` (74 KB), `hunt-idor` (70 KB) — plus several others between 50–70 KB |
| ~50 KB (borderline) | files near the cap can truncate at any time if they grow a little |
| < 50 KB (safe today) | everything else — but they can cross the line when edited |

Any file near the 50 KB line is a candidate. This is why the guard is on **all** skill
files, not just the big five.

---

## The Fix — Three Parts

### 1. READ-COMPLETENESS BANNER (top of file)

Inserted immediately after the closing `---` of the YAML frontmatter:

```markdown
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.
```

The `>` blockquote is deliberate: it does NOT add a `##`-heading (section counts are
unchanged) and it does not alter YAML parsing.

### 2. END-OF-SKILL MARKER (bottom of file)

Appended as the very last line:

```html
<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->
```

This is the single source of truth for "did I read everything?" If an agent can see this
marker, the full file was loaded. If it cannot, the read was truncated.

### 3. AGENT-LEVEL GATE (`.opencode/agents/hunt-<name>.md`)

Every hunt agent template (all 74; `hunt-dispatch` is excluded because its skill is
inlined) has a gate block inserted right before the "On successful load" instruction:

```markdown
Before writing the load note: confirm you reached the `END-OF-SKILL` marker at the
bottom of `skills/<your-agent-id>/SKILL.md`. If the file was truncated (marker not
seen), continue reading with `offset`/`limit` until you reach it. Only then set
`skill_loaded: true` — a truncated read is NOT a successful load.
```

`_hunt_workflow.md` Step 0 carries the same gate for agents that use the shared workflow:

```markdown
> **Read-completeness gate:** before proceeding, confirm you reached the `END-OF-SKILL`
> marker at the bottom of `skills/hunt-<your-agent-id>/SKILL.md`. If the file was
> truncated (marker not seen), continue reading with `offset`/`limit` until you reach
> it. Only then set `skill_loaded: true` — a truncated read is NOT a successful load.
```

### 4. CONTENTS TOC (only for the 5 largest, ~70 KB+)

The five files near/over 70 KB also carry a `### Contents` block right after the banner,
listing every `##` section with its real line number so the reader can jump directly to
the section it needs instead of re-reading from the top:

```markdown
### Contents
- `## Crown Jewel Targets` — ~L28
- `## Attack Surface Signals` — ~L48
- `## Step-by-Step Hunting Methodology` — ~L133
- ...
```

- `###` (not `##`) so it does not count as a methodology section.
- Only the 5 largest get a TOC. Small files skip it (verified: `hunt-soap` ~3.9 KB has no TOC).

---

## When to Apply This to a Future Skill File

Re-run the guard whenever:

1. You **create** a new `skills/hunt-<name>/SKILL.md` (or any skill file).
2. You **edit** an existing skill file and push it over ~50 KB (or over ~70 KB — then it
   also needs a TOC).
3. You **verify** the repo after a bulk change.

There are two copies of the prompt below — one applies the whole guard to a single new
file, one audits the whole `skills/` tree. Paste the relevant one into any AI agent
(including a fresh `opencode` session) with no other context needed.

---

## Copy-Paste Prompt A — Apply to One New/Edited Skill File

```
You are hardening the skill file at `skills/<name>/SKILL.md` against the ~50 KB
read-cap truncation problem.

BACKGROUND: the runtime's file reader caps output at ~50 KB and silently truncates
larger files. Every skill file must carry a READ-COMPLETENESS banner at the top and an
END-OF-SKILL marker at the bottom so an agent can detect and recover from truncation.
Files over ~70 KB must additionally carry a `### Contents` TOC with real line numbers.

DO ALL OF THE FOLLOWING to `skills/<name>/SKILL.md`:

1. If the YAML frontmatter does not already contain these keys, add them:
   name: <name>
   description: <one-line description>

2. IMMEDIATELY after the closing `---` of the frontmatter, insert exactly:

   > ## READ COMPLETENESS (MANDATORY)
   > This file may exceed the ~50 KB reader limit and be shown truncated.
   > If the content below stops abruptly (or you cannot see the END-OF-SKILL
   > marker at the bottom), continue reading from the cutoff via `offset`/`limit`
   > until you reach that marker. Never test/payload/report before you have seen it.

3. At the very END of the file, append exactly this line as the last line
   (an HTML comment, so it does not render in markdown preview):

   <!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->

4. If the file is larger than ~70 KB (or will be after this edit), ALSO insert a
   `### Contents` block directly under the banner. Populate it by scanning the file
   with `grep -n '^## '` and generating one bullet per section, EXACTLY in this
   format (use `~L<number>`, keep the file's actual section headings verbatim):

   ### Contents
   - `## <First Section Heading>` — ~L<line>
   - `## <Second Section Heading>` — ~L<line>
   ...

   The TOC must use `###` (NOT `##`) so it does not count as a section.

5. Do NOT touch the body sections themselves (no reordering, no rewording).

6. VERIFY before finishing:
   a. `grep -c '^> ## READ COMPLETENESS' skills/<name>/SKILL.md`  -> 1
   b. `grep -c '^<!-- END-OF-SKILL' skills/<name>/SKILL.md`      -> 1
   c. If a TOC was added: re-run the `grep -n '^## '` and confirm EVERY TOC line
      number matches its actual heading line, and that `### Contents` is NOT itself
      matched by `grep -n '^## '`.
   d. The file has no run of 3+ consecutive blank lines.
   e. The YAML frontmatter still parses (python3 -c "import yaml; yaml.safe_load(open('skills/<name>/SKILL.md').read().split('---')[1])").

Report the before/after file size and each verification result.
```

---

## Copy-Paste Prompt B — Audit All Skill Files (repo-wide)

```
You are auditing every skill file in `skills/` of this repo for the read-cap
truncation guard. Each of the 75 `skills/hunt-*/SKILL.md` files plus
`skills/osint-methodology/SKILL.md` and `skills/bb-local-toolkit/SKILL.md`
must have: (a) exactly one `> ## READ COMPLETENESS` banner near the top,
(b) exactly one `<!-- END-OF-SKILL v1.0` marker at the bottom, and (c) a
`### Contents` TOC if the file is over ~70 KB.

DO ALL OF THE FOLLOWING:

1. For EVERY file in `skills/hunt-*/SKILL.md` + `skills/osint-methodology/SKILL.md`
   + `skills/bb-local-toolkit/SKILL.md`:
   - `grep -c '^> ## READ COMPLETENESS'`  -> must be exactly 1
   - `grep -c '^<!-- END-OF-SKILL'`        -> must be exactly 1
   - `wc -c`                               -> if > 70000 and no `### Contents`,
     flag it as MISSING_TOC
2. For every file flagged MISSING_TOC, add the `### Contents` TOC per the exact
   format: `- \`## <Heading>\` — ~L<number>` for each `##` heading, using `###` so it
   is not counted as a section, placed directly under the READ COMPLETENESS banner.
3. Do NOT modify the body sections of any file.
4. VERIFY:
   - No file has a run of 3+ blank lines.
   - Every file with a TOC has all line numbers matching actual `##` heading lines
     (spot-check with `grep -n '^## '`).
   - The YAML frontmatter of every edited file still parses.
5. Also confirm each `hunt-*` agent template in `.opencode/agents/` (except
   `hunt-dispatch.md`) contains the gate line:
   "Only then set `skill_loaded: true` — a truncated read is NOT a successful load."
   Flag any missing.

Report a table: file, size, banner count, marker count, TOC present?, then the list
of any files you fixed or flagged.
```

---

## Verification (how we proved it works)

1. **All 77** skill files: `banner=1`, `marker=1` — confirmed by grep loop.
2. **No false hits**: the marker/banner strings do not appear inside any
   `## Disclosed Report Citations` section.
3. **Section counts unchanged**: the 11-`##` PRE-PUSH GATE still passes; the 5 TOC
   files still have their original counts (14/13/35/12/11).
4. **YAML still parses** on every file. (Note: `hunt-ntlm-info/SKILL.md` has a
   PRE-EXISTING YAML break — unquoted colon in its description — not caused by this
   fix; fix that file separately.)
5. **Live agent dispatch**:
   - `hunt-rce` (113 KB): agent hit the 50 KB cap at line 895, continued with
     `offset`/`limit` reads to line 1,654, reached END-OF-SKILL **before** any payload
     or report, and all 13 TOC line numbers matched the real headings.
   - `hunt-soap` (3.9 KB): single read reached the marker; `skill_loaded: true`
     correctly set (the gate does not block files that legitimately fit).

---

## Quick Ref

| Element | Where | Content |
|---|---|---|
| READ COMPLETENESS banner | top, after frontmatter `---` | blockquote, 5 lines (see part 1) |
| END-OF-SKILL marker | last line | `<!-- END-OF-SKILL v1.0 … -->` (see part 2) |
| Agent gate | `.opencode/agents/hunt-<name>.md` + `_hunt_workflow.md` Step 0 | set `skill_loaded: true` only after seeing the marker |
| TOC (`### Contents`) | 5 largest only (~70 KB+) | `- \`## Heading\` — ~L<line>` per section |

Committed as `2163cb3` (markers+banners), `d39ba24` (agent gates), `d73b8a5` (TOCs).
