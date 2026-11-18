# Lab Verification — Reproducible Evidence Packs

This directory contains **self-contained lab environments** and **verification reports** for specific vulnerability classes. Each pack proves a vulnerability class is real, shows the exact exploit conditions, and provides a runnable test fixture.

---

## Purpose

- **Reproducibility** — Every vulnerability class claimed in hunt agents has a runnable lab
- **Evidence packs** — For bug reports: include the lab config + PoC to prove impact
- **Regression testing** — CI runs these to verify hunt agent methodology hasn't regressed
- **Teaching** — New researchers can run the lab to understand the bug class

---

## Structure

```
docs/verification/
├── *.md                          # Verification reports (methodology + findings)
├── *-lab/                        # Runnable lab fixtures (Docker/Flask apps)
│   ├── app.py                    # Vulnerable application source
│   ├── Dockerfile                # Container definition
│   └── docker-compose.yml        # Multi-service setups (nginx, origin, etc.)
├── phase3-playwright/            # Browser automation test fixtures
│   ├── target_app.py             # Test app for browser MCP tools
│   └── harness.py                # Test runner
└── *.md                          # Phase-specific verification docs
```

---

## Lab Fixtures (Runnable)

Each `*-lab/` directory is a **complete, runnable environment**:

| Lab | Vulnerability Class | Run Command |
|-----|---------------------|-------------|
| `phase2e-lab/` | JWT + GraphQL race condition | `python3 app.py` (Flask on :5000) |
| `phase2f-lab/` | SSTI + OAuth + File Upload | `python3 app.py` (Flask on :5000) |
| `phase2g-lab/` | SAML + MFA + XXE | `python3 app.py` (Flask on :5000) |
| `phase2h-lab/` | HTTP Smuggling + Cache Poisoning | `docker-compose up` (nginx + origin) |
| `phase2i-lab/` | LLM ATO (mock LLM) | `python3 app.py` (Flask on :5000) |
| `hardened-lab/` | FP reduction discipline test | `python3 app.py` (Flask on :5000) |
| `phase3-playwright/` | Browser MCP tool verification | `python3 harness.py` |

**All labs are MIT-licensed** — copy, modify, ship in bug reports.

---

## Verification Reports

Each `.md` file documents a verified vulnerability chain:

| File | Classes Verified | Key Finding |
|------|------------------|-------------|
| `phase2e-jwt-graphql-race.md` | JWT confusion, GraphQL race | Race on token minting → auth bypass |
| `phase2f-ssti-oauth-fileupload.md` | SSTI, OAuth, File Upload | SSTI in template → RCE via file upload |
| `phase2g-saml-mfa-xxe.md` | SAML, MFA, XXE | XXE in SAML AssertionConsumerService |
| `phase2h-smuggling-cachepoison.md` | HTTP Smuggling, Cache Poisoning | CL.TE + cache key injection |
| `phase2i-llm-ato.md` | LLM ATO | Prompt injection → account takeover |
| `phase2j-cloud-localstack.md` | Cloud metadata SSRF | LocalStack IMDS simulation |
| `spring-cve-2022-22963.md` | Spring Cloud Function SpEL RCE | Verified CVE reproduction |
| `apache-cve-2021-41773.md` | Apache Path Traversal | Verified CVE reproduction |
| `jenkins-cve-2024-23897.md` | Jenkins CLI RCE | Verified CVE reproduction |
| `recon-hackerone-vdp.md` | Recon methodology | HackerOne VDP live test |
| `juice-shop-2026-05-15.md` | OWASP Juice Shop | Full app verification |
| `hardened-lab-discipline-rules.md` | FP reduction rules | Discipline methodology |

---

## How to Use

### Run a Lab

```bash
# Simple Flask labs
cd docs/verification/phase2g-lab
python3 app.py
# → http://localhost:5000 (vulnerable SAML endpoint)

# Docker labs (multi-service)
cd docs/verification/phase2h-lab
docker-compose up
# → nginx on :8080, origin on :9000 (smuggling test)

# Browser test harness
cd docs/verification/phase3-playwright
python3 harness.py
# → Runs browser MCP tool verification
```

### Include in Bug Report

```markdown
## Reproduction

1. Deploy lab: `cd docs/verification/phase2g-lab && python3 app.py`
2. Send payload: `curl -X POST ...`
3. Observe: XXE OOB callback to interactsh

The lab source is MIT-licensed — include `app.py` in the report.
```

### CI Regression

```bash
# In .github/workflows/ci.yml
- name: Run verification labs
  run: |
    python3 scripts/tests/test-phase-gate.sh
    # Or specific lab:
    cd docs/verification/phase2h-lab && docker-compose up --abort-on-container-exit
```

---

## Design Principles

1. **Minimal source** — Each lab app is ~150-250 lines; vulnerability shape is auditable in one read
2. **No external deps** — Flask + stdlib only (except Docker labs for nginx/origin)
3. **MIT licensed** — Ship freely in bug reports
4. **Phase-numbered** — Matches the pipeline phase where the class is hunted
5. **Reproducible** — Same lab used for development, verification, and reporting

---

## Adding a New Verification Pack

1. Create `docs/verification/phase{X}{Y}-lab/` with `app.py` + `Dockerfile` (if needed)
2. Write `docs/verification/phase{X}{Y}-<class>.md` with:
   - Vulnerability class
   - Exact exploit conditions (what makes it work vs fail)
   - Lab run instructions
   - Verification evidence (logs, screenshots, OOB callbacks)
3. Reference from relevant hunt agent: `Verified in docs/verification/phase2g-saml-mfa-xxe.md`
4. Add to this index table

---

*Total size: ~300K (all source + docs). All MIT-licensed.*