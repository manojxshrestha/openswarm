# Phase 4 RECON — AI Execution Playbook

Automation (`phase-recon.sh`) is **DISABLED by design**: full-pipeline runs take ~1h and block agent sessions.
Instead, the **AGENT executes these steps individually** — each finishes fast and is verified before continuing.
This mirrors the disabled script's internal sequence using the current hyphenated module names.

---

## Setup

```bash
SW="${OPENSWARM_HOME:-$HOME/openswarm}"        # never hardcode a username
TGT="$SW/engagements/recon/<target>"
cd "$SW"
mkdir -p "$TGT"/{subdomains,crawl,params,directories,vhost,evidence}
```

---

## Rules for the Agent

- **One step at a time**; check outputs exist before proceeding.
- **Per-command timeout ~300s**; never launch the whole chain unattended.
- **Scope guard** (`_scope_guard`) aborts automatically if target unregistered.
- **Curated artifacts are authoritative**: if `params/param-urls.txt` or `api-candidates.txt` already exist (operator pipeline), **SKIP regeneration**.
- **Throttle**: no parallel crawler storms unless operator approves.

---

## Execution Convention (Token-Saving Protocol)

**Long-running / high-volume scans** (content-discovery, crawlers, fuzzers — anything >~30s or >1k requests):

1. **AGENT** presents the exact copy-paste command block(s).
2. **OPERATOR** runs them (parallel terminals welcome).
3. **AGENT** verifies by **READING RESULT FILES ON DISK** — never by asking the operator to paste raw scan output.

**Quick checks** (<30s, tiny output): agent may just run them directly.

**Rationale**: keeps multi-MB scan chatter out of the conversation entirely.

---

## Mode Variants

| Mode | Behavior |
|------|----------|
| **CONSULT** (interactive) | Use the protocol above verbatim — operator is present at every gate and runs heavy blocks personally. |
| **AUTOPILOT** (unattended) | No operator exists — the AGENT executes **EVERY** step itself, sequentially, with these adjustments:<br/>- Per-command timeout ~300s (fits agent command windows)<br/>- Stream only `tail` summaries into context; full output goes to files<br/>- Permission gates collapse into logged internal decisions (still scope-guarded, still throttled, still fail-closed on evidence) |

> **Never launch the whole chain as one background job** — that is exactly the monolith pattern `phase-recon.sh` was disabled for.

---

## Step 4a — Subdomain Enumeration

```bash
bash "$SW/scripts/tools/subdomain-enum.sh" <target>
```

→ Expect: `subdomains/{https-subs.txt, alive-domains.txt, httpx-raw.txt}`

**Verify:**

```bash
wc -l "$TGT"/subdomains/*.txt
# https-subs empty? seed: echo https://<target> > subdomains/https-subs.txt
```

---

## Step 4a5 — DNS Bruteforce

```bash
bash "$SW/scripts/tools/dns-bruteforce.sh" <target>
```

→ `subdomains/puredns-subdomains.txt` + stages hosts in `subdomains/dns-vhost.txt`
(live HTTPS URLs are staged too when `httpx` is available).

**Does NOT merge** into `alive-domains.txt` / `https-subs.txt` — see **Step 4d2**.

---

## Step 4b — Crawlers (pick one OR run sequentially; waymore is slowest)

```bash
bash "$SW/scripts/tools/web-gospider.sh" <target>
bash "$SW/scripts/tools/web-katana.sh" <target>
bash "$SW/scripts/tools/web-waymore.sh" <target>     # historical URLs; can exceed 10min — warn operator first
```

**Merge:**

```bash
{
  find "$TGT/crawl/gooutput" -type f -exec cat {} + ;
  find "$TGT/crawl" -maxdepth 2 \( -name '*.txt' -o -name '*.json' \) -type f -exec cat {} + ;
} \
| grep -hoE 'https?://[^"<> ]+' | sort -u > "$TGT/crawl/merged-crawl.txt"

cp "$TGT/crawl/merged-crawl.txt" "$TGT/crawl/crawledurls.txt"
```

---

## Step 4c — Host Filter (MANDATORY Gate)

```bash
bash "$SW/scripts/tools/extracturls.sh" -f "$TGT/crawl" -d <target>
```

**Then re-verify:** every URL host ends with an in-scope suffix. Drop strays now.

---

## Step 4d — Recon Modules (each standalone)

```bash
bash "$SW/scripts/tools/cariddi-scan.sh" <target>
bash "$SW/scripts/tools/vhost-fuzz.sh" <target>
bash "$SW/scripts/tools/zone-transfer.sh" <target>
bash "$SW/scripts/tools/github-dork.sh" <target>
bash "$SW/scripts/tools/s3-buckets.sh" <target>
```

---

## Step 4d2 — DNS-VHost Merge Gate (MANDATORY ASK)

After `dns-bruteforce.sh` AND `vhost-fuzz.sh` have run, both have staged discoveries in `$TGT/subdomains/dns-vhost.txt`.

**ASK the operator verbatim (resolved paths):**

> "Do you want to merge `$TGT/subdomains/dns-vhost.txt` into `$TGT/subdomains/alive-domains.txt` and `$TGT/subdomains/https-subs.txt`?"

- **Yes** → `bash "$SW/scripts/tools/merge-dns-vhost.sh" <target> --yes`
- **No** → leave `$TGT/subdomains/dns-vhost.txt` as a separate artifact; do not touch the alive lists.

**Never merge without an explicit yes.**

---

## Step 4e — Params + GF Evidence

```bash
bash "$SW/scripts/tools/param-extract.sh" <target>
```

→ `params/param-urls.txt`, `api-candidates.txt`, `idor-candidates.txt`,
`api-param-candidates.txt`, `idor-param-candidates.txt` (+ `gf-*.txt`).

If operator-curated files already exist, this runs in **curation-respect mode**.

**Optional `filter.sh` parity** (SENDS TARGET TRAFFIC; OVERWRITES curated outputs):

```bash
# Rebuild crawledurls.txt from crawl/merged-crawl.txt via scope filter + httpx
# liveness (404/000 dropped), then extract. Use when crawledurls.txt was never built.
bash "$SW/scripts/tools/param-extract.sh" <target> --prepare
```

---

## Step 4f — Done Criteria (All Must Hold)

- [ ] `crawl/crawledurls.txt` non-trivial (>100 urls for active programs)
- [ ] `params/gf-idor.txt` OR `gf-authz-keywords.txt` exists (else hunt dispatch fail-closes)
- [ ] Host filter re-run clean
- [ ] DNS-vhost merge question asked (yes/no recorded)

**Hand off to Phase 5 (Surface) afterwards.**