# Tools Reference — Complete Inventory

This document lists every tool installed by `scripts/setup/install.sh` with its purpose, category, and how OpenSwarm uses it.

---

## System Dependencies (Phase 1 — apt)

| Tool | Purpose | Used By |
|------|---------|---------|
| `jq` | JSON processor — parsing API responses, tool output | All phases, MCP tools |
| `libpcap-dev` | Packet capture library — required by Go network tools | `massdns`, `puredns`, `httpx` |
| `libssl-dev` | OpenSSL development headers — required for Rust/Cargo builds | `x8`, `findomain` (build deps) |
| `build-essential` | GCC, make, libc-dev — compilation toolchain | `massdns`, `x8`, any source builds |
| `pkg-config` | Library compile/link flag helper — required by `openssl-sys` crate | `x8` (Rust build) |
| `unzip` | Archive extraction | `findomain`, wordlists |
| `ca-certificates` | Root CA bundle — HTTPS verification | All network tools |
| `curl` | HTTP client — downloads, API calls | `findomain`, `trufflehog`, recon scripts |
| `gnupg` | GPG — signature verification | Supply chain tools |
| `ripgrep` | Fast regex search — code/secret scanning | `analyze`, `hunt-source-leak`, recon |
| `pipx` | Isolated Python app installer | `uro`, `wappalyzer` |

---

## Go Security Tools (Phase 2 — `go install`)

### ProjectDiscovery Stack

| Tool | Purpose | Used By |
|------|---------|---------|
| `subfinder` | Passive subdomain enumeration (certificates, DNS, APIs) | `@recon`, `@web2-recon`, `subdomain-enum.sh` |
| `dnsx` | Fast DNS resolver — A/AAAA/CNAME/TXT, wildcards | `@recon`, `subdomain-enum.sh`, `puredns` |
| `httpx` | HTTP toolkit — probe, tech detect, screenshots, CSP | `@recon`, `@analyze`, `httpx` probe scripts |
| `katana` | Headless crawler — SPA routes, JS endpoints, forms | `@recon`, `web-katana.sh`, `crawl/` |

### Tomnomnom Tools

| Tool | Purpose | Used By |
|------|---------|---------|
| `assetfinder` | Subdomain discovery via certificate transparency | `@recon`, `subdomain-enum.sh` |
| `waybackurls` | URL extraction from Wayback Machine | `@recon`, `waybackurls.sh` |
| `gf` | Grep patterns for bug classes (xss, sqli, ssrf, redirect) | `@hunt-*`, `param-extract.sh`, `gf-*.txt` |
| `anew` | Append lines to file only if not present (dedup) | All recon pipelines |
| `unfurl` | URL component extraction (keys, values, paths) | `@recon`, `param-extract.sh` |

### Fuzzing & Discovery

| Tool | Purpose | Used By |
|------|---------|---------|
| `ffuf` | Fast web fuzzer — directories, parameters, vhosts | `@content-discovery`, `dirbrute.sh`, `ffuf` profiles |

### Crawlers / URL Collectors

| Tool | Purpose | Used By |
|------|---------|---------|
| `gau` | GetAllUrls — known URLs from archives, OTX, CommonCrawl | `@recon`, `gau.sh` |
| `gospider` | Fast web spider — JS, links, forms, S3 buckets | `@recon`, `web-gospider.sh` |
| `cariddi` | Web crawler — endpoints, params, secrets, JS | `@recon`, `cariddi-scan.sh` |
| `puredns` | DNS bruteforce resolver (uses `massdns`) | `@recon`, `dns-bruteforce.sh` |
| `dalfox` | XSS scanner — parameter analysis, blind XSS | `@hunt-xss`, `auto-xss.sh` |
| `crlfuzz` | CRLF injection scanner | `@hunt-crlf` |
| `subjack` | Subdomain takeover scanner | `@hunt-subdomain` |

---

## Additional Go Tools (Individual Installs)

| Tool | Purpose | Used By |
|------|---------|---------|
| `massdns` | High-performance DNS resolver (C) — required by `puredns` | `puredns`, `dns-bruteforce.sh` |
| `interactsh-client` | OOB interaction server client — blind XSS/SSRF/XXE | `@hunt-xss`, `@hunt-ssrf`, `@hunt-xxe`, `oob-listener.sh` |

---

## Python Tools (Phase 3 — Direct Download / pipx / uv)

| Tool | Install Method | Purpose | Used By |
|------|----------------|---------|---------|
| `trufflehog` | Pinned release + checksum | Secret scanning — Git, S3, filesystems, syscalls | `@hunt-source-leak`, `secrets-hunter.sh` |
| `wafw00f` | Git clone + uv venv | WAF fingerprinting — 200+ WAF signatures | `@auth`, `waf-fingerprinting`, Phase 2 |
| `sqlmap` | Git clone (self-contained) | SQL injection detection & exploitation | `@hunt-sqli`, `auto-sqli.sh` |
| `commix` | Git clone (self-contained) | Command injection detection & exploitation | `@hunt-rce` |
| `sstimap` | Git clone (self-contained) | SSTI detection — Jinja2, Twig, Freemarker, etc. | `@hunt-ssti` |
| `corscanner` | Git clone + uv venv | CORS misconfiguration scanner | `@hunt-cors` |
| `smuggler` | Git clone + uv venv | HTTP request smuggling detector (CL.TE, TE.CL, H2) | `@hunt-http-smuggling` |
| `interactsh-client` | Also via Go (see above) | OOB client for blind vulns | See above |
| `uro` | `pipx install uro` | URL deduplication — normalizes & dedups | `waymore`, `gospider`, `param-extract.sh` |
| `wappalyzer` | `pipx install wappalyzer` | Technology fingerprinting via headless Chromium | `@auth`, `@analyze`, Phase 2 tech detect |
| `wscat` | `npm install -g wscat` | WebSocket client — manual WS testing | `@hunt-websocket` |

---

## Rust / Cargo Tools (Phase 4)

| Tool | Install Method | Purpose | Used By |
|------|----------------|---------|---------|
| `findomain` | Pinned GitHub release (v11.0.0) | Subdomain enumeration — CT logs, DNS, APIs, web | `@recon`, `subdomain-enum.sh`, `findomain` |
| `x8` | `cargo build --release` from source | Hidden parameter discovery — bruteforce params | `@hunt-*`, `param-x8.sh`, Phase 6 hunt |

> **Note:** `findomain` crates.io package is fully yanked (53/53 versions). Only release binaries work.
> `x8` requires `pkg-config`, `libssl-dev`, `build-essential` for `openssl-sys` crate compilation.

---

## Browser Automation (Phase 6 — Playwright)

| Component | Install Method | Purpose |
|-----------|----------------|---------|
| Project venv (`.venv/`) | `uv venv --python 3.13` | Isolated Python env for Playwright/browser-use |
| Playwright Python | `uv pip install playwright` | Browser automation library |
| Chromium | `playwright install chromium` | Headless browser for auth, screenshots, crawl |
| Chromium system libs | `apt-get download` + extract | Resolves missing deps on Kali/WSL (nspr, nss, atk, etc.) |

**MCP Tools provided:** `browser_analyze`, `browser_act`, `browser_login`, `browser_auto_auth`, `browser_screenshot`, `browser_crawl`, `browser_extract_storage`

---

## MCP Server (Phase 7 — Python venv)

| Component | Install Method | Purpose |
|-----------|----------------|---------|
| `server/venv/` | `uv venv` + `uv sync` | WSTG MCP server runtime — 99 tools |
| Dependencies | `pyproject.toml` | `fastmcp`, `browser-use`, `playwright`, `yaml`, `sqlite3`, `aiohttp`, etc. |

---

## OpenCode Agents & Rules (Phase 8)

| Component | Source | Purpose |
|-----------|--------|---------|
| 146 agents | `.opencode/agents/*.md` | Auto-loading tradecraft modules (pipeline + hunt-* + specialty) — +23 built-in (5 primary + 18 mode=all) |
| Rules | `.opencode/rules/` | OpenCode behavior rules |
| Aliases | `scripts/setup/setup.sh` | Shell aliases: `openswarm`, `openswarm-server`, `swarm-recon`, etc. |

---

## Wordlists (Pre-bundled)

| File | Purpose |
|------|---------|
| `wordlists/dns/subdomains-top1million-20000.txt` | Top 20K subdomains for bruteforce |
| `wordlists/dns/resolvers.txt` | Public DNS resolvers for `puredns` |
| `wordlists/dns/resolvers-valid.txt` | Pre-validated resolvers |

---

## Tool → Agent / Phase Mapping

| Phase | Primary Tools | Agents Triggered |
|-------|---------------|------------------|
| **1 Scope** | — | `@scope`, `@bug-bounty` |
| **2 Auth** | `httpx`, `wappalyzer`, browser-use | `@auth`, `@browser-auth` |
| **3 Intel** | `subfinder`, `assetfinder`, `msftrecon`, `cloud_enum` | `@pintel`, `@osint` |
| **4 Recon** | `subfinder`, `dnsx`, `httpx`, `katana`, `gau`, `gospider`, `cariddi`, `puredns`, `massdns`, `findomain` | `@recon`, `@web2-recon`, `@offensive-osint` |
| **5 Surface** | `httpx`, `url-rank.sh`, `params-rank.sh` | `@surface`, `@content-discovery` |
| **6 Hunt** | `ffuf`, `dalfox`, `crlfuzz`, `sqlmap`, `x8`, `interactsh-client`, `gf` patterns | All `@hunt-*` agents |
| **7 DeepThink** | — | `@deepthink` |
| **8 Exploit** | `sqlmap`, `commix`, `smuggler`, WAF bypass payloads | `@exploit` |
| **9 Search** | — | `@search` |
| **10 Capture** | `browser_screenshot`, `capture-request.py` | `@capture`, `@evidence-hygiene` |
| **11 Validate** | `validate_poc()` via MCP | `@validate`, `@triage-validation` |
| **12 Report** | `generate_report()` via MCP | `@report`, `@report-writing`, `@bugcrowd-reporting` |

---

## Hunt Agent → Tool Mapping (Detailed)

This table shows which **specific `@hunt-*` agents** invoke each tool during Phase 6 execution. Tools are called either directly by the agent's methodology or via the phase scripts (`phase-hunt.sh`, `dispatch-hunt.sh`) that prepare inputs for agents.

| Tool | Hunt Agents That Use It | How It's Used |
|------|------------------------|---------------|
| **`ffuf`** | `@content-discovery`, `@hunt-api-misconfig`, `@hunt-subdomain`, `@hunt-spa-api`, `@hunt-cloud-misconfig` | Directory/file bruteforce (content-discovery profiles), API endpoint discovery, vhost fuzzing, cloud storage enumeration |
| **`dalfox`** | `@hunt-xss`, `@hunt-dom` | XSS parameter analysis, blind XSS via interactsh, DOM sink detection |
| **`crlfuzz`** | `@hunt-crlf`, `@hunt-http-smuggling` | CRLF injection detection in headers/params, smuggling vector validation |
| **`sqlmap`** | `@hunt-sqli`, `@hunt-nosqli` (via `--dbms` tweaks), `@hunt-rce` (via OS command injection) | SQLi detection (error/blind/time-based), DB fingerprint, data exfil, RCE via UDF/xp_cmdshell |
| **`commix`** | `@hunt-rce`, `@hunt-file-upload` (webshell follow-up) | Command injection automated exploitation, shell upgrade |
| **`sstimap`** | `@hunt-ssti`, `@hunt-rce` (SSTI→RCE chains) | Template engine detection (Jinja2, Twig, Freemarker, ERB, Velocity, Smarty), RCE payload delivery |
| **`corscanner`** | `@hunt-cors`, `@hunt-api-misconfig` | CORS misconfig detection (origin reflection, credentials, preflight) |
| **`smuggler`** | `@hunt-http-smuggling`, `@hunt-cache-poison` | CL.TE/TE.CL/H2.CL/H2.TE detection, cache poisoning via smuggling |
| **`x8`** | `@hunt-xss`, `@hunt-sqli`, `@hunt-ssrf`, `@hunt-idor`, `@hunt-api-misconfig`, `@hunt-graphql`, `@hunt-ssrf-cloud`, `@hunt-open-redirect`, `@hunt-crlf`, `@hunt-host-header`, `@hunt-http-param-pollution`, `@hunt-business-logic`, `@hunt-file-upload`, `@hunt-rce`, `@hunt-ssti`, `@hunt-xxe`, `@hunt-cors`, `@hunt-csrf`, `@hunt-clickjacking`, `@hunt-dom`, `@hunt-prototype-pollution`, `@hunt-race-condition`, `@hunt-noqli`, `@hunt-ldap`, `@hunt-deserialization`, `@hunt-dependency-confusion`, `@hunt-shadow-api`, `@hunt-spa-api`, `@hunt-subdomain`, `@hunt-tls-network`, `@hunt-websocket`, `@hunt-ntlm-info`, `@hunt-llm-ai`, `@hunt-redos`, `@hunt-markup-injection`, `@hunt-dns-rebinding`, `@hunt-type-juggling`, `@hunt-cookie-tossing`, `@hunt-otp-flooding`, `@hunt-insecure-cache-store`, `@hunt-service-worker`, `@hunt-captcha-bypass`, `@hunt-exceptional-conditions`, `@hunt-forgot-password`, `@hunt-html-injection`, `@hunt-jwt-crypto`, `@hunt-rag-vector`, `@hunt-mfa-bypass`, `@hunt-saml`, `@hunt-oauth`, `@hunt-brute-force`, `@hunt-ato`, `@hunt-auth-bypass`, `@hunt-session`, `@hunt-authorization` | **All 75 `@hunt-*` agents** consume `params/ranked-<class>.probed.txt` which is generated by `param-x8.sh` using `x8` for hidden parameter discovery on ranked endpoints |
| **`interactsh-client`** | `@hunt-xss` (blind), `@hunt-ssrf` (OOB), `@hunt-xxe` (OOB), `@hunt-ssti` (OOB), `@hunt-rce` (OOB), `@hunt-deserialization` (OOB), `@hunt-crlf` (OOB), `@hunt-http-smuggling` (OOB), `@hunt-dns-rebinding` (OOB) | OOB callback server for blind vuln confirmation — runs via `oob-listener.sh` |
| **`gf` patterns** | `@hunt-xss` (`gf xss`), `@hunt-sqli` (`gf sqli`), `@hunt-ssrf` (`gf ssrf`), `@hunt-idor` (`gf idor`), `@hunt-rce` (`gf rce`), `@hunt-lfi` (`gf lfi`), `@hunt-open-redirect` (`gf redirect`), `@hunt-ssti` (`gf ssti`), `@hunt-crlf` (`gf crlf`) | Pattern-based parameter filtering from `gf-*.txt` files (fallback when ranked list unavailable) |
| **`subfinder` / `assetfinder` / `findomain`** | `@hunt-subdomain`, `@hunt-cloud-misconfig` (via cloud asset enum), `@hunt-spa-api` (via subdomain discovery) | Subdomain enumeration feeds into subdomain takeover checks, cloud asset discovery, SPA API mapping |
| **`httpx`** | `@hunt-*` (all — via `ranked-*.probed.txt` input), `@hunt-ssrf` (probing SSRF endpoints), `@hunt-cors` (CORS preflight), `@hunt-api-misconfig` (API endpoint probe), `@hunt-subdomain` (live host check) | HTTP probing, tech detection, status/title/headers extraction — feeds ranked lists |
| **`katana` / `gospider` / `gau` / `cariddi`** | `@hunt-spa-api` (JS route discovery), `@hunt-source-leak` (JS secret extraction), `@hunt-xss` (DOM sink discovery), `@hunt-dom` (client-side analysis), `@hunt-idor` (API endpoint discovery) | Crawling for endpoints, JS files, parameters — feeds `crawl/` and `params/` |
| **`puredns` / `massdns`** | `@hunt-subdomain`, `@hunt-dns-rebinding` | DNS bruteforce for subdomain takeover, DNS rebinding validation |
| **`trufflehog`** | `@hunt-source-leak`, `@hunt-api-misconfig` (secret in API responses), `@hunt-dependency-confusion` (npm/pip tokens) | Secret scanning in JS, git history, S3, filesystems |
| **`wappalyzer`** | `@hunt-aspnet`, `@hunt-laravel`, `@hunt-nextjs`, `@hunt-nodejs`, `@hunt-springboot`, `@hunt-sharepoint`, `@hunt-ntlm-info`, `@enterprise-vpn-attack`, `@m365-entra-attack`, `@okta-attack`, `@vmware-vcenter-attack` | Tech fingerprinting to trigger framework-specific hunt agents |
| **`wafw00f`** | `@hunt-*` (all — WAF detection feeds bypass selection), `@exploit` (WAF-specific payloads) | WAF vendor identification → `get_waf_bypass(vendor, vuln_class)` |
| **`uro`** | `@hunt-*` (all — deduplicates URL lists from `waymore`, `gospider`, `katana`) | URL normalization + deduplication before ranking |
| **`wscat`** | `@hunt-websocket` | Manual WebSocket interaction for message injection, auth testing |
| **`browser-use` (MCP tools)** | `@browser-auth`, `@hunt-xss` (DOM XSS verification), `@hunt-dom` (DOM clobbering), `@hunt-clickjacking` (UI redressing), `@hunt-captcha-bypass` (CAPTCHA solving), `@hunt-oauth` (OAuth flow), `@hunt-saml` (SAML flow), `@capture` (screenshots) | Authenticated browser sessions, DOM analysis, UI testing, evidence capture |
| **`sqlmap` (direct agent call)** | `@hunt-sqli`, `@hunt-nosqli` | Deep SQLi/NoSQLi exploitation beyond what ranked probes find |
| **`commix` (direct agent call)** | `@hunt-rce`, `@hunt-file-upload` | Command injection exploitation, webshell deployment |
| **`smuggler` (direct agent call)** | `@hunt-http-smuggling`, `@hunt-cache-poison` | Request smuggling chain construction, cache poisoning via desync |

> **Note:** Most `@hunt-*` agents do **not** call tools directly in their methodology — they consume **prepared artifacts** (`ranked-<class>.probed.txt`, `gf-<class>.txt`, `crawl/merged-crawl.txt`, `params/param-urls.txt`) generated by the Phase 4–5 scripts. The agents then use **Burp MCP** (`burp_repeater`, `burp_intruder`, `burp_scanner`) for actual request execution and **MCP `validate_poc()`** for verification. The tools listed above are what *produce* the artifacts the agents consume.

## Quick Verification Commands

```bash
# Verify all Go tools
for t in subfinder dnsx httpx katana assetfinder waybackurls gf anew unfurl ffuf gau gospider cariddi puredns dalfox crlfuzz subjack massdns interactsh-client; do
  command -v "$t" &>/dev/null && echo "[✓] $t" || echo "[✗] $t MISSING"
done

# Verify Python tools
for t in trufflehog wafw00f sqlmap commix sstimap corscanner smuggler uro wappalyzer wscat; do
  command -v "$t" &>/dev/null && echo "[✓] $t" || echo "[✗] $t MISSING"
done

# Verify Rust tools
for t in findomain x8; do
  command -v "$t" &>/dev/null && echo "[✓] $t" || echo "[✗] $t MISSING"
done

# Verify browser automation
"$HOME/openswarm/.venv/bin/python" -c "import playwright; print('[✓] Playwright')" 2>/dev/null || echo "[✗] Playwright MISSING"

# Verify MCP server
"$HOME/openswarm/server/venv/bin/python" -c "import mcp; print('[✓] MCP server deps')" 2>/dev/null || echo "[✗] MCP deps MISSING"
```

---

## Manual Install Fallbacks

If any tool fails during automated install:

```bash
# Go tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
# ... etc.

# Python tools (via pipx)
pipx install uro
pipx install wappalyzer

# Rust tools
# findomain: download from https://github.com/findomain/findomain/releases/tag/11.0.0
# x8: git clone https://github.com/Sh1Yo/x8 && cd x8 && cargo build --release

# massdns
sudo apt install massdns
# OR: git clone https://github.com/blechschmidt/massdns && cd massdns && make && sudo make install

# Playwright
uv venv .venv --python 3.13
uv pip install --python .venv/bin/python playwright
.venv/bin/python -m playwright install chromium
```

---

*Generated from `scripts/setup/install.sh` — keep in sync when adding new tools.*