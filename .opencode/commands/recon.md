---
name: recon
description: Subdomain enum, live host discovery, URL crawl, and attack surface classification
---

# /recon

Run the full recon pipeline on a target and produce a prioritized attack surface.

## What This Does

1. Enumerates subdomains (subdomain_enum.sh — subfinder + assetfinder + findomain)
2. Resolves DNS and finds live hosts (dnsx + httpx with status/title/tech)
3. Crawls URLs (katana deep crawl + waybackurls historical)
4. Classifies URLs by bug class (gf patterns)
5. Outputs prioritized attack surface summary

## Usage

```
/recon target.com
```

Or with specific focus:
```
/recon target.com --focus api
/recon target.com --focus auth
/recon target.com --fast     (skip historical URLs)
```

## Steps

### Step 1: Subdomain Enumeration

```bash
TARGET="$1"
mkdir -p $RECON_BASE/$TARGET

# crt.sh (certificate transparency — no API key needed)
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" \
  | jq -r '.[].name_value' \
  | sed 's/\*\.//g' \
  | sort -u > $RECON_BASE/$TARGET/subdomains.txt 2>/dev/null || true

# subdomain_enum.sh — subfinder + assetfinder + findomain + dnsx + httpx
bash "$HOME/openswarm/scripts/tools/subdomain_enum.sh" $TARGET

echo "[+] Subdomains: $(find $RECON_BASE/$TARGET/subdomains/ -name '*.txt' -exec cat {} + 2>/dev/null | sort -u | wc -l)"
```

### Step 2: Live Host Discovery

```bash
# DNS resolve + HTTP probe with tech detection
cat $RECON_BASE/$TARGET/subdomains.txt \
  | dnsx -silent \
  | httpx -silent -status-code -title -tech-detect \
  | tee $RECON_BASE/$TARGET/live-hosts.txt

echo "[+] Live hosts: $(wc -l < $RECON_BASE/$TARGET/live-hosts.txt)"

# Filter out language/locale subdomains (2-letter codes like fr, ja, zh, hi)
grep -v -E '^https://[a-z]{2}\.' $RECON_BASE/$TARGET/live-hosts.txt \
  > $RECON_BASE/$TARGET/live-hosts-filtered.txt 2>/dev/null || true
```

### Step 3: URL Crawl

```bash
# Active crawl
cat $RECON_BASE/$TARGET/live-hosts.txt | awk '{print $1}' \
  | katana -d 3 -jc -kf all -silent \
  | anew $RECON_BASE/$TARGET/urls.txt

# Historical URLs (waybackurls)
echo $TARGET | waybackurls | anew $RECON_BASE/$TARGET/urls.txt
# gau removed — waymore covers Wayback Machine better; ~/.gau.toml left for manual use

echo "[+] Total URLs: $(wc -l < $RECON_BASE/$TARGET/urls.txt)"
```

### Step 4: Classify URLs

```bash
# Bug class classification — gf patterns
cat $RECON_BASE/$TARGET/urls.txt | gf xss       > $RECON_BASE/$TARGET/xss-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf ssrf      > $RECON_BASE/$TARGET/ssrf-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf idor      > $RECON_BASE/$TARGET/idor-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf sqli      > $RECON_BASE/$TARGET/sqli-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf redirect  > $RECON_BASE/$TARGET/redirect-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf lfi       > $RECON_BASE/$TARGET/lfi-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf rce       > $RECON_BASE/$TARGET/rce-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf ssti      > $RECON_BASE/$TARGET/ssti-candidates.txt
cat $RECON_BASE/$TARGET/urls.txt | gf interestingparams > $RECON_BASE/$TARGET/interesting-candidates.txt

# Open redirect params (extra patterns not in gf)
grep -E "(\?|&)(redirect|next|return|dest|destination|go|forward|target|redir|url|continue|returnTo|returnUrl|callback|out|link)=" \
  $RECON_BASE/$TARGET/urls.txt | anew $RECON_BASE/$TARGET/redirect-candidates.txt

# CORS check candidates
grep -E "(\?|&)(callback|jsonp|cb|_callback)=" $RECON_BASE/$TARGET/urls.txt \
  > $RECON_BASE/$TARGET/cors-jsonp-candidates.txt

# Host header / password reset candidates
cat $RECON_BASE/$TARGET/urls.txt | grep -E "/(forgot|reset|password|recovery)" \
  > $RECON_BASE/$TARGET/host-header-candidates.txt

# File upload candidates
cat $RECON_BASE/$TARGET/urls.txt | grep -E "/(upload|import|attach|file|document|image|avatar|profile)" \
  > $RECON_BASE/$TARGET/upload-candidates.txt

# API endpoints
cat $RECON_BASE/$TARGET/urls.txt | grep -E "/api/|/v1/|/v2/|/v3/|/graphql|/rest/|/gql" \
  > $RECON_BASE/$TARGET/api-endpoints.txt

# Auth/session endpoints
cat $RECON_BASE/$TARGET/urls.txt | grep -E "/(login|logout|signin|signup|register|auth|oauth|sso|token|session)" \
  > $RECON_BASE/$TARGET/auth-endpoints.txt

# Admin panels
cat $RECON_BASE/$TARGET/live-hosts.txt | awk '{print $1}' | while read host; do
  for path in /admin /admin/ /dashboard /wp-admin /jenkins /grafana /kibana /phpmyadmin /adminer; do
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "$host$path")
    [ "$STATUS" != "404" ] && [ "$STATUS" != "000" ] && echo "$STATUS $host$path"
  done
done > $RECON_BASE/$TARGET/admin-panels.txt

echo "[+] IDOR candidates:    $(wc -l < $RECON_BASE/$TARGET/idor-candidates.txt)"
echo "[+] SSRF candidates:    $(wc -l < $RECON_BASE/$TARGET/ssrf-candidates.txt)"
echo "[+] LFI candidates:     $(wc -l < $RECON_BASE/$TARGET/lfi-candidates.txt)"
echo "[+] Redirect candidates:$(wc -l < $RECON_BASE/$TARGET/redirect-candidates.txt)"
echo "[+] Upload candidates:  $(wc -l < $RECON_BASE/$TARGET/upload-candidates.txt)"
echo "[+] API endpoints:      $(wc -l < $RECON_BASE/$TARGET/api-endpoints.txt)"
echo "[+] Auth endpoints:     $(wc -l < $RECON_BASE/$TARGET/auth-endpoints.txt)"
echo "[+] Admin panels found: $(wc -l < $RECON_BASE/$TARGET/admin-panels.txt)"
```

### Step 5: JS Secret Scan

```bash
# Download and scan JS files for secrets
cat $RECON_BASE/$TARGET/urls.txt | grep "\.js$" | head -200 | \
  xargs -I{} curl -s "{}" | \
  grep -oE "(api_key|apikey|secret|password|token|access_key|aws_access|private_key|client_secret)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9+/=_\-]{10,}" \
  > $RECON_BASE/$TARGET/js-secrets.txt

# trufflehog on JS files
cat $RECON_BASE/$TARGET/urls.txt | grep "\.js$" | head -100 | while read jsurl; do
  trufflehog filesystem --json <(curl -s "$jsurl") 2>/dev/null
done >> $RECON_BASE/$TARGET/trufflehog-js.txt

# secretfinder
cat $RECON_BASE/$TARGET/urls.txt | grep "\.js$" | head -50 | while read jsurl; do
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$jsurl" -o cli 2>/dev/null
done > $RECON_BASE/$TARGET/secretfinder.txt

echo "[+] Potential JS secrets: $(wc -l < $RECON_BASE/$TARGET/js-secrets.txt)"
```

### Step 7: Subdomain Takeover Check

```bash
# subzy for subdomain takeover
subzy run --targets $RECON_BASE/$TARGET/subdomains.txt \
  --output $RECON_BASE/$TARGET/subzy.txt

echo "[+] Takeover candidates: $(grep -i "VULNERABLE\|takeover" $RECON_BASE/$TARGET/subzy.txt | wc -l)"
```

### Step 8: Source Leak Quick Wins (30 seconds, often Critical)

```bash
# Check highest-value forgotten files — run before any crawling
for PATH in "/.env" "/.env.production" "/.env.local" "/.git/HEAD" \
            "/swagger.json" "/api/swagger.json" "/openapi.json" "/api-docs" \
            "/v1/swagger.json" "/v2/swagger.json" "/api/v1/swagger.json" \
            "/.git/config" "/package.json" "/composer.json" \
            "/actuator" "/actuator/env" "/actuator/heapdump" \
            "/telescope" "/horizon" "/laravel-filemanager" \
            "/build-info.json" "/info.json" "/version.json" \
            "/.DS_Store" "/crossdomain.xml" "/clientaccesspolicy.xml"; do
  STATUS=$(curl -s -o /tmp/sl_recon -w "%{http_code}" --max-time 5 "https://$TARGET$PATH" 2>/dev/null)
  if [ "$STATUS" = "200" ]; then
    SIZE=$(wc -c < /tmp/sl_recon)
    echo "[+] HIT $STATUS ($SIZE bytes): https://$TARGET$PATH"
  fi
done > $RECON_BASE/$TARGET/source-leaks.txt 2>&1
cat $RECON_BASE/$TARGET/source-leaks.txt

# Check source maps on main JS bundles
BUILD_ID=$(curl -s "https://$TARGET/" 2>/dev/null | grep -oP '"buildId":"\K[^"]+')
[ -n "$BUILD_ID" ] && echo "[+] Next.js Build ID: $BUILD_ID" | tee -a $RECON_BASE/$TARGET/source-leaks.txt

# Grab main JS and check for sourceMappingURL
curl -s "https://$TARGET/" | grep -oP 'src="(/[^"]*\.js)"' | while read js; do
  MAP=$(curl -s "https://$TARGET${js}" 2>/dev/null | tail -1 | grep -oP 'sourceMappingURL=\K\S+')
  [ -n "$MAP" ] && echo "[+] Source map: $TARGET${js}.map" | tee -a $RECON_BASE/$TARGET/source-leaks.txt
done
```

### Step 9: DNS & TLS Quick Checks

```bash
# SPF / DMARC check (email spoofing potential)
dig TXT $TARGET +short | grep "v=spf1" | tee $RECON_BASE/$TARGET/spf.txt
dig TXT _dmarc.$TARGET +short | tee $RECON_BASE/$TARGET/dmarc.txt
[ -z "$(cat $RECON_BASE/$TARGET/dmarc.txt)" ] && echo "[!] MISSING DMARC: $TARGET" | tee -a $RECON_BASE/$TARGET/dns-issues.txt
grep -q "+all" $RECON_BASE/$TARGET/spf.txt && echo "[CRITICAL] SPF allows +all — email spoofing!" | tee -a $RECON_BASE/$TARGET/dns-issues.txt
grep -q "p=none" $RECON_BASE/$TARGET/dmarc.txt && echo "[HIGH] DMARC p=none — no enforcement" | tee -a $RECON_BASE/$TARGET/dns-issues.txt

# Zone transfer attempt
for NS in $(dig NS $TARGET +short 2>/dev/null); do
  AXFR=$(dig AXFR $TARGET @$NS 2>/dev/null | grep -v "^;" | grep -v "^$")
  [ -n "$AXFR" ] && echo "[CRITICAL] AXFR SUCCESS via $NS" | tee $RECON_BASE/$TARGET/axfr.txt && echo "$AXFR" >> $RECON_BASE/$TARGET/axfr.txt
done

# HSTS check on main domain
HSTS=$(curl -sI "https://$TARGET/" | grep -i "strict-transport-security")
[ -z "$HSTS" ] && echo "[!] MISSING HSTS: $TARGET" | tee -a $RECON_BASE/$TARGET/dns-issues.txt

echo "[+] DNS/TLS issues: $(wc -l < $RECON_BASE/$TARGET/dns-issues.txt 2>/dev/null || echo 0)"
```

## Output

After running, you will have in `$RECON_BASE/<target>/`:
```
subdomains.txt              # All discovered subdomains
in-scope-subs.txt           # Subdomains confirmed in scope
live-hosts.txt              # Live hosts with status/title/tech
urls.txt                    # All crawled URLs

# Classified attack surface:
idor-candidates.txt         # URLs with ID parameters
ssrf-candidates.txt         # URLs with URL/host parameters
xss-candidates.txt          # URLs with reflection candidates
sqli-candidates.txt         # URLs with SQL-injectable params
lfi-candidates.txt          # URLs with file-include params
rce-candidates.txt          # URLs with exec/cmd params
ssti-candidates.txt         # URLs with template params
redirect-candidates.txt     # URLs with redirect params
cors-jsonp-candidates.txt   # JSONP/callback endpoints
host-header-candidates.txt  # Password reset / recovery endpoints
upload-candidates.txt       # File upload endpoints
interesting-candidates.txt  # Other interesting params
api-endpoints.txt           # API-specific paths
auth-endpoints.txt          # Login/OAuth/SSO endpoints
admin-panels.txt            # Accessible admin panels

# Automated findings:
js-secrets.txt              # Potential secrets in JS files
trufflehog-js.txt           # trufflehog JS scan results
secretfinder.txt            # SecretFinder scan results
subzy.txt                   # Subdomain takeover candidates
```

## What to Do Next

1. Review `live-hosts.txt` — open interesting ones in browser
2. Review `api-endpoints.txt` — start IDOR testing
3. Check for admin panels: grep live-hosts for `/admin`, `/jenkins`, `/grafana`
4. Run `/hunt target.com` to start active vulnerability testing

## 5-Minute Rule

If after running this pipeline:
- All hosts return 403 or static pages
- No API endpoints visible
- No interesting parameters in URLs

**→ Move on to a different target.**
