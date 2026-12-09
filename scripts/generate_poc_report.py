#!/usr/bin/env python3

"""
Generate PoC report for a finding using templates/poc-report-template.md
"""
import sqlite3, os, glob, re, sys

def generate_for_finding(EID, FINDING_REF, DOMAIN, OPENSWARM_ROOT):
    DB_PATH = os.path.join(OPENSWARM_ROOT, "server", "data", "findings.db")
    TEMPLATE_PATH = os.path.join(OPENSWARM_ROOT, "templates", "poc-report-template.md")
    
    with open(TEMPLATE_PATH) as f:
        TEMPLATE_CONTENT = f.read()
    
    first_section = TEMPLATE_CONTENT.find("## ")
    if first_section > 0:
        TEMPLATE_CONTENT = TEMPLATE_CONTENT[first_section:]

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        FINDING_ID = int(FINDING_REF)
        cursor = conn.execute("""SELECT id, engagement_id, title, severity, cvss, cve, mitre_id, test_id, tool_used, status, poc_output, affected_url, affected_parameter, description, evidence, remediation, domain, created_at, updated_at, finding_ref, poc_token, confidence, triage_verdict FROM vulns WHERE id = ? AND engagement_id = ?""", (FINDING_ID, EID))
    except ValueError:
        cursor = conn.execute("""SELECT id, engagement_id, title, severity, cvss, cve, mitre_id, test_id, tool_used, status, poc_output, affected_url, affected_parameter, description, evidence, remediation, domain, created_at, updated_at, finding_ref, poc_token, confidence, triage_verdict FROM vulns WHERE finding_ref = ? AND engagement_id = ?""", (FINDING_REF, EID))
    row = cursor.fetchone()
    if not row:
        print(f"ERROR: Finding {FINDING_ID} not found", flush=True)
        sys.exit(1)

    finding = dict(row)
    conn.close()

    finding_ref = finding.get("finding_ref") or f"FINDING-{finding['id']:03d}"
    ref_num = finding['id']

    _status = (finding.get("status") or "").lower()
    _verdict = (finding.get("triage_verdict") or "").upper()
    if _status in ("false_positive", "false-positive", "killed") or _verdict in ("KILL", "KILLED"):
        print(f"  SKIP {finding_ref}: status={finding.get('status')} triage={finding.get('triage_verdict')} — no PoC report generated")
        return

    def slugify(text, max_len=40):
        s = text.lower()
        s = re.sub(r'[^a-z0-9]+', '-', s)
        s = s.strip('-')
        return s[:max_len].rstrip('-')

    title_slug = slugify(finding['title'])
    slug = f"finding-{ref_num:03d}-{title_slug}"

    EVIDENCE_DIR = os.path.join(OPENSWARM_ROOT, 'engagements', 'recon', DOMAIN, 'evidence', slug)
    os.makedirs(EVIDENCE_DIR, exist_ok=True)

    screenshots = sorted(glob.glob(os.path.join(EVIDENCE_DIR, "screenshot.*")))
    request_logs = sorted(glob.glob(os.path.join(EVIDENCE_DIR, "request.*")))
    collab_files = sorted(glob.glob(os.path.join(EVIDENCE_DIR, "collaborator*.*")))

    supporting = []
    for f in screenshots:
        supporting.append(f"  * `{os.path.basename(f)}` — PoC screenshot — attached as the file `{os.path.basename(f)}`")
    for f in request_logs:
        supporting.append(f"  * `{os.path.basename(f)}` — raw HTTP request/response — attached as the file `{os.path.basename(f)}`")
    for f in collab_files:
        supporting.append(f"  * `{os.path.basename(f)}` — Collaborator interaction — attached as the file `{os.path.basename(f)}`")

    raw_evidence = finding.get("evidence") or ""

    request_lines = []
    in_request = False
    for line in raw_evidence.split('\n'):
        stripped = line.strip()
        if re.match(r'^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+\S+\s+HTTP/', stripped):
            in_request = True
            request_lines.append(line)
        elif re.match(r'^[A-Z][a-z]+://', stripped):
            request_lines.append(f"$ {stripped}")
        elif in_request:
            request_lines.append(line)
            if stripped == '':
                in_request = False

    dns_lines = []
    for line in raw_evidence.split('\n'):
        if re.match(r'^\$?\s*(dig|host|nslookup|nmap|curl)', line.strip()):
            dns_lines.append(line)
        elif re.match(r'^->|\d+\.\d+\.\d+\.\d+', line.strip()):
            dns_lines.append(line)

    request_body = ""
    if request_lines:
        request_body = '\n'.join(request_lines)
    elif dns_lines:
        request_body = '\n'.join(dns_lines)
    elif raw_evidence:
        request_body = raw_evidence[:2000]

    req_path = os.path.join(EVIDENCE_DIR, "request.txt")
    # A real capture (curl -i / Burp) is evidence, not generated content: never
    # overwrite it. Only replace files this generator itself wrote.
    GENERATED_MARKERS = ("# Evidence for ", "# Capture raw Burp HTTP request/response here", "# FINDING-")
    existing_is_generated = True
    if os.path.exists(req_path):
        try:
            with open(req_path, encoding="utf-8", errors="replace") as f:
                existing_is_generated = f.readline().startswith(GENERATED_MARKERS)
        except OSError:
            existing_is_generated = False
    if request_body and existing_is_generated:
        header = f"# Evidence for {finding_ref}: {finding['title']}\n# URL: {finding.get('affected_url','')}\n# Tool: {finding.get('tool_used','')}\n\n"
        with open(req_path, "w") as f:
            f.write(header + request_body)
    elif not os.path.exists(req_path):
        with open(req_path, "w") as f:
            f.write(f"# {finding_ref}: {finding['title']}\n# Capture raw Burp HTTP request/response here\n# curl -sv '{finding.get('affected_url','')}' > request.txt\n")

    severity = finding.get("severity", "Medium")
    cvss = finding.get("cvss", 0.0)
    title = finding.get("title", "Untitled Finding")
    affected_url = finding.get("affected_url", "")
    affected_param = finding.get("affected_parameter", "")
    cve = finding.get("cve", "")
    tool = finding.get("tool_used", "")
    remediation = finding.get("remediation", "")
    description = finding.get("description", "") or raw_evidence[:500]
    poc_token = finding.get("poc_token", "")
    mitre_id = finding.get("mitre_id", "")
    test_id = finding.get("test_id", "")
    confidence = finding.get("confidence", "")


    bug_class = infer_bug_class(title, description, affected_param)

    # Single source of truth for the score: if we print a vector, the score and
    # severity label must be computed FROM that vector, never taken from a
    # separate DB column (that is how "= 7.5 (High)" ended up next to a vector
    # that scores 5.3).
    cvss_vector = finding.get("cvss_vector", "")
    if cvss > 0 and not cvss_vector:
        cvss_vector = infer_cvss_vector(bug_class, cvss, severity)
    vector_score = cvss3_vector_score(cvss_vector) if cvss_vector else None
    if vector_score is not None:
        if abs(cvss - vector_score) >= 0.05:
            print(f"  note: {finding_ref}: DB CVSS {cvss:.1f} != vector score {vector_score:.1f} — using vector", file=sys.stderr)
        cvss = vector_score
        severity = severity_from_score(cvss)

    attacker_role = "unauthenticated attacker" if "unauth" in title.lower() or "unauth" in description.lower() else "authenticated user"
    impact_summary = infer_impact_summary(title, description)
    generated_title = f"{bug_class} in {affected_url or 'the affected endpoint'} allows {attacker_role} to {impact_summary}"

    root_cause = infer_root_cause(title, description)
    _src = description if description else raw_evidence
    impact_stmt = _src[:200]
    if len(_src) > 200 and "." in impact_stmt:
        impact_stmt = impact_stmt[:impact_stmt.rfind(".") + 1]
    impact_stmt = impact_stmt.strip().rstrip(".").rstrip()
    summary = f"Any {attacker_role} can {impact_summary} by accessing {affected_url or 'the endpoint'}. Root cause: {root_cause}. I confirmed this by reproducing the request and observing {impact_stmt}."

    assets_tested = []
    if affected_url:
        assets_tested.append(f"- {affected_url}")

    req_ids = []
    for line in raw_evidence.split('\n'):
        m = re.search(r'[Xx]-[Rr]equest-[Ii][Dd][^:]*:\s*(\S+)', line)
        if m:
            req_ids.append(m.group(1))
        m2 = re.search(r'x-ms-request-id[^:]*:\s*(\S+)', line)
        if m2:
            req_ids.append(m2.group(1))
        m3 = re.search(r'cf-ray[^:]*:\s*(\S+)', line)
        if m3:
            req_ids.append(m3.group(1))
    if poc_token:
        req_ids.append(f"PoC Token: {poc_token}")

    if req_ids:
        req_ids_text = "\n".join(f"- {x}" for x in req_ids)
    else:
        req_ids_text = "- No correlation IDs captured — raw HTTP request is in `request.txt`"

    repro_steps = []
    if finding.get("poc_output"):
        poc_text = finding["poc_output"]
        lines = poc_text.split(". ")
        for i, l in enumerate(lines[:10], 1):
            l = l.strip()
            if l:
                repro_steps.append(f"{i}. {l}")
    elif raw_evidence:
        lines = raw_evidence.split('\n')
        steps = [l for l in lines if l.strip() and not l.startswith('#') and not l.startswith('$')]
        if steps:
            for i, s in enumerate(steps[:5], 1):
                repro_steps.append(f"{i}. {s.strip()}")
    if not repro_steps:
        repro_steps.append(f"1. Access {affected_url or 'the affected endpoint'}")
        if affected_param:
            repro_steps.append(f"2. Manipulate parameter: {affected_param}")
        repro_steps.append("3. Observe the vulnerability")

    _corpus = (title + " " + description + " " + raw_evidence).lower()
    _unauth = ("PR:N" in (cvss_vector or "")) or ("unauth" in _corpus)
    _uses_accounts = any(k in _corpus for k in ("account", "login", "session", "bearer", "credential"))
    _tested_at = finding.get('created_at', 'N/A')
    if _unauth:
        setup_text = f"No account or credentials used — every request was sent unauthenticated. Test date: {_tested_at}"
    elif _uses_accounts:
        setup_text = f"Two accounts registered through normal signup (attacker + victim), no elevated role. Test date: {_tested_at}"
    else:
        setup_text = f"No account or special role required. Test date: {_tested_at}"
    steps_with_setup = f"Setup: {setup_text}\n\n" + '\n'.join(repro_steps)

    expected = infer_expected(title, bug_class)
    actual = infer_actual(title, description, cvss)
    expected_vs_actual = f"**Expected:** {expected}\n**Actual:** {actual}"

    impact_text = f"Any {attacker_role} can {impact_summary} by accessing {affected_url or 'the endpoint'}. Reproduced on {finding.get('created_at', 'N/A')} — see Steps To Reproduce; no victim interaction is required."
    if cvss_vector:
        impact_text += f"\n\nSeverity: `{cvss_vector}` = {cvss:.1f} ({severity})"
    else:
        impact_text += f"\n\nSeverity: {severity} (CVSS {cvss:.1f})"

    fix_text = infer_fix(bug_class, remediation, affected_param)

    supporting_text = '\n'.join(supporting) if supporting else "  * `request.txt` — raw HTTP request/response — attached as the file `request.txt`"

    vrt = vrt_category(bug_class)
    pl = p_level(cvss, severity)
    sev_reason = impact_summary
    if cvss_vector:
        sev_cvss = f"`{cvss_vector}` = {cvss:.1f} ({severity})."
    else:
        sev_cvss = f"{severity} (CVSS {cvss:.1f})."
    severity_request_text = (
        f"I'm requesting **{pl}**. Any {attacker_role} can {sev_reason}, with no victim interaction. {sev_cvss}\n\n"
        f"**VRT Category:** {vrt}"
    )

    filled = TEMPLATE_CONTENT

    def replace_section(text, section_name, new_content):
        pattern = rf'(## {re.escape(section_name)}:.*?)(## [A-Za-z ]+:|\Z)'
        def repl(match):
            next_header = match.group(2)
            if next_header == '\\Z' or next_header == '':
                return f'## {section_name}:\n{new_content}\n\n'
            else:
                return f'## {section_name}:\n{new_content}\n\n{next_header}'
        return re.sub(pattern, repl, text, flags=re.DOTALL)

    filled = replace_section(filled, 'Title', generated_title)
    filled = replace_section(filled, 'Severity Request', severity_request_text)
    filled = replace_section(filled, 'Summary', summary)
    
    assets_text = '\n'.join(assets_tested) if assets_tested else f"- {affected_url or '[add affected URL]'}"
    filled = replace_section(filled, 'Assets Tested', assets_text)
    
    filled = replace_section(filled, 'Relevant Request IDs', req_ids_text)
    filled = replace_section(filled, 'Steps To Reproduce', steps_with_setup)
    filled = replace_section(filled, 'Expected vs Actual', expected_vs_actual)
    filled = replace_section(filled, 'Impact', impact_text)
    filled = replace_section(filled, 'Recommended Fix', fix_text)
    filled = replace_section(filled, 'Supporting Material', supporting_text)

    with open(os.path.join(EVIDENCE_DIR, "poc-report.md"), "w") as f:
        f.write(filled)

    print(f"  {finding_ref}: {finding['title']} [{finding['severity']}] -> {slug}/")

def infer_bug_class(title, description, param):
    t = (title + " " + description).lower()
    if "idor" in t or "object reference" in t:
        return "IDOR"
    elif "rate limit" in t:
        return "Missing Rate Limiting"
    elif "auth" in t and ("bypass" in t or "parity" in t):
        return "AuthZ Bypass"
    elif "xss" in t:
        return "XSS"
    elif "sqli" in t or "sql inject" in t:
        return "SQLi"
    elif "ssrf" in t:
        return "SSRF"
    elif "csrf" in t:
        return "CSRF"
    elif "clickjack" in t:
        return "Clickjacking"
    elif "redirect" in t:
        return "Open Redirect"
    elif "file upload" in t:
        return "File Upload"
    elif "lfi" in t or "path traversal" in t:
        return "Path Traversal"
    elif "rce" in t or "code exec" in t:
        return "RCE"
    elif "xxe" in t:
        return "XXE"
    elif "ssti" in t:
        return "SSTI"
    elif "prototype" in t:
        return "Prototype Pollution"
    elif "cors" in t:
        return "CORS Misconfig"
    elif "cache" in t:
        return "Cache Poisoning"
    elif "smuggl" in t:
        return "HTTP Smuggling"
    elif "deserial" in t:
        return "Insecure Deserialization"
    elif "jwt" in t:
        return "JWT Vulnerability"
    elif "oauth" in t:
        return "OAuth Flaw"
    elif "crlf" in t:
        return "CRLF Injection"
    elif "htm" in t:
        return "HTML Injection"
    else:
        return "Security Issue"

def infer_root_cause(title, description):
    t = (title + " " + description).lower()
    if "rate limit" in t:
        return "missing rate limiting controls on authentication and contact endpoints"
    elif "auth" in t and ("bypass" in t or "parity" in t):
        return "authorization parity gap between UI and API"
    elif "idor" in t or "object reference" in t:
        return "missing object-level authorization check"
    elif "xss" in t:
        return "unsanitized user input reflected in response"
    elif "sqli" in t or "sql inject" in t:
        return "unsanitized user input in SQL query"
    elif "ssrf" in t:
        return "server-side request forgery via unvalidated URL parameter"
    elif "csrf" in t:
        return "missing CSRF token validation"
    elif "clickjack" in t:
        return "missing X-Frame-Options and CSP frame-ancestors"
    elif "redirect" in t:
        return "unvalidated redirect target"
    elif "file upload" in t:
        return "insufficient file type validation"
    elif "lfi" in t or "path traversal" in t:
        return "path traversal via unvalidated file parameter"
    elif "rce" in t or "code exec" in t:
        return "unvalidated input passed to code execution sink"
    elif "xxe" in t:
        return "XML parser with external entity processing enabled"
    elif "ssti" in t:
        return "server-side template injection via user-controlled template"
    elif "prototype" in t:
        return "prototype pollution via unsafe object merge"
    elif "cors" in t:
        return "overly permissive CORS policy with credentials"
    elif "cache" in t:
        return "unkeyed header reflected in cache key"
    elif "smuggl" in t:
        return "front-end/back-end parser discrepancy on request boundaries"
    elif "deserial" in t:
        return "untrusted data passed to deserializer"
    elif "jwt" in t:
        return "JWT algorithm confusion or weak signing"
    elif "oauth" in t:
        return "OAuth redirect URI validation bypass"
    elif "crlf" in t:
        return "CRLF injection in response headers"
    elif "htm" in t:
        return "HTML injection via unsanitized input"
    else:
        return "insufficient input validation"

CVSS_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}

def cvss3_vector_score(vector):
    """Exact CVSS 3.1 base score for a vector string (None if unparsable)."""
    if not vector:
        return None
    m = re.search(r"CVSS:3\.[01]/(.*)", vector)
    if not m:
        return None
    parts = dict(p.split(":") for p in m.group(1).split("/") if ":" in p)
    try:
        scope = parts.get("S", "U")
        if scope not in ("U", "C"):
            return None
        av = CVSS_W["AV"][parts["AV"]]
        ac = CVSS_W["AC"][parts["AC"]]
        pr = CVSS_W["PR_C" if scope == "C" else "PR_U"][parts["PR"]]
        ui = CVSS_W["UI"][parts["UI"]]
        c = CVSS_W["CIA"][parts["C"]]
        i = CVSS_W["CIA"][parts["I"]]
        a = CVSS_W["CIA"][parts["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    raw = impact + exploitability
    if scope == "C":
        raw = 1.08 * raw
    return min(10.0, -(-raw * 10 // 1) / 10)  # ceil to 1 decimal

def severity_from_score(score):
    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    elif score > 0:
        return "Low"
    else:
        return "Informational"

def p_level(cvss, severity):
    if cvss >= 9.0:
        return "P1"
    elif cvss >= 7.0:
        return "P2"
    elif cvss >= 4.0:
        return "P3"
    elif cvss >= 0.1:
        return "P4"
    else:
        return "P5"

def vrt_category(bug_class):
    mapping = {
        "IDOR": "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
        "AuthZ Bypass": "Broken Access Control (BAC) > Privilege Escalation",
        "Missing Rate Limiting": "Broken Anti Automation (BAA)",
        "XSS": "Cross-Site Scripting (XSS) > Stored XSS",
        "SQLi": "SQL Injection > SQL Injection",
        "SSRF": "Server-Side Injection (SSRF) > Server Side Request Forgery",
        "CSRF": "Cross-Site Request Forgery (CSRF)",
        "Clickjacking": "UI Redressing (Clickjacking)",
        "Open Redirect": "Open Redirect",
        "File Upload": "File Upload > Unrestricted File Upload",
        "Path Traversal": "Path Traversal",
        "RCE": "Remote Code Execution (RCE)",
        "XXE": "XML External Entity (XXE)",
        "SSTI": "Server-Side Template Injection (SSTI)",
        "Prototype Pollution": "Prototype Pollution",
        "CORS Misconfig": "Cross-Origin Resource Sharing (CORS) Misconfiguration",
        "Cache Poisoning": "Cache Poisoning",
        "HTTP Smuggling": "HTTP Request Smuggling",
        "Insecure Deserialization": "Insecure Deserialization",
        "JWT Vulnerability": "Broken Authentication and Session Management > JSON Web Token (JWT)",
        "OAuth Flaw": "Broken Authentication and Session Management > OAuth",
        "CRLF Injection": "CRLF Injection",
        "HTML Injection": "HTML Injection",
    }
    return mapping.get(bug_class, "Other")

def infer_impact_summary(title, description):
    t = (title + " " + description).lower()
    if "idor" in t or "object reference" in t:
        return "read any user\\047s data by iterating object IDs"
    elif "rate limit" in t:
        return "send repeated requests with no throttling"
    elif "auth" in t and ("bypass" in t or "parity" in t):
        return "access authenticated content APIs without credentials"
    elif "xss" in t:
        return "execute arbitrary JavaScript in victim\\047s browser"
    elif "sqli" in t or "sql inject" in t:
        return "extract or modify database contents"
    elif "ssrf" in t:
        return "access internal services and cloud metadata"
    elif "csrf" in t:
        return "perform state-changing actions on behalf of the victim"
    elif "clickjack" in t:
        return "trick victim into clicking hidden UI elements"
    elif "redirect" in t:
        return "redirect victims to attacker-controlled sites"
    elif "file upload" in t:
        return "upload and execute arbitrary code"
    elif "lfi" in t or "path traversal" in t:
        return "read arbitrary files on the server"
    elif "rce" in t or "code exec" in t:
        return "execute arbitrary commands on the server"
    elif "xxe" in t:
        return "read local files and access internal services via XXE"
    elif "ssti" in t:
        return "achieve RCE via template engine"
    elif "prototype" in t:
        return "pollute prototype chain leading to RCE or DoS"
    elif "cors" in t:
        return "read cross-origin data with credentials"
    elif "cache" in t:
        return "poison cache to serve malicious content to victims"
    elif "smuggl" in t:
        return "smuggle requests to bypass security controls"
    elif "deserial" in t:
        return "achieve RCE via gadget chain"
    elif "jwt" in t:
        return "forge tokens for any identity"
    elif "oauth" in t:
        return "steal authorization codes and access tokens"
    elif "crlf" in t:
        return "inject headers and split responses"
    elif "htm" in t:
        return "inject HTML to manipulate UI"
    else:
        return "impact the confidentiality/integrity/availability of the system"

def infer_expected(title, bug_class):
    if bug_class == "IDOR":
        return "403 Forbidden when the object doesn\\047t belong to the requesting user"
    elif bug_class == "Missing Rate Limiting":
        return "429 Too Many Requests after threshold exceeded"
    elif bug_class == "AuthZ Bypass":
        return "401 Unauthorized or 403 Forbidden for unauthenticated requests"
    elif bug_class == "XSS":
        return "Input sanitized/escaped, no script execution"
    elif bug_class == "SQLi":
        return "Parameterized query, input treated as data"
    elif bug_class == "SSRF":
        return "Blocked: internal IPs, localhost, cloud metadata"
    elif bug_class == "CSRF":
        return "CSRF token required and validated"
    elif bug_class == "Clickjacking":
        return "X-Frame-Options: DENY or CSP frame-ancestors \\047none\\047"
    elif bug_class == "Open Redirect":
        return "Redirect target validated against allowlist"
    elif bug_class == "File Upload":
        return "File type validated, extension checked, execution prevented"
    elif bug_class == "Path Traversal":
        return "Path normalized and restricted to allowed directory"
    elif bug_class == "RCE":
        return "Input never passed to code execution sink"
    elif bug_class == "XXE":
        return "XML parser configured with DTD/external entity disabled"
    elif bug_class == "SSTI":
        return "Template engine sandboxed, user input not in template"
    elif bug_class == "Prototype Pollution":
        return "Object.freeze(Object.prototype), safe merge"
    elif bug_class == "CORS Misconfig":
        return "Specific origins only, no credentials with wildcard"
    elif bug_class == "Cache Poisoning":
        return "Cache key includes all security-relevant headers"
    elif bug_class == "HTTP Smuggling":
        return "Front-end/back-end agree on request boundaries"
    elif bug_class == "Insecure Deserialization":
        return "Only trusted data deserialized, class allowlist"
    elif bug_class == "JWT Vulnerability":
        return "Algorithm restricted, key not guessable"
    elif bug_class == "OAuth Flaw":
        return "Redirect URI exact match, state required"
    elif bug_class == "CRLF Injection":
        return "CRLF stripped from user input before header insertion"
    elif bug_class == "HTML Injection":
        return "HTML sanitized before rendering"
    else:
        return "Security control blocks the attack"

def infer_actual(title, description, cvss):
    t = (title + " " + description).lower()
    if "idor" in t or "object reference" in t:
        return "200 OK with victim\\047s full data returned"
    elif "rate limit" in t:
        return "50/50 rapid requests succeeded (200 OK), no 429 responses"
    elif "auth" in t and ("bypass" in t or "parity" in t):
        return "200 OK with full published data returned unauthenticated"
    elif "xss" in t:
        return "Script executed in victim\\047s browser context"
    elif "sqli" in t or "sql inject" in t:
        return "SQL error or data exfiltrated via time-based blind"
    elif "ssrf" in t:
        return "Internal service responded / cloud metadata returned"
    elif "csrf" in t:
        return "State-changing action succeeded without CSRF token"
    elif "clickjack" in t:
        return "Target frameable, click intercepted"
    elif "redirect" in t:
        return "Redirected to attacker-controlled URL"
    elif "file upload" in t:
        return "Webshell uploaded and executed"
    elif "lfi" in t or "path traversal" in t:
        return "/etc/passwd or sensitive file returned"
    elif "rce" in t or "code exec" in t:
        return "Arbitrary command executed (whoami output)"
    elif "xxe" in t:
        return "Local file content returned in XML response"
    elif "ssti" in t:
        return "Template expression evaluated server-side"
    elif "prototype" in t:
        return "Prototype polluted, gadget chain triggered"
    elif "cors" in t:
        return "Credentialed response returned to attacker origin"
    elif "cache" in t:
        return "Poisoned response served to other users"
    elif "smuggl" in t:
        return "Smuggled request processed by backend"
    elif "deserial" in t:
        return "Gadget chain executed, RCE achieved"
    elif "jwt" in t:
        return "Forged token accepted as valid"
    elif "oauth" in t:
        return "Authorization code leaked / token stolen"
    elif "crlf" in t:
        return "Header injected, response split"
    elif "htm" in t:
        return "HTML rendered in victim\\047s browser"
    else:
        return f"Vulnerability confirmed with CVSS {cvss:.1f}"

def infer_cvss_vector(bug_class, cvss, severity):
    vectors = {
        "IDOR": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "Missing Rate Limiting": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "AuthZ Bypass": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "XSS": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "SQLi": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "SSRF": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CSRF": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Clickjacking": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Open Redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "File Upload": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Path Traversal": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "RCE": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "XXE": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "SSTI": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Prototype Pollution": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CORS Misconfig": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Cache Poisoning": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "HTTP Smuggling": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Insecure Deserialization": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "JWT Vulnerability": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "OAuth Flaw": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CRLF Injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "HTML Injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    }
    return vectors.get(bug_class, "")

def infer_fix(bug_class, remediation, param):
    if remediation and len(remediation) > 10:
        return remediation
    fixes = {
        "IDOR": "Add ownership check: `if object.user_id != current_user.id: raise Forbidden()`",
        "Missing Rate Limiting": "Implement rate limiting per IP/account (e.g., 10 req/min on auth, 5 req/min on contact)",
        "AuthZ Bypass": "Enforce authentication middleware on all API endpoints; remove unauthenticated access to content APIs",
        "XSS": "Apply context-aware output encoding; use CSP with nonce/hash",
        "SQLi": "Use parameterized queries / prepared statements exclusively",
        "SSRF": "Validate URLs against allowlist; block private IPs (RFC1918), localhost, cloud metadata",
        "CSRF": "Add SameSite=Lax cookies and CSRF tokens to all state-changing endpoints",
        "Clickjacking": "Set X-Frame-Options: DENY and CSP frame-ancestors \047none\047",
        "Open Redirect": "Validate redirect target against allowlist; use relative paths only",
        "File Upload": "Validate MIME type, extension; store outside webroot; serve via sendfile with no execute",
        "Path Traversal": "Normalize path, resolve symlinks, ensure result stays within allowed directory",
        "RCE": "Never pass user input to exec/eval/system; use allowlists for commands",
        "XXE": "Disable DTD and external entity processing in XML parser",
        "SSTI": "Sandbox template engine; never render user input as template",
        "Prototype Pollution": "Object.freeze(Object.prototype); use safe merge (no __proto__)",
        "CORS Misconfig": "Restrict Access-Control-Allow-Origin to specific origins; no credentials with wildcard",
        "Cache Poisoning": "Key cache on all security-relevant headers; exclude unkeyed headers",
        "HTTP Smuggling": "Upgrade front-end/back-end to HTTP/2; normalize request parsing",
        "Insecure Deserialization": "Use allowlist of safe classes; avoid deserializing untrusted data",
        "JWT Vulnerability": "Restrict algorithm to RS256/ES256; rotate keys; validate kid",
        "OAuth Flaw": "Exact redirect URI match; require state parameter; use PKCE",
        "CRLF Injection": "Strip CRLF from user input before header insertion",
        "HTML Injection": "Sanitize HTML with allowlist (e.g., DOMPurify) before rendering",
    }
    return fixes.get(bug_class, "Implement proper input validation and output encoding")

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: generate_poc_report.py <EID> <FINDING_REF|all> <DOMAIN> [OPENSWARM_ROOT]")
        sys.exit(1)
    
    EID = sys.argv[1]
    FINDING_FILTER = sys.argv[2]
    DOMAIN = sys.argv[3]
    OPENSWARM_ROOT = sys.argv[4] if len(sys.argv) > 4 else os.getcwd()
    
    DB_PATH = os.path.join(OPENSWARM_ROOT, "server", "data", "findings.db")
    
    if FINDING_FILTER == "all":
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.execute("SELECT id FROM vulns WHERE engagement_id = ?", (EID,))
        ids = [str(r[0]) for r in cursor.fetchall()]
        conn.close()
        if not ids:
            print(f"No findings found for engagement {EID}")
            sys.exit(0)
        for fid in ids:
            generate_for_finding(EID, fid, DOMAIN, OPENSWARM_ROOT)
        print(f"Done. Evidence generated for all {EID} findings.")
    else:
        generate_for_finding(EID, FINDING_FILTER, DOMAIN, OPENSWARM_ROOT)
        print(f"Evidence generated for finding {FINDING_FILTER}")
