#!/usr/bin/env python3
"""
Generate PoC report for a finding using templates/poc-report-template.md
"""
import sqlite3, os, glob, re, sys

def generate_for_finding(EID, FINDING_REF, DOMAIN, OPENSWARM_ROOT):
    DB_PATH = os.path.join(OPENSWARM_ROOT, 'server', 'data', 'findings.db')
    TEMPLATE_PATH = os.path.join(OPENSWARM_ROOT, 'templates', 'poc-report-template.md')
    
    with open(TEMPLATE_PATH) as f:
        TEMPLATE_CONTENT = f.read()
    
    # Strip template intro guidance - keep only from first ## section onwards
    first_section = TEMPLATE_CONTENT.find('## ')
    if first_section > 0:
        TEMPLATE_CONTENT = TEMPLATE_CONTENT[first_section:]

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        FINDING_ID = int(FINDING_REF)
        cursor = conn.execute("""SELECT id, engagement_id, title, severity, cvss, cve, mitre_id, test_id, tool_used, status, poc_output, affected_url, affected_parameter, description, evidence, remediation, domain, created_at, updated_at, finding_ref, poc_token, confidence FROM vulns WHERE id = ? AND engagement_id = ?""", (FINDING_ID, EID))
    except ValueError:
        cursor = conn.execute("""SELECT id, engagement_id, title, severity, cvss, cve, mitre_id, test_id, tool_used, status, poc_output, affected_url, affected_parameter, description, evidence, remediation, domain, created_at, updated_at, finding_ref, poc_token, confidence FROM vulns WHERE finding_ref = ? AND engagement_id = ?""", (FINDING_REF, EID))
    row = cursor.fetchone()
    if not row:
        print(f"ERROR: Finding {FINDING_ID} not found", flush=True)
        sys.exit(1)

    finding = dict(row)
    conn.close()

    finding_ref = finding.get("finding_ref") or f"FINDING-{finding['id']:03d}"
    ref_num = finding['id']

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
        supporting.append(f"  * `{os.path.basename(f)}` -- PoC screenshot")
    for f in request_logs:
        supporting.append(f"  * `{os.path.basename(f)}` -- HTTP request/response")
    for f in collab_files:
        supporting.append(f"  * `{os.path.basename(f)}` -- Collaborator interaction")

    existing_evidence = os.path.join(EVIDENCE_DIR, "evidence.md")
    existing_request = os.path.join(EVIDENCE_DIR, "request.txt")
    has_existing_evidence = os.path.exists(existing_evidence)
    has_existing_request = os.path.exists(existing_request)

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

    if not has_existing_request:
        req_path = os.path.join(EVIDENCE_DIR, "request.txt")
        if request_body:
            header = f"# Evidence for {finding_ref}: {finding['title']}\n# URL: {finding.get('affected_url','')}\n# Tool: {finding.get('tool_used','')}\n\n"
            with open(req_path, "w") as f:
                f.write(header + request_body)
        else:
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

    req_ids_text = ", ".join(req_ids) if req_ids else "[not captured -- raw HTTP in request.txt]"

    supporting_text = '\n'.join(supporting) if supporting else "  * `evidence.md` -- Full vulnerability documentation\n  * `request.txt` -- Raw HTTP request/response evidence"

    root_cause = ""
    title_lower = title.lower()
    if "rate limit" in title_lower:
        root_cause = "missing rate limiting controls on authentication and contact endpoints"
    elif "auth" in title_lower or "authorization" in title_lower or "authz" in title_lower:
        root_cause = "authorization parity gap between UI and API"
    elif "sql" in title_lower or "sqli" in title_lower:
        root_cause = "unsanitized user input in SQL query"
    elif "xss" in title_lower:
        root_cause = "unsanitized user input reflected in response"
    elif "idor" in title_lower or "object reference" in title_lower:
        root_cause = "missing object-level authorization check"
    elif "ssrf" in title_lower:
        root_cause = "server-side request forgery via unvalidated URL parameter"
    else:
        root_cause = "[root cause in one line]"

    impact_stmt = description[:200] if description else raw_evidence[:200]
    summary = f"I reproduced {title.lower()} on {affected_url or 'the target'}. Root cause: {root_cause}. Concrete impact: {impact_stmt}."

    filled = TEMPLATE_CONTENT
    # -- Fill the template using replace_section --
    def replace_section(text, section_name, new_content):
        '''Replace a template section's placeholder with new content, preserving next section header.'''
        pattern = rf'(## {re.escape(section_name)}:.*?)(## [A-Za-z ]+:|\Z)'
        def repl(match):
            next_header = match.group(2)
            if next_header == '\Z' or next_header == '':
                return f'## {section_name}:\n{new_content}\n\n'
            else:
                return f'## {section_name}:\n{new_content}\n\n{next_header}'
        return re.sub(pattern, repl, text, flags=re.DOTALL)

    # Replace Summary section
    filled = replace_section(filled, 'Summary', summary)

    # Replace Assets Tested section
    assets_text = '\n'.join(assets_tested) if assets_tested else f"- {affected_url or '[add affected URL]'}"
    filled = replace_section(filled, 'Assets Tested', assets_text)

    # Replace Relevant Request IDs section
    filled = replace_section(filled, 'Relevant Request IDs', req_ids_text)

    # Replace Steps To Reproduce section
    steps_text = '\n'.join(repro_steps)
    filled = replace_section(filled, 'Steps To Reproduce', steps_text)

    # Replace Supporting Material section
    filled = replace_section(filled, 'Supporting Material', supporting_text)

    with open(os.path.join(EVIDENCE_DIR, "poc-report.md"), "w") as f:
        f.write(filled)

    print(f"  {finding_ref}: {finding['title']} [{finding['severity']}] -> {slug}/")

if __name__ == '__main__':
    if len(sys.argv) < 4:
        print("Usage: generate_poc_report.py <EID> <FINDING_REF|all> <DOMAIN> [OPENSWARM_ROOT]")
        sys.exit(1)
    
    EID = sys.argv[1]
    FINDING_FILTER = sys.argv[2]
    DOMAIN = sys.argv[3]
    OPENSWARM_ROOT = sys.argv[4] if len(sys.argv) > 4 else os.getcwd()
    
    DB_PATH = os.path.join(OPENSWARM_ROOT, 'server', 'data', 'findings.db')
    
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
