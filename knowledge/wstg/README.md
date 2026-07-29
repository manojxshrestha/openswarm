# OWASP WSTG Knowledge Base

This directory contains pentest instructions based on the OWASP Web Security Testing Guide (WSTG) v4.2. Full coverage: **109 test cases** across all 13 categories.

## Categories

| # | Code | Category | Tests |
|---|------|----------|-------|
| 01 | INFO | Information Gathering | 10 |
| 02 | CONF | Configuration and Deployment Management | 14 |
| 03 | IDNT | Identity Management | 5 |
| 04 | ATHN | Authentication | 11 |
| 05 | ATHZ | Authorization | 5 |
| 06 | SESS | Session Management | 11 |
| 07 | INPV | Input Validation | 20 |
| 08 | ERRH | Error Handling | 2 |
| 09 | CRYP | Cryptography | 4 |
| 10 | BUSL | Business Logic | 10 |
| 11 | CLNT | Client-Side | 14 |
| 12 | APIT | API Testing | 3 |

**Total: 109 tests**

## Adding New Tests

1. Create a markdown file in the appropriate category directory
2. Name it `WSTG-<CODE>-<NUMBER>.md` (e.g., `WSTG-INPV-03.md`)
3. Include YAML frontmatter with `id`, `title`, `category`, `severity_range`
4. Follow the standard sections: Summary, Test Objectives, Prerequisites, Test Steps (with CLI Actions), Payloads, Detection Criteria, Severity Assessment, Remediation, References

## Agent → WSTG Mapping

Maps every hunt agent to the relevant OWASP WSTG test cases. The empty agents have no
dedicated WSTG test — they rely on custom methodology defined in their SKILL.md.

### Information Gathering

| Agent | WSTG ID | Test Title |
|---|---|---|
| analyze | WSTG-INFO-01 | Conduct Search Engine Discovery and Reconnaissance |
|  | WSTG-INFO-02 | Fingerprint Web Server |
| dirbrute | WSTG-INFO-04 | Enumerate Applications on Webserver |
| hunt-ntlm-info | WSTG-INFO-06 | Identify Application Entry Points |
| hunt-subdomain | WSTG-CONF-10 | Test for Subdomain Takeover |
|  | WSTG-INFO-03 | Review Webserver Metafiles for Information Leakage |

### Input Validation

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-cmdi | WSTG-INPV-12 | Testing for Command Injection |
| hunt-crlf | WSTG-INPV-15 | Testing for HTTP Splitting/Smuggling |
| hunt-file-upload | WSTG-BUSL-08 | Test Upload of Unexpected File Types |
|  | WSTG-BUSL-09 | Test Upload of Malicious Files |
| hunt-graphql | WSTG-APIT-01 | Testing GraphQL |
| hunt-host-header | WSTG-INPV-17 | Testing for Host Header Injection |
| hunt-http-param-pollution | WSTG-INPV-04 | Testing for HTTP Parameter Pollution |
| hunt-http-smuggling | WSTG-INPV-15 | Testing for HTTP Splitting/Smuggling |
|  | WSTG-INPV-16 | Testing for HTTP Incoming Requests |
|  | WSTG-INPV-17 | Testing for Host Header Injection |
| hunt-ldap | WSTG-INPV-06 | Testing for LDAP Injection |
| hunt-open-redirect | WSTG-CLNT-04 | Testing for Client-side URL Redirect |
| hunt-prototype-pollution | WSTG-CLNT-14 | Testing for Client-side Prototype Pollution |
| hunt-rce | WSTG-INPV-11 | Testing for Code Injection |
|  | WSTG-INPV-12 | Testing for Command Injection |
| hunt-soap | WSTG-APIT-03 | Testing SOAP/XML Web Services |
| hunt-sqli | WSTG-INPV-05 | Testing for SQL Injection |
| hunt-ssrf | WSTG-INPV-19 | Testing for Server-Side Request Forgery |
| hunt-ssrf-cloud | WSTG-INPV-19 | Testing for Server-Side Request Forgery |
| hunt-ssti | WSTG-INPV-18 | Testing for Server-Side Template Injection |
| hunt-xss | WSTG-INPV-01 | Testing for Reflected Cross-Site Scripting |
|  | WSTG-INPV-02 | Testing for Stored Cross-Site Scripting |
|  | WSTG-CLNT-01 | Testing for DOM-Based Cross-Site Scripting |
| hunt-xxe | WSTG-INPV-08 | Testing for XML Injection |
|  | WSTG-INPV-20 | Testing for XML External Entity Injection |
| hunt-cache-poison | WSTG-INPV-14 | Testing for Incubated Vulnerabilities |
|  | WSTG-INPV-17 | Testing for Host Header Injection |
| hunt-llm-ai | WSTG-INPV-20 | Testing for XML External Entity Injection |
| hunt-dependency-confusion | — | *(no matching WSTG test)* |
| hunt-deserialization | — | *(no matching WSTG test)* |
| hunt-lfi | — | *(no matching WSTG test)* |
| hunt-misc | — | *(no matching WSTG test)* |
| hunt-nosqli | — | *(no matching WSTG test)* |

### Authentication

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-ato | WSTG-ATHN-03 | Testing for Weak Lock Out Mechanism |
|  | WSTG-ATHN-04 | Testing for Bypassing Authentication Schema |
|  | WSTG-ATHN-07 | Testing for Weak Password Policy |
|  | WSTG-IDNT-01 | Test Role Definitions |
|  | WSTG-IDNT-02 | Test User Registration Process |
|  | WSTG-IDNT-03 | Test Account Provisioning Process |
|  | WSTG-IDNT-04 | Testing for Account Enumeration and Guessability |
|  | WSTG-IDNT-05 | Testing for Weak or Unenforced Username Policy |
| hunt-auth-bypass | WSTG-ATHN-01 | Testing for Credentials Transported over an Encrypted Channel |
|  | WSTG-ATHN-02 | Testing for Default Credentials |
| hunt-brute-force | WSTG-ATHN-07 | Testing for Weak Password Policy |
|  | WSTG-ATHN-09 | Testing for Weak Password Change or Reset Functionality |
| hunt-jwt-confusion | WSTG-SESS-10 | Testing JSON Web Tokens |
| hunt-mfa-bypass | WSTG-ATHN-11 | Testing Multi-Factor Authentication |
| hunt-oauth | WSTG-ATHZ-05 | Testing for OAuth and Authorization Weaknesses |
| hunt-saml | — | *(no matching WSTG test)* |

### Authorization

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-idor | WSTG-ATHZ-01 | Testing for Insecure Direct Object References |
|  | WSTG-ATHZ-02 | Testing for Bypassing Authorization Schema |
|  | WSTG-ATHZ-04 | Testing for Insecure Direct Object References |
| hunt-mass-assignment | WSTG-ATHZ-03 | Testing for Privilege Escalation |

### Session Management

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-csrf | WSTG-SESS-05 | Testing for Cross Site Request Forgery |
| hunt-session | WSTG-SESS-01 | Testing for Session Management Schema |
|  | WSTG-SESS-02 | Testing for Cookies Attributes |
|  | WSTG-SESS-03 | Testing for Session Fixation |
|  | WSTG-SESS-04 | Testing for Exposed Session Variables |
|  | WSTG-SESS-06 | Testing for Logout Functionality |
|  | WSTG-SESS-07 | Testing Session Timeout |
|  | WSTG-SESS-08 | Testing for Session Puzzling |

### Client-Side

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-clickjacking | WSTG-CLNT-08 | Testing for Clickjacking |
| hunt-cors | WSTG-CLNT-07 | Testing Cross Origin Resource Sharing |
| hunt-dom | WSTG-CLNT-01 | Testing for DOM-Based Cross-Site Scripting |
|  | WSTG-CLNT-02 | Testing for JavaScript Execution |
| hunt-websocket | WSTG-CLNT-09 | Testing WebSockets |

### Business Logic

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-business-logic | WSTG-BUSL-01 | Test Business Logic Data Validation |
|  | WSTG-BUSL-02 | Test Ability to Forge Requests |
|  | WSTG-BUSL-03 | Test Integrity Checks |
|  | WSTG-BUSL-04 | Test for Process Timing |
|  | WSTG-BUSL-05 | Test Number of Times a Function Can Be Used |
|  | WSTG-BUSL-06 | Testing for the Circumvention of Work Flows |
|  | WSTG-BUSL-07 | Test Defenses Against Application Misuse |
|  | WSTG-BUSL-08 | Test Upload of Unexpected File Types |
|  | WSTG-BUSL-09 | Test Upload of Malicious Files |
|  | WSTG-BUSL-10 | Test Payment Functionality |
| hunt-race-condition | WSTG-BUSL-01 | Test Business Logic Data Validation |
|  | WSTG-BUSL-04 | Test for Process Timing |

### Configuration & Deployment

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-api-misconfig | WSTG-CONF-01 | Test Network Infrastructure Configuration |
|  | WSTG-CONF-06 | Test HTTP Methods |
| hunt-aspnet | WSTG-CONF-02 | Test Application Platform Configuration |
|  | WSTG-CONF-06 | Test HTTP Methods |
| hunt-cicd | WSTG-CONF-01 | Test Network Infrastructure Configuration |
| hunt-cloud-misconfig | WSTG-CONF-11 | Test Cloud Storage |
| hunt-k8s | WSTG-CONF-01 | Test Network Infrastructure Configuration |
| hunt-laravel | WSTG-CONF-01 | Test Network Infrastructure Configuration |
| hunt-nextjs | WSTG-CONF-01 | Test Network Infrastructure Configuration |
|  | WSTG-CONF-05 | Enumerate Infrastructure and Application Admin Interfaces |
| hunt-sharepoint | WSTG-CONF-01 | Test Network Infrastructure Configuration |
| hunt-source-leak | WSTG-CONF-05 | Enumerate Infrastructure and Application Admin Interfaces |
|  | WSTG-INFO-01 | Conduct Search Engine Discovery and Reconnaissance |
|  | WSTG-INFO-02 | Fingerprint Web Server |
|  | WSTG-ERRH-01 | Testing for Improper Error Handling |
|  | WSTG-ERRH-02 | Testing for Stack Traces |
| hunt-springboot | WSTG-CONF-03 | Test File Extensions Handling for Sensitive Information |
|  | WSTG-CONF-04 | Review Old Backup and Unreferenced Files |

### Cryptography

| Agent | WSTG ID | Test Title |
|---|---|---|
| hunt-tls-network | WSTG-CRYP-01 | Testing for Weak Transport Layer Security |
|  | WSTG-CRYP-02 | Testing for Padding Oracle |
|  | WSTG-CRYP-03 | Testing for Sensitive Information Sent via Unencrypted Channels |
|  | WSTG-CRYP-04 | Testing for Weak Encryption |
