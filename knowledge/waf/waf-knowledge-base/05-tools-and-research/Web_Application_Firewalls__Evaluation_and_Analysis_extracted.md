---
id: PAPERS-Web_Application_Firewalls__Eva
title: Web Application Firewalls - Evaluation and Analysis
category: Research Papers
severity_range: Informational
source_file: (archived) papers/Web Application Firewalls - Evaluation and Analysis.pdf
---

# Web Application Firewalls - Evaluation and Analysis

**Category:** Research Paper
**Original file:** (archived) papers/Web Application Firewalls - Evaluation and Analysis.pdf

**Authors:** Andreas Karakannas, George Thessalonikefs
**Affiliation:** University of Amsterdam, System & Network Engineering MSc
**Date:** June 1, 2014

## Abstract

In order to overcome the security vulnerabilities of web applications most organizations are turning to
Web Application Firewall (WAF) solutions. WAFs are residing between a web application and the network
and they operate at the application layer (HTTP, HTTPS), providing better content filtering capabilities
compared to the traditional firewall solutions. This report tries to document the effectiveness of Web
Application Firewalls against the most well-known web application vulnerabilities, and the techniques
used by WAF solutions for detection and prevention of those attacks.

## 1 Introduction

As the world of Internet is continuously evolving, the number of hosted web applications is continuously
increasing. Bad programming practices during the application's development or bugs found in software
applications (e.g., web servers), can pose the operation of the web application, the information stored
in its database or the operation of the hosting machine at risk. In order to overcome the security
vulnerabilities of web applications most organizations are turning to web application firewall (WAF)
solutions. WAFs are residing between a web application and the network and they operate at the
application layer (HTTP, HTTPS), providing better content filtering capabilities compared to the
traditional firewall solutions.

Today, many open source WAF solutions are used based on out-of-the-box strength policies by IT-
security engineers. In this project, we will focus on the effectiveness of open source WAFs against
well-known web application attacks and we will analyze/correlate it with the methods/techniques
that each WAF uses for finding and preventing these attacks.

### 1.1 Research Questions

**Main question:**
How can the effectiveness of WAF solutions be correlated with the detection and prevention techniques?

**Sub Questions:**
- What is the effectiveness of Web Application Firewalls against the most well-known web application vulnerabilities?
- What techniques are used by WAF solutions for detection and prevention of these vulnerabilities?

### 1.2 Related Work

As far as we investigated in related work, there is no scientific paper evaluating the effectiveness of
the methods/techniques that are used by WAF solutions for detecting and preventing web applications
attacks. Most of the related work [1], [2], [3] is done on evaluating WAF solutions in terms of security
effectiveness, performance, stability, reliability, management and configuration. Web Application Security
Consortium in the paper Web Application Firewall Evaluation Criteria [4] has defined a list of categories
that has to be taken into account when evaluating WAF solutions.

## 2 Open Source WAFs

Through our research we came across various open source WAFs. Some of them were outdated
(Guardian@JUMPERZ.NET, OpenWAF), others have gone commercial (Binary Sec), others are targeted
to specific applications (WebCastellum, only for Java EE containers) or new solutions are still in the
development phase (IronBee).

This list leaves us with the community's most sought after open source WAFs, ModSecurity for the
Apache server and AQTronix's WebKnight for Microsoft's IIS.

### 2.1 ModSecurity

ModSecurity is a module available for Apache that comes with no rules by default. It offers a powerful
rule engine that allows for extensive definition and customization of rules. OWASP offers the ModSecurity
Core Rule Set (CRS) which aims to "provide an easily pluggable set of generic attack detection rules
that provide a base level of protection for any web application" [1]. From now on we consider an
installation of ModSecurity including the OWASP CRS as a default installation.

ModSecurity has two main modes of operation:

**Self-Contained:** If any rule matches, ModSecurity will block the request. This mode is very strict and
demands a fine-grained ruleset customized specifically for a given application.

**Collaborative Detection:** Operates in a "delayed blocking" fashion. Each rule contributes to anomaly
scores (inbound and outbound). Rules are divided into four categories with different points: critical,
error, warning and notice. When the threshold is reached, the request is blocked.

Throughout this research we use the second mode of operation as it is more suited for a generic
default configuration regardless of the web application.

### 2.2 AQTronix WebKnight

WebKnight is installed as a global filter on the server and comes with a default configuration. It uses
XML files that can be visually represented with the WAF's own Config program.

Although WebKnight does not offer a rule engine for users to craft their own rules, it is user friendly
and allows for easy customization. Regular expressions are available in selected fields and most sections
contain fixed values that are part of a list.

WebKnight's mode of operation is to block traffic that matches options generating ALERT messages.
WARNINGS are given as log messages when less significant options match or when an option provides
a threshold.

## 3 OWASP Top Ten - 2013

The Open Web Application Security Project (OWASP) is a free and open community which main focus
is to provide methodologies, documentation, tools and technologies on improving the security of web
applications.

One of the main projects of OWASP is the Web Application Firewall Evaluation Criteria (WAFEC) [2]
in which a framework for effectively evaluating the strengths and weaknesses of WAF solutions is defined.

OWASP Top Ten - 2013 risks:
- **A1 – Injection:** SQL, OS and LDAP injection. Occurs when untrusted commands/data are sent to an interpreter.
- **A2 – Broken Authentication & Session Management:** Weaknesses in authentication and session management.
- **A3 – Cross-Site Scripting (XSS):** Untrusted functions sent and executed in a user's browser.
- **A4 – Insecure Direct Object References:** Exposing object references to the user.
- **A5 – Security Misconfiguration:** Default settings and unupdated software.
- **A6 – Sensitive Data Exposure:** Security critical data not properly protected.
- **A7 – Missing Function Level Access Control:** Improper authorization handling.
- **A8 – Cross-Site Request Forgery (CSRF):** Forged requests using authenticated sessions.
- **A9 – Using Components with Known Vulnerabilities:** Libraries/frameworks with known vulnerabilities.
- **A10 – Unvalidated Redirects and Forwards:** Redirecting users without proper validation.

## 4 Approach and Scope

### 4.1 Experimental Environment

We set up an Ubuntu 14.04 server with Apache 2.4.7 and a Windows 2012 Server with IIS 8.5.
Both had MySQL 5.6 and PHP 5.5. ModSecurity and WebKnight were installed respectively.
Damn Vulnerable Web Application (DVWA) and Mutillidae were used as vulnerable web applications.

### 4.2 Approach

We attempted attacks without a WAF and documented results. Successful attacks were used against
the WAF solutions.

| OWASP Top 10 - 2013 | Successful attack performed |
|---------------------|---------------------------|
| A1 – Injection | ✓ |
| A2 – Broken Authentication and Session Management | ✓ |
| A3 – Cross-Site Scripting | ✓ |
| A4 – Insecure Direct Object References | ✓ |
| A5 – Security Misconfiguration | ✓ |
| A6 – Sensitive Data Exposure | ? |
| A7 – Missing Function Level Access Control | x |
| A8 – Cross-Site Request Forgery | ✓ |
| A9 – Using Components with Known Vulnerabilities | x |
| A10 – Unvalidated Redirects and Forwards | x |

**Table 4.1: OWASP Top 10 - 2013, successful attacks performed**

| OWASP Top 10 - 2013 | Attack performed | Tool used |
|---------------------|-----------------|-----------|
| A1 – Injection | SQL injection | Sqlmap |
| | Command injection | Manually |
| A2 – Broken Auth & Session Mgmt | Bypass auth with SQLi | Manually |
| | Bypass auth with brute force | Hydra |
| A3 – Cross-Site Scripting | XSS stored | Manually |
| A4 – Insecure Direct Object References | Modify object reference value | Cookie Manager |
| A5 – Security Misconfiguration | Upload and execute php file | Manually |
| A8 – Cross-Site Request Forgery | CSRF to change user credentials | Manually |

**Table 4.2: Web attacks performed and tools used**

**SQL Injection (SQLi):** Sqlmap was used with various tamper scripts to change encoding for bypassing detection.

**Command Injection:** Performed manually in pages allowing OS communication (e.g., pinging an IP).

**Bypass authentication with SQL Injection:** Manual SQLi in the password field with different encodings.

**Bypass authentication with Brute Force:** THC-Hydra with a 500-password dictionary.

**XSS Stored:** JavaScript code stored in text fields for later execution by other users.

**Insecure Direct Object References:** Modified cookie value using Cookie Manager to access other accounts.

**Upload and execute php file:** Metasploit php/meterpreter/reverse_tcp payload uploaded and executed.

**Cross Site Request Forgery:** Authenticated cookie with URL GET request to change password.

## 5 Results & Evaluation

| OWASP Top 10 - 2013 | Attack | ModSecurity | WebKnight |
|---------------------|--------|-------------|-----------|
| A1 – Injection | SQL injection | Blocked | Bypassed |
| | Command injection | Blocked | Blocked |
| A2 – Broken Auth & Session Mgmt | Bypass auth with SQLi | Blocked | Bypassed |
| | Bypass auth with brute force | Bypassed | Bypassed |
| A3 – Cross-Site Scripting | XSS stored | Blocked | Bypassed |
| A4 – Insecure Direct Object References | Modify object reference | Bypassed | Bypassed |
| A5 – Security Misconfiguration | Upload php backdoor | Bypassed | Blocked |
| A8 – Cross-Site Request Forgery | CSRF change credentials | Blocked | Bypassed |

**Table 5.1: Results overview**

### 5.1 A1 – Injection

**SQL Injection**

ModSecurity: All attempts were blocked. Extensive list of regular expressions filters parameters for SQLi.

WebKnight: One successful attempt using the 'apostrophenullencode' tamper script:
```
Normal SQLi:           ' or '1'='1
Apostrophenullencode:  %00%27 or %00%271%00%27=%00%271
```
WebKnight detects 'or' but the double Unicode encoding for apostrophe goes undetected.

**Command Injection**

ModSecurity: Limited command injection was possible. Blacklist includes executables (uname, shutdown) and files (etc, passwd). Commands like `ifconfig` and `ip route` could gather information.

WebKnight: Blacklist blocks cmd.exe but not 'cmd'. Path traversal in allowed paths is permitted.

### 5.2 A2 – Broken Authentication and Session Management

**Bypass auth with SQLi**

ModSecurity: Blocked. Resistant to SQLi attempts.

WebKnight: Bypassed by substituting 'or' with '||'. Logical operators were absent from SQLi keywords.

**Bypass auth with Brute Force**

ModSecurity: No default protection. Experimentation rule available but not optimal (could block NAT gateways).

WebKnight: Similar blocking mechanism available by default but only effective on HTTP Authentication (401) pages.

### 5.3 A3 – Cross-Site Scripting (stored)

ModSecurity: Blocked all attempts. Extensive regex list covering most encoding types.

WebKnight: Blocked most attempts. Extensive keyword list (script, applet, object). Detects various encodings (Base64, Hex, Octal, Binary, ASCII hex). However, MySQL encoding is missing, so XSS using `char(60,115,99,...)` can bypass WebKnight.

### 5.4 A4 – Insecure Direct Object References

ModSecurity: Unable to detect manipulation. No mechanism for this attack, but custom rules could prevent it by storing and verifying cookie values.

WebKnight: Also unable to detect. No mechanism available; would require source code modification.

### 5.5 A5 – Security Misconfiguration

ModSecurity: Failed to prevent php backdoor upload and execution. No default mechanism; custom rules could be used.

WebKnight: Blocked the upload. Filters file contents for keywords like `<?php`.

### 5.6 A6 – Sensitive Data Exposure

ModSecurity: Offers regex to match credit card numbers (GSA, MasterCard, Visa, Amex, Diners, Discover, JCB) in server replies.

WebKnight: Offers regex to match Visa, Amex, Mastercard, Discover. Extendable by the administrator.

### 5.7 A8 – Cross-Site Request Forgery

ModSecurity: Optional rule for CSRF protection using CSRF Tokens. Creates and stores a token per session, injects JavaScript to update forms with the token. Not compatible with AJAX and browser-dependent (worked on Chromium but not Firefox in testing).

WebKnight: No detection. Does not support CSRF Token. Uses a deny Referer list, which can be easily spoofed.

## 6 Conclusion

Both WAFs were tested against OWASP Top 10 - 2013 vulnerabilities. The majority of attacks were
blocked by both WAFs. In cases where an attack was successful, the means to block it were available
but needed extra configuration.

ModSecurity is more dynamic and customizable but harder to manage. WebKnight offers less
customization but is more easily manageable through the Config program.

WAFs offer a convenient solution for protecting legacy or black-box web applications, but cannot
by default detect vulnerabilities in the application's logic layer. A WAF should be used as a last-step
security solution and should not be regarded as the main security net.

## References

[1] OWASP ModSecurity Core Rule Set Project. https://www.owasp.org/index.php/Category:OWASP_ModSecurity_Core_Rule_Set_Project

[2] OWASP Web Application Firewall Evaluation Criteria (WAFEC). https://www.owasp.org/index.php/Web_Application_Firewall

[3] SACHIN. Top 10 open source web application firewalls (waf) for webapp security. 2011.

[4] MILLER, Sandra. Reviews of six top web application firewalls. Information Security Magazine, 2008.

[5] SUTO, Larry. Analyzing the effectiveness of web application firewalls. IMPERVA, 2011.

[6] AUGER, Robert, et al. Web application firewall evaluation criteria. WASC, 2009.
