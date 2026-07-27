---
id: PAPERS-SANS_Guide__WAF_Evasion_Testin
title: SANS Guide - WAF Evasion Testing
category: Research Papers
severity_range: Informational
source_file: (archived) papers/SANS Guide - WAF Evasion Testing.pdf
---

# SANS Guide - WAF Evasion Testing

**Author:** Jason Pubal
**Source:** SANS Institute Information Security Reading Room
**Copyright:** SANS Institute 2019. Author Retains Full Rights.

> **Note:** This document was extracted from a PDF where the original text encoding was corrupted during extraction. Some sections contain garbled text. The salvageable content is presented below.

## Introduction

For years, attackers have assailed networks and exploited system level vulnerabilities, fueling demand for products like firewalls and intrusion detection systems. As these products mature and IT security teams learn to better handle network security, the security industry is seeing a visible increase in attacks moving up the stack to target application-level vulnerabilities. These attacks are aimed at exploiting weaknesses in the web application software itself, not those at the network or server level. Traditional defenses such as network firewalls and intrusion detection systems are unable to offer comprehensive protection.

Internet facing web applications make up a large part of the attack surface, and are where attackers are focusing their attention. According to Verizon's Data Breach Investigations Report (2017), 68% of breaches were caused by web application attacks.

## What is a WAF?

A web application firewall (WAF) is a security device that sits in front of web applications and monitors and blocks malicious traffic. It can be deployed as a network appliance, server plugin, or cloud-based service. WAFs are often called "Deep Packet Inspection Firewalls" because they look at every request and response within the HTTP/HTTPS/SOAP/XML-RPC/Web service layers.

Some modern WAF systems work both with attack signatures and abnormal behavior. WAFs protect web applications from common attacks such as Cross-Site Scripting (XSS), SQL Injection, and other application-level vulnerabilities.

## WAF Deployment Options

### Reverse Proxy
- WAF sees decoded HTTP request
- Can inspect everything
- Sits between client and server

### Embedded / Server Module
- Installed directly on the web server
- Less network overhead
- Can tax web server performance

### Cloud-Based
- DNS-routed traffic through WAF provider
- Easy to deploy
- No hardware to maintain

## WAF Technologies

### ModSecurity
- Open source WAF engine
- Works with Apache, Nginx, IIS
- Uses Core Rule Set (CRS)
- Highly configurable

### Commercial WAFs
- F5 BIG-IP ASM
- Imperva SecureSphere
- CloudFlare
- Akamai Kona
- AWS WAF

## WAF Evasion Testing Methodology

Testing a WAF for evasion vulnerabilities involves:

1. **Baseline Testing:** Establish what "normal" traffic looks like
2. **Fingerprinting:** Identify the WAF vendor and version
3. **Payload Testing:** Send known attack payloads and observe responses
4. **Variation Testing:** Mutate payloads using different encoding, case, and structure
5. **Analysis:** Determine which variations bypass the WAF

### Tools for WAF Testing

- wafw00f - WAF fingerprinting
- WAFNinja - WAF bypass fuzzing
- SQLMap tamper scripts
- Custom curl/ffuf scripts

## WAF Evasion Techniques

### Encoding Evasion
- URL encoding and double encoding
- Unicode/UTF-8 overlong sequences
- Base64 encoding
- Mixed case encoding

### Protocol Evasion
- HTTP request smuggling
- Content-Type manipulation
- Transfer-Encoding: chunked abuse
- HTTP/0.9 downgrade

### Structural Evasion
- Comment injection (SQL: `/**/`)
- Parameter pollution (HPP)
- Parameter contamination (HPC)
- Whitespace manipulation

### Application-Specific Evasion
- PHP-specific quirks
- ASP.NET Request Validation bypass
- Java Server Faces bypasses

## Case Studies

The lab environment used in this research consisted of:
- Web server running Apache with ModSecurity
- OWASP Core Rule Set
- Various test applications

The exercise demonstrates how a web application firewall fits into an overall security monitoring infrastructure. Using the lab exercise results as an example, this paper goes into depth about using a web application firewall as a means for virtual patching and as a sensor in a network security monitoring architecture.

## Key Takeaways

- WAFs are not a replacement for secure coding practices
- Defense in depth is essential
- Regular WAF rule updates are necessary
- Testing your WAF for bypasses should be part of your security program
- Understanding the learning curve of different WAF technologies is important
- Some WAFs have the ability to learn the application through observation

## References

- SANS Institute Information Security Reading Room
- OWASP Core Rule Set Project
- ModSecurity Reference Manual
- "The Practice of Network Security Monitoring" by Richard Bejtlich (2013)
- Verizon Data Breach Investigations Report (2017)

---

*This paper is from the SANS Institute Reading Room site. Reposting is not permitted without express written permission.*
