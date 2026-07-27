---
id: PRESENTATIONS-Side_Channel_Attacks_for_Finge
title: Side Channel Attacks for Fingerprinting WAF Filter Rules
category: Conference Presentations
severity_range: Informational
source_file: (archived) presentations/Side Channel Attacks for Fingerprinting WAF Filter Rules.pdf
---

# Side Channel Attacks for Fingerprinting WAF Filter Rules

**Authors:** Isabell Schmitt, Sebastian Schinzel
**Affiliation:** Friedrich-Alexander Universitat Erlangen-Nurnberg
**Email:** sebastian.schinzel@cs.fau.de
**Twitter:** @seecurity
**Category:** Conference Presentation

> Supported by Deutsche Forschungsgemeinschaft (DFG) as part of SPP 1496 "Reliably Secure Software Systems"

## Introduction: Web Application Firewalls

- WAFs intercept web requests
- Filter requests to prevent attacks
- Use filter rules for detecting common attack patterns
- Blind for "new" attack patterns

## Problem Statement

Attackers can fingerprint WAF filter rules using side channel attacks. By observing timing differences or response differences between blocked and passed requests, attackers can determine which patterns are blocked and craft payloads that bypass the filter rules.

## WAFFle Tool

WAFFle is a tool that fingerprints WAF filter rules using timing side channels:

- Detects which requests are blocked vs passed
- Uses timing differences as a side channel
- Can be conducted remotely
- Works even for transparent WAFs

### How It Works

1. Send a request with a known payload
2. Measure the response time
3. Compare against baseline
4. Determine if the request was blocked or passed
5. Infer filter rules

### Results

- Tested against ModSecurity and PHPIDS
- Correctly distinguished passed vs blocked requests in more than 95% of cases
- Works over the Internet

## Attack Vectors

### Direct Timing Attack
- Attacker sends requests directly to the target
- Measures response times
- Infers filter rules

### CSRF-Based Timing Attack
- Attacker uses CSRF to make victim's browser send requests
- Hides attacker identity
- Bypasses brute-force prevention mechanisms

## Implications

- Attackers can learn which requests the WAF blocks and which pass
- Enables targeted attacks using loopholes in the WAF's filter rule set
- WAF rules become known to attackers
- Rule set weaknesses can be exploited

## Defenses

- **Constant-time processing** - Ensure blocked and passed requests take the same time
- **Rate limiting** - Prevent large numbers of probe requests
- **Noise injection** - Add random delays to obscure timing differences
- **Transparent blocking** - Use same response format for blocked and passed requests

## References

- WAFFle: Fingerprinting Filter Rules of Web Application Firewalls
- Isabell Schmitt, Sebastian Schinzel
- Friedrich-Alexander Universitat Erlangen-Nurnberg
