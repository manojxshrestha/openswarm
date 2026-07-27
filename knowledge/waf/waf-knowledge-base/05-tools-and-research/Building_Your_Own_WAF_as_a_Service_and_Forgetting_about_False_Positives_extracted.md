---
id: PRESENTATIONS-Building_Your_Own_WAF_as_a_Ser
title: Building Your Own WAF as a Service and Forgetting about False Positives
category: Conference Presentations
severity_range: Informational
source_file: (archived) presentations/Building Your Own WAF as a Service and Forgetting about False Positives.pdf
---

# Building Your Own WAF as a Service and Forgetting about False Positives

> **Author:** Juan Berner (@89berner)
> **Company:** Booking.com — Lead Security Developer
> **Blog:** [medium.com/@89berner](https://medium.com/@89berner)
> **GitHub:** [github.com/89berner/waf-api-talk](https://github.com/89berner/waf-api-talk)
> **Category:** Conference Presentation

## Overview

- Introduction to WAF and deployment modes
- WAF as a service
- Blocking attacks without false positives or increased latency
- Demo

## What is a WAF?

- Web Application Firewall
- Mainly used to protect against application attacks
- SQLi, RCE, Protocol Violations, Rate Limiting, etc.

## Deployment Mode — Inline

| Pros | Cons |
|------|------|
| Traffic inspection | Network placement |
| Ability to block | Latency |
| Transparent for web servers | |

## Deployment Mode — Out of Band

| Pros | Cons |
|------|------|
| Traffic inspection | Cannot block attacks |
| Transparent for web servers | PFS |
| Simpler network placement | |

## Deployment Mode — Agent

| Pros | Cons |
|------|------|
| Easier network placement | More invasive on deployment environment |
| Simple to scale | Can be less efficient on resource allocation |

## Deployment Mode — Cloud

| Pros | Cons |
|------|------|
| Simple to setup and scale | Out of your control |
| Network effect | Latency added |

## Caveats with Typical WAF Solutions

- Network placement
- Availability and performance concerns
- False positive rate
- Lack of control from developers

## Building the WAF as a Service

- Removes false positives by having an understanding of the application context
- No need for an appliance — just add an API call
- Blocking behaviour is decided by the application
- Ability to avoid latency for regular users

## How Could You Build One?

- Open source components already exist
- Creating a log processing pipeline
- Building a WAF API
- Library for logs and calling the API

## Case Study: Web Application

- Setup in Google Cloud
- Flask microframework
- Code available on GitHub

## Finding a Middle Ground

- **Out of band mode** removes latency concerns for users
- **Inline mode** provides security by blocking attacks
- Can we get the best of both worlds?

## Components — Web Application

- Can decide which mode to work on:
  - Inline
  - Out of band
- Sends logs with partial request data encrypted

## Components — Agent

- Acts as a reverse proxy
- Minimal footprint
- Application agnostic
- Can get settings from the application

## Components — Library

- Simple to implement
- Inherent risks
- Strategy for this talk

## Components — WAF Service

- Pluggable architecture
- Parallel nature of components
- Applications can decide how to react
- Open source components: Modsecurity, Naxsi
- Proprietary software or appliances:
  - Reduced complexity of installation
  - Simple way of evaluation
- Custom modules:
  - Apply custom business logic
  - Implement simple services (Rate limiting, Rule engine for blocking)
  - ML models

## Components — Log Processing

- Replays logs that were not in line against WAF
- Calculates scores through windows of time

## Components — Detection

- Triggered by Log Processing
- Business value
- Patterns of behaviour for false positives

## Components — State Store

- Allows configuration storage
- Ideally fast lookup for caching

## Components — Visualisation

- Easily understand activity
- Visibility on attacks
- Performance metrics (e.g., ELK stack)

## Components — Management

- Manual or automated management interface

## How to Block?

- Detection decides when to send traffic to the WAF
- Can also be triggered manually

## Traffic Routing — Fingerprint Based

- Blocks based on scores
- IP, client_id, combinations, 0day signatures
- Added automatically or manually

## Traffic Routing — Net Block Based

- ISP
- Hosting providers
- Tor exit nodes / Proxies

## Traffic Routing — Virtual Patching

- Always route particular vulnerable endpoints
- Select for combination of parameters if needed
- Example: `website.com/?vuln_param=`

## False Positive Rate Management

- **Detection FP vs blocking FP** — key distinction
- Key to allow blocking without impacting users
- Acceptable rate may change per application
- Tuning can become unbearable in rapidly changing applications

**Business logic:**
- How trustworthy is a user/IP?
- Key business activity
- What would be the impact of blocking them?

**Historical Analysis:**
- How normal is this request type for this endpoint?
- How does this user compare with others?
- How common are detection FPs for this endpoint?

**Context analysis:**
- How many times have they triggered a FP?
- How many requests have they sent?

**Example — Sleep( detection:**
- Message: "I will sleep(1 or 2 days)"
  - Might be detected as SQLi
  - Probability of FP is independent per request
- Independent SQLi FP rate: 0.1%
- Target: 0.00001% (0.01^5)
- Score needed: 5 × Reputation Score
- Aimed at attacks that need volume

## Hybrid Mode

**Benefits:**
- WAF does not add latency for good users
- Flexibility
- Removes false positives

**Caveats:**
- Delayed response time for blocking when using identifier mode
- Increased complexity

## Request Lifetime

1. Initial request
2. Cache check
3. Request encapsulation
4. Out of band processing
5. Attack detection
6. Additional requests
7. Cache update
8. Inline behaviour

## Summary

**Reduced customer impact:**
- Use hybrid mode to only add latency to malicious actors
- Stop false positives from affecting customers through understanding history, context and business metrics
- Specify different behaviour based on endpoint risk

**Flexibility:**
- Extensible through third-party products or custom plugins
- Allows developers to integrate via API calls where needed

## What Now?

- Try it!
- GitHub: [github.com/89berner/waf-api-talk](https://github.com/89berner/waf-api-talk)
- `git clone https://github.com/89berner/waf-api-talk && cd waf-api-talk && ./setup \$YOUR_GCP_PROJECT`
