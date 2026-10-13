# Hunt Agent Names — Backfill Checklist

Roster of all `hunt-*` agent files in `.opencode/agents/`. Progress checklist for the
`techniques.md` backfill (plan P1): process one agent at a time — read fully, write its
catalog rows, verify, then tick `[x]`. Answers "which agents are updated, which remain."

| Done | # | Agent |
|---|---|---|
| [x] | 1 | hunt-api-misconfig |
| [x] | 2 | hunt-aspnet |
| [x] | 3 | hunt-ato |
| [x] | 4 | hunt-auth-bypass |
| [x] | 5 | hunt-authorization |
| [x] | 6 | hunt-brute-force |
| [x] | 7 | hunt-business-logic |
| [x] | 8 | hunt-cache-poison |
| [x] | 9 | hunt-captcha-bypass |
| [x] | 10 | hunt-cicd |
| [x] | 11 | hunt-clickjacking |
| [x] | 12 | hunt-cloud-misconfig |
| [x] | 13 | hunt-cookie-tossing |
| [x] | 14 | hunt-cors |
| [x] | 15 | hunt-crlf |
| [x] | 16 | hunt-csrf |
| [x] | 17 | hunt-dependency-confusion |
| [x] | 18 | hunt-deserialization |
| [x] | 19 | hunt-dispatch |
| [x] | 20 | hunt-dns-rebinding |
| [x] | 21 | hunt-dom |
| [x] | 22 | hunt-exceptional-conditions |
| [x] | 23 | hunt-file-upload |
| [x] | 24 | hunt-forgot-password |
| [x] | 25 | hunt-graphql |
| [x] | 26 | hunt-grpc |
| [x] | 27 | hunt-host-header |
| [x] | 28 | hunt-html-injection |
| [x] | 29 | hunt-http-param-pollution |
| [x] | 30 | hunt-http-smuggling |
| [x] | 31 | hunt-idor |
| [x] | 32 | hunt-insecure-cache-store |
| [x] | 33 | hunt-jwt-confusion |
| [x] | 34 | hunt-jwt-crypto |
| [x] | 35 | hunt-k8s |
| [x] | 36 | hunt-laravel |
| [x] | 37 | hunt-ldap |
| [x] | 38 | hunt-lfi |
| [x] | 39 | hunt-llm-ai |
| [x] | 40 | hunt-markup-injection |
| [x] | 41 | hunt-mfa-bypass |
| [x] | 42 | hunt-misc |
| [x] | 43 | hunt-nextjs |
| [x] | 44 | hunt-nodejs |
| [x] | 45 | hunt-nosqli |
| [x] | 46 | hunt-ntlm-info |
| [x] | 47 | hunt-oauth |
| [x] | 48 | hunt-open-redirect |
| [x] | 49 | hunt-otp-flooding |
| [x] | 50 | hunt-prototype-pollution |
| [x] | 51 | hunt-race-condition |
| [x] | 52 | hunt-rag-vector |
| [x] | 53 | hunt-rce |
| [x] | 54 | hunt-redos |
| [x] | 55 | hunt-saml |
| [x] | 56 | hunt-service-worker |
| [x] | 57 | hunt-session |
| [x] | 58 | hunt-shadow-api |
| [x] | 59 | hunt-sharepoint |
| [x] | 60 | hunt-soap |
| [x] | 61 | hunt-source-leak |
| [x] | 62 | hunt-spa-api |
| [x] | 63 | hunt-springboot |
| [x] | 64 | hunt-sqli |
| [x] | 65 | hunt-ssrf-cloud |
| [x] | 66 | hunt-ssrf |
| [x] | 67 | hunt-ssti |
| [x] | 68 | hunt-subdomain |
| [x] | 69 | hunt-tls-network |
| [x] | 70 | hunt-type-juggling |
| [x] | 71 | hunt-websocket |
| [x] | 72 | hunt-xs-leak |
| [x] | 73 | hunt-xss |
| [x] | 74 | hunt-xxe |
| [x] | 75 | hunt-zeroday |

Note: `hunt-dispatch` is a skill-set loader for the /hunt orchestrator, not a vuln-class
hunting agent — tick it off as reviewed (no catalog section needed) once checked.
