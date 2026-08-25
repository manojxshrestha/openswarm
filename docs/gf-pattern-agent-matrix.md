# Hunt Agent → GF Pattern Matrix

> **⚠ Evidence-First Dispatch (default):** `dispatch-hunt.sh` now reads these gf files,
> classifies evidence strength (STRONG / WEAK / INSUFFICIENT <3 hits / ZERO-DISCRIMINATION),
> and auto-selects the ROI top-3 for dispatch. Remaining agents are BENCHed or SKIPped with reasons.
> Use `--full` to restore legacy dispatch-everything. See `hunt/hunt_plan.md` for per-target results.

Maps each of the **75 hunt agents** to the **gf pattern classes** whose candidate
files (`params/gf-<class>.txt`) the agent should consume as input during hunting.

## How to use

1. `param-extract.sh <target>` runs every pattern in `~/.gf/` and writes
   `gf-<class>.txt` (hyphenated, only when ≥1 match) into `params/`.
2. An agent reads its **primary** patterns as candidate inputs and treats
   **secondary** patterns as adjacent surface expansion.
3. A missing file for a primary pattern = no candidates on this target → skip cleanly.

## Matrix

| Agent | Primary gf-patterns (consume as input) | Secondary gf-patterns (expand) |
|-------|----------------------------------------|--------------------------------|
| **hunt-api-misconfig** | `api-endpoints`, `endpoints`, `servers`, `openapi`, `interestingparams` | `json-secrets`, `url-parameters`, `graphql`, `discord-webhooks`, `slack-token`, `slack-token-secrets`, `slack-webhook`, `slack-webhook-secrets`, `heroku-keys-secrets`, `mailchimp-keys-secrets`, `mailgun-keys-secrets`, `paypal-token-secrets`, `picatic-keys-secrets`, `square-keys-secrets`, `stripe-keys-secrets`, `twilio-keys-secrets`, `twitter-secret` |
| **hunt-aspnet** | `aspnet`, `debug-pages`, `sensitive-files` | `servers`, `api-endpoints`, `crlf` |
| **hunt-ato** | `oauth`, `oauth-config`, `jwt`, `takeovers`, `interesting-subdomains` | `twitter-oauth-secrets`, `facebook-oauth-secrets`, `google-oauth-secrets`, `twitter-token-secrets`, `facebook-token-secrets`, `google-token-secrets` |
| **hunt-auth-bypass** | `http-auth`, `authz-keywords`, `api-endpoints`, `endpoints` | `interestingparams`, `url-parameters`, `jwt` |
| **hunt-authorization** | `idor`, `authz-keywords`, `api-endpoints` | `interestingparams`, `url-parameters`, `json-secrets`, `graphql` |
| **hunt-brute-force** | `http-auth`, `authz-keywords` | `api-endpoints`, `jwt`, `interestingparams` |
| **hunt-business-logic** | `interestingparams`, `url-parameters`, `api-endpoints` | `json-secrets`, `url-has-params` |
| **hunt-cache-poison** | `url-parameters`, `url-has-params`, `interestingparams` | `cors`, `http-headers-raw`, `crlf` |
| **hunt-captcha-bypass** | `api-endpoints`, `interestingparams`, `url-parameters` | `http-auth`, `authz-keywords` |
| **hunt-cicd** | `github-secrets`, `github`, `api-keys`, `secrets-generic`, `npm-tokens`, `pypi-tokens` | `sensitive-files`, `takeovers`, `json-secrets`, `truffle` |
| **hunt-clickjacking** | `http-headers-raw`, `clickjacking` | (browser-only class; evaluate framing protection) |
| **hunt-cloud-misconfig** | `aws-keys-secrets`, `aws-secret-key`, `aws-mws-key`, `aws-s3-secrets`, `google-keys-secrets`, `google-service-account-secrets`, `firebase`, `firebase-secrets`, `cloud-resources` | `api-keys`, `servers`, `interesting-subdomains`, `ip` |
| **hunt-cookie-tossing** | `http-headers-raw`, `interesting-subdomains` | `authz-keywords`, `jwt` |
| **hunt-cors** | `cors`, `http-headers-raw`, `api-endpoints` | `interestingparams`, `url-parameters` |
| **hunt-crlf** | `crlf`, `http-headers-raw`, `interestingparams` | `url-parameters`, `url-has-params`, `lfi` |
| **hunt-csrf** | `api-endpoints`, `interestingparams`, `url-parameters` | `http-headers-raw`, `json-secrets` |
| **hunt-dependency-confusion** | `npm-tokens`, `pypi-tokens`, `api-keys` | `sensitive-files`, `secrets` |
| **hunt-deserialization** | `php-serialized`, `deserialization-sinks`, `json-secrets` | `xml-parsing`, `api-endpoints`, `interestingparams` |
| **hunt-dispatch** | `frameworks-tech`, `modern-frameworks`, `servers` | **all** (fingerprint, then reroute) |
| **hunt-dns-rebinding** | `url-has-params`, `interestingparams`, `takeovers` | `interesting-subdomains`, `redirect` |
| **hunt-dom** | `domxss`, `js-sinks`, `js-variables`, `js-interesting`, `quoted-strings` | `url-extraction`, `url-parameters`, `xss`, `csti` |
| **hunt-exceptional-conditions** | `debug-pages`, `debug-logic`, `php-errors`, `php-informationdisclosure`, `php-sources` | `sensitive-files`, `servers`, `php-sinks`, `php-curl` |
| **hunt-file-upload** | `upload-fields`, `file-upload`, `api-endpoints` | `image-path-traversal`, `xml-parsing`, `xxe-params` |
| **hunt-forgot-password** | `api-endpoints`, `interestingparams`, `url-parameters` | `http-auth`, `authz-keywords`, `jwt` |
| **hunt-graphql** | `graphql`, `api-endpoints`, `interestingparams` | `json-secrets`, `endpoints`, `openapi` |
| **hunt-grpc** | `api-endpoints`, `endpoints`, `servers` | `interestingparams`, `json-secrets`, `graphql` |
| **hunt-html-injection** | `xss`, `interestingparams`, `url-has-params` | `url-parameters`, `quoted-strings` |
| **hunt-host-header** | `http-headers-raw`, `interestingparams`, `url-has-params` | `redirect`, `cors` |
| **hunt-http-smuggling** | `http-headers-raw`, `crlf`, `servers` | `api-endpoints`, `url-parameters` |
| **hunt-http-param-pollution** | `interestingparams`, `url-parameters`, `url-has-params` | `api-endpoints`, `json-secrets` |
| **hunt-idor** | `idor`, `interestingparams`, `url-parameters`, `api-endpoints` | `json-secrets`, `graphql`, `url-has-params` |
| **hunt-insecure-cache-store** | `ip`, `servers`, `interestingparams` | `cloud-resources`, `api-endpoints` |
| **hunt-jwt-confusion** | `jwt`, `json-secrets`, `oauth-config` | `oauth`, `base64`, `api-keys` |
| **hunt-jwt-crypto** | `jwt`, `json-secrets`, `base64`, `crypto`, `asymmetric-keys-secrets` | `oauth`, `oauth-config`, `api-keys` |
| **hunt-k8s** | `api-keys`, `google-service-account-secrets`, `github-secrets`, `secrets-generic` | `servers`, `aws-keys-secrets` |
| **hunt-laravel** | `laravel`, `php-errors` | `debug-pages`, `php-sinks`, `sensitive-files` |
| **hunt-ldap** | `xpath`, `xml-parsing`, `interestingparams` | `url-parameters`, `api-endpoints` |
| **hunt-lfi** | `lfi`, `image-path-traversal`, `rfi` | `interestingparams`, `url-parameters`, `url-has-params`, `php-open-filesystem-handler`, `php-read-filesystem`, `php-curl` |
| **hunt-llm-ai** | `ai-services`, `anthropic`, `cohere`, `groq` | `api-keys`, `json-secrets`, `endpoints` |
| **hunt-markup-injection** | `xml-parsing`, `xpath` | `ssti`, `xxe-params`, `interestingparams` |
| **hunt-mfa-bypass** | `http-auth`, `authz-keywords`, `api-endpoints` | `jwt`, `oauth-config`, `interestingparams` |
| **hunt-misc** | **all 127** (fallback catch-all) | — |
| **hunt-zeroday** | `servers`, `frameworks-tech`, `modern-frameworks`, `http-headers-raw` | `endpoints`, `api-endpoints`, `interestingparams`, `takeovers` |
| **hunt-nextjs** | `modern-frameworks`, `api-endpoints`, `frameworks-tech` | `json-secrets`, `servers`, `js-interesting` |
| **hunt-nodejs** | `cors`, `api-endpoints`, `servers`, `interestingparams` | `js-sinks`, `js-variables`, `json-secrets`, `websocket` |
| **hunt-nosqli** | `nosqli`, `interestingparams`, `json-secrets` | `api-endpoints`, `url-parameters` |
| **hunt-ntlm-info** | `http-auth`, `http-headers-raw` | `authz-keywords`, `api-endpoints` |
| **hunt-oauth** | `oauth`, `oauth-config`, `jwt`, `saml` | `facebook-oauth-secrets`, `google-oauth-secrets`, `twitter-oauth-secrets` |
| **hunt-open-redirect** | `redirect`, `rfi`, `url-has-params`, `url-extraction` | `interestingparams`, `url-parameters`, `api-endpoints` |
| **hunt-otp-flooding** | `api-endpoints`, `interestingparams`, `url-parameters` | `http-auth`, `authz-keywords` |
| **hunt-prototype-pollution** | `js-sinks`, `js-variables`, `quoted-strings`, `domxss` | `url-parameters`, `json-secrets`, `cors` |
| **hunt-race-condition** | `api-endpoints`, `graphql`, `interestingparams` | `url-parameters`, `json-secrets` |
| **hunt-rag-vector** | `ai-services`, `anthropic`, `cohere`, `groq` | `api-keys`, `endpoints`, `json-secrets` |
| **hunt-rce** | `cmdi`, `rce-params`, `rce-output`, `php-code-execution`, `php-command-execution`, `parser-functions` | `exec-functions`, `php-callback-functions`, `php-write-filesystem`, `c-unsafe-functions` |
| **hunt-redos** | `interestingparams`, `url-parameters`, `api-endpoints` | `url-extraction` |
| **hunt-saml** | `saml`, `xml-parsing`, `base64` | `jwt`, `oauth-config`, `http-auth` |
| **hunt-service-worker** | `js-interesting`, `js-variables`, `url-extraction` | `domxss`, `frameworks-tech` |
| **hunt-session** | `authz-keywords`, `jwt`, `http-headers-raw` | `api-endpoints`, `interestingparams` |
| **hunt-shadow-api** | `api-endpoints`, `openapi`, `endpoints`, `servers` | `interestingparams`, `url-parameters`, `graphql`, `json-secrets` |
| **hunt-sharepoint** | `aspnet`, `endpoints`, `servers`, `sensitive-files` | `api-endpoints`, `debug-pages`, `ssti` |
| **hunt-soap** | `xml-parsing`, `xpath`, `servers` | `xxe`, `xxe-params`, `sensitive-files` |
| **hunt-source-leak** | `sensitive-files`, `source-leak`, `debug-pages`, `servers` | `api-keys`, `secrets`, `secrets-generic`, `github-secrets`, `go-func-defs`, `interesting-extensions`, `truffle` |
| **hunt-spa-api** | `js-sinks`, `js-variables`, `js-interesting`, `api-endpoints`, `url-extraction` | `quoted-strings`, `domxss`, `json-secrets` |
| **hunt-springboot** | `springboot`, `openapi`, `api-endpoints` | `debug-pages`, `sensitive-files`, `servers` |
| **hunt-sqli** | `sqli`, `sqli-error`, `nosqli`, `injection`, `bufferoverflow`, `interestingparams` | `url-has-params`, `api-endpoints`, `json-secrets`, `idor` |
| **hunt-ssrf-cloud** | `ssrf`, `redirect`, `url-has-params` | `lfi`, `image-path-traversal`, `api-endpoints` |
| **hunt-ssrf** | `ssrf`, `redirect`, `url-has-params`, `rfi` | `interestingparams`, `url-parameters`, `api-endpoints` |
| **hunt-ssti** | `ssti`, `csti`, `interestingparams`, `url-has-params` | `xss`, `domxss`, `debug-pages` |
| **hunt-subdomain** | `interesting-subdomains`, `takeovers` | `ip`, `cloud-resources`, `sensitive-files` |
| **hunt-tls-network** | `http-headers-raw`, `servers`, `interesting-subdomains` | — (SSL/port scanner, minimal gf) |
| **hunt-type-juggling** | `php-errors`, `php-informationdisclosure`, `authz-keywords` | `php-sinks`, `http-auth`, `sensitive-files` |
| **hunt-websocket** | `websocket`, `api-endpoints`, `interestingparams` | `cors`, `url-extraction`, `json-secrets` |
| **hunt-xss-leak** | `cors`, `http-headers-raw`, `api-endpoints` | `domxss`, `interestingparams` |
| **hunt-xss** | `xss`, `domxss`, `csti`, `interestingparams` | `url-parameters`, `url-has-params`, `quoted-strings` |
| **hunt-xxe** | `xxe`, `xxe-params`, `xml-parsing`, `xpath` | `file-upload`, `upload-fields`, `soap` |

## Reverse index (pattern → primary agents)

| Pattern | Primary consumers |
|---------|-------------------|
| `api-endpoints` / `endpoints` / `servers` | hunt-api-misconfig, hunt-shadow-api, hunt-grpc, hunt-graphql, hunt-springboot (discovery share) |
| `interestingparams` / `url-parameters` | hunt-business-logic, hunt-idor, hunt-sqli, hunt-xss, hunt-ssti (shared discovery) |
| `jwt` | hunt-jwt-confusion, hunt-jwt-crypto, hunt-ato, hunt-brute-force, hunt-csrf |
| `oauth` / `oauth-config` | hunt-oauth, hunt-ato, hunt-jwt-* |
| `xml-parsing` | hunt-xxe, hunt-saml, hunt-soap, hunt-markup-injection |
| `cmdi` / `rce-*` | hunt-rce, hunt-misc |
| `sqli` / `sqli-error` / `nosqli` | hunt-sqli |
| `ssrf` | hunt-ssrf, hunt-ssrf-cloud |
| `redirect` | hunt-open-redirect, hunt-ssrf, hunt-lfi |
| `takeovers` | hunt-ato, hunt-subdomain |
| `domxss` | hunt-xss, hunt-dom, hunt-prototype-pollution, hunt-spa-api |
| `slack-*` / `discord-webhooks` / `heroku-keys-secrets` / `mailchimp-keys-secrets` / `mailgun-keys-secrets` / `paypal-token-secrets` / `picatic-keys-secrets` / `square-keys-secrets` / `stripe-keys-secrets` / `twilio-keys-secrets` / `twitter-secret` | hunt-api-misconfig |
| `crypto` / `asymmetric-keys-secrets` | hunt-jwt-crypto |
| `github` | hunt-cicd |
| `php-open-filesystem-handler` / `php-read-filesystem` / `php-curl` | hunt-lfi, hunt-exceptional-conditions |
| `injection` / `bufferoverflow` | hunt-sqli |
| `php-sources` | hunt-exceptional-conditions |
| `go-func-defs` / `interesting-extensions` / `truffle` | hunt-source-leak |

## Notes

- Class names match the gf JSON filenames exactly (`gf -list`). Do not invent `redirect` variants — use canonical names.
- Output files are **hyphenated** (`param-extract.sh` converts `_` → `-`), so `aws-keys_secrets.json` → `params/gf-aws-keys-secrets.txt`. Reference the hyphenated name in agent prompts.
- Noise patterns (`badwords`, `swearwords`, `typos`) are consumed only by hunt-misc's catch-all; they never justify a dedicated agent.
- Empty `gf-<class>.txt` ⇒ skip that class for this target (no candidates). **Do not** re-run gf for an empty file.
- New agent? Take the matrix's spirit: primary = replacement of the file, secondary = adjacency.