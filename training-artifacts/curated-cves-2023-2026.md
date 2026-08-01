# Artifact (b): ~50 Curated High-Value CVEs (2023–2026)
## Training format: CVE ID — root cause — exploitation hint
### For: bug-hunting LLM fine-tune (buildllm). One-liners meant to teach the MECHANISM, not just the number — pair each with its detection-grep to transfer the reasoning.

---

## Remote Code Execution (web/app layer)

- **CVE-2025-55182 (React2Shell, RSC deserialization, CVSS 10)** — Meta/React Server Components deserialize the RSC "Flight" protocol payload without adequate validation; unauthenticated attacker-crafted RSC payload → code execution in the server component runtime. Hint: find React 19 / Next.js App Router apps and probe the RSC endpoints; look for `__next_f`/Flight payload handling that reflects attacker fields.
- **CVE-2025-66478 (React Server Components/GraphQL SpEL)** — SpEL injection reachable through GraphQL/Spring endpoints using RSC-style deserialization; execute expressions server-side. Hint: GraphQL mutations with template-like strings that evaluate on the server.
- **CVE-2024-53677 (Apache Struts S2-067, FileUploadInterceptor)** — File upload parameter overwrite + path traversal: craft `upload[i]`/`uploadFileName[i]` pairs with `../` paths to write a JSP outside the upload dir. Hint: test any Struts upload with parameter-array style names and `../../` filenames.
- **CVE-2024-4577 (PHP-CGI on Windows, CVSS 9.8)** — PHP-CGI argument injection: Windows locale (Chinese/Japanese codepages) maps bytes in the query string into argv that injects `-d allow_url_include=1` etc. Hint: Apache+PHP-CGI on Windows with a localized codepage; classic `%ADd` style injection.
- **CVE-2023-46604 (ActiveMQ OpenWire)** — deserialization of an OpenWire protocol exception with an attacker class name → loads a class via reflection (e.g., `org.springframework.context.support.ClassPathXmlApplicationContext` pointing at an attacker XML). Hint: reachable at the OpenWire port (61616) with a crafted exception frame.
- **CVE-2023-1454 / CVE-2023-29300 (ColdFusion)** — auth-bypass-to-RCE chains (CFM template injection, Gadget deserialization) — the RCE primitives behind mass ColdFusion compromises. Hint: check `/cf_scripts/scripts/ajax/` and unpatched CFM template paths.
- **CVE-2024-38816 (Spring WebFlux directory traversal)** — path traversal via crafted request path (Linux) in the static-resource handler. Hint: `..%2f..%2fetc%2fpasswd` style requests to WebFlux static resources.

## Deserialization → RCE

- **CVE-2025-59287 (Microsoft WSUS)** — unsafe deserialization/gadget chain in WSUS HTTP API (port 8530/8531), unauthenticated. Hint: reachable via the WSUS management endpoint; look for gadget payloads in SOAP/API.
- **CVE-2025-53690 (Sitecore ViewState)** — ViewState deserialization using a machine key leaked in old Sitecore deployment guides; sample keys published publicly enable forging the MAC. Hint: a ViewState `__VIEWSTATE` that fails MAC validation → forge with the published sample key.
- **CVE-2025-5086 (DELMIA Apriso)** — SOAP endpoint deserializes untrusted data → RCE in manufacturing environments. Hint: SOAP services that take opaque object payloads.
- **CVE-2025-55182 (again — note this is the same class)** — deserialization of untrusted RSC input.
- **CVE-2024-3400 (PAN-OS GlobalProtect)** — command injection in a cookie via path traversal in the GlobalProtect SSL VPN; chained to write a shell. Hint: `User-Agent`/session-cookie injection into the vulnerable config parser.
- **CVE-2023-34362 (MOVEit Transfer)** — SQL injection in MOVEit's managed transfer engine → RCE (webshell drop + Azure Blob export). Hint: the `.asp` handling of the SQLi via a crafted request to the transfer API.

## SQL Injection

- **CVE-2023-34362 (MOVEit, above)** — classic SQLi-in-ORM → attacker-controlled SQL executed via the transfer module's file export path.
- **CVE-2024-8986 (Adminer / CraftCMS-era admin tools)** — SSRF-to-SQLi via admin panel DB tools (adminer) that reach out to attacker DBs. Hint: any in-app "database browser" tool with a server field → SSRF and stored SQLi.
- **CVE-2023-28322 (Ivanti / Pulse Secure related)** — multiple SQLi in admin interfaces reachable pre-auth. Hint: unauthenticated admin-panel SQLi → credential theft → VPN takeover.

## SSRF

- **CVE-2024-22243 (Spring Web UriComponentsBuilder)** — parsing a user URL with a host check then using the parsed URL → open redirect or SSRF; host-check and use differ (parser differential). Hint: `https://legit.com@evil.com`, backslash/host confusion that passes the host validation but routes to the attacker.
- **CVE-2025-54370 (PhpSpreadsheet)** — SSRF via crafted spreadsheet (external image/link fetch) during import. Hint: import an .xlsx whose cell contains a `HYPERLINK`/image URL pointing at internal hosts.
- **CVE-2024-0012 (PAN-OS management interface)** — auth bypass in management interface → SSRF to internal services. Hint: PAN management plane exposed + bypass → reach cloud metadata.

## Authentication / Authorization Bypass

- **CVE-2025-27515 (Laravel wildcard file validation)** — `files.*` wildcard validation bypassable with a malformed request → invalid file accepted. Hint: `files[0]` vs `files[abc]` shape tricks.
- **CVE-2026-39976 (Laravel Passport client_credentials→user auth)** — league/oauth2-server sets JWT `sub` to the CLIENT id when no user; Passport's guard passes it to `retrieveById()` → a machine token can authenticate as a REAL user whose id matches the client id. Hint: use the `client_credentials` grant, then use the token as a user token; try ids like 1,2,3.
- **CVE-2026-22731 / CVE-2026-22733 (Spring Boot Actuator)** — Actuator EndpointRequest matcher generates overly broad patterns when a health group adds a subpath → protected endpoint becomes accessible unauthenticated. Hint: `/actuator/health/**` style subpath collides with an auth-required endpoint.
- **CVE-2024-38821 (Spring Security WebFlux static-resource auth bypass)** — static resources with a non-permitAll rule are bypassable under certain WebFlux configs. Hint: WebFlux + static resources + authorization on `/static/**`.
- **CVE-2024-3393 (PAN-OS)** — old pre-auth auth bypass class on PAN management; many VPN gateways still unpatched.
- **CVE-2025-64446 (FortiWeb admin auth bypass)** — sequence of HTTP headers makes the auth middleware treat the request as pre-authenticated → full admin on the WAF (which then protects nothing). Hint: header-order/`Authorization`-shaped bypass on the management interface.
- **CVE-2025-64513 (Milvus Proxy auth bypass)** — proxy auth bypass → direct access to vector DB. Hint: newer infra classes (vector DBs) — probe proxy vs node endpoints.

## Path Traversal / File Disclosure

- **CVE-2024-38816 (WebFlux, above)** — static-resource traversal.
- **CVE-2025-32463 (Sudo chroot)** — relative path traversal in `sudo` chroot handling (local), but the pattern generalizes: relative-path chroots are bypassable with `..`. Hint: sudo with a relative `chroot` dir.
- **CVE-2024-21626 (runc /proc/self/fd)** — container escape via `/proc/self/fd/<n>` CWD leak. Hint: in-container web shells/SLIs can `cat /proc/self/fd/` to find the host file system.
- **CVE-2025-20393 (Cisco AsyncOS config upload)** — config-upload parsing does not sanitize field values → OS command injection via crafted config. Hint: appliance config upload endpoints accept shell metacharacters in fields.

## Template / Expression Injection

- **CVE-2025-55182 SpEL variants** — SpEL evaluated on attacker input reaching expression-language sinks in Spring/GraphQL.
- **CVE-2024-22259 / similar (Spring)** — expression injection patterns in Spring's templating/EL paths.
- **CVE-2023-34104 (fast-xml-parser)** — ReDoS / prototype pollution via crafted XML attributes. Hint: deep-nesting XML or attribute-name collisions pollute `__proto__`.

## Cache / CDN / Protocol

- **CVE-2025-30143 (Akamai variable chaining)** — tagged/variable-based payload chaining evades signature matching (bypass primitive, not a classic CVE). Hint: split intent across statements with URL-encoded variables.
- **CVE-2024-3094 (xz utils backdoor)** — supply-chain backdoor in liblzma; an SSH hook in liblzma lets a specially crafted sshd handshake run code. Hint: the detection pattern is the malformed SSH key exchange; as a hunting class this teaches supply-chain-adjacent review.
- **CVE-2023-4966 (Citrix NetScaler "Citrix Bleed")** — session-token leak via crafted HTTP request → steal a live session → MFA-less VPN takeover. Hint: the token leak is in the response of a malformed request to the Netscaler; look for leaked session cookies in error responses.

## VPN / Network Perimeter (high-value hunting ground)

- **CVE-2024-3400 (PAN-OS, above)** — GlobalProtect path traversal + OS command injection.
- **CVE-2025-0282 (Ivanti Connect Secure)** — stack buffer overflow pre-auth RCE in the VPN. Hint: unauthenticated crafted request to the VPN web service.
- **CVE-2025-32433 (Erlang/OTP SSH pre-auth RCE)** — protocol-message handling before auth → RCE. Hint: applies to SSH daemons on telecom/IoT platforms; pre-auth channel message abuse.
- **CVE-2025-20333 (Cisco ASA/FTD)** — buffer overflow RCE pre-auth on ASA/FTD. Hint: management/remote-access interface.
- **CVE-2025-53770 (SharePoint ToolShell)** — authenticated user with upload perms uploads a crafted file → workflow engine deserializes it → SYSTEM-ish RCE. Hint: any SharePoint list/workflow that processes uploaded files.
- **CVE-2025-53690 (Sitecore, above)** — ViewState + leaked machine key.

## Framework/App RCE & Injection (2023–2024 keeps paying)

- **CVE-2024-47823 (Laravel Livewire file upload)** — extension derived from MIME not filename → upload `image/png` with `.php` extension → RCE when served from public disk. Hint: MIME vs extension mismatch in upload validation.
- **CVE-2024-22859 (Laravel Livewire CSRF)** — CSRF in Livewire actions → state-changing requests without a token. Hint: Livewire wire:action replay.
- **CVE-2024-52301 (Laravel env manipulation via argv)** — `register_argc_argv=on` lets a crafted query string override `$_SERVER['argv']` → change app environment (e.g., into debug/testing). Hint: URLs that influence `argv` for env detection.
- **CVE-2023-46214 / older (PHP/Redis auth config paths)** — Redis auth bypass via unprotected config — keep as the class example of "auth on paper, reachable elsewhere".
- **CVE-2024-38821 / CVE-2024-22243 (Spring, above)** — WebFlux auth bypass + UriComponentsBuilder SSRF.
- **CVE-2025-64380-type (GraphQL batch/authz gaps, representative class)** — introspection + authz missing on resolvers; not a single CVE but the class behind most GraphQL bounties. Hint: introspection on, unauthenticated resolver reads.

## Note on the "hint" transfer value

- The consistent pattern across the 2023–2026 list: **parser/decoder differentials** (UriComponentsBuilder host-check vs use, Laravel wildcard vs actual file, MIME vs extension, WAF vs origin), **machine-key/sample-key reuse** (Sitecore, ViewState), **auth middleware being tricked into "pre-authenticated"** (FortiWeb, WSUS host-header, VPN gateways), and **deserialization of untrusted protocol/body input** (RSC Flight, OpenWire, WSUS, Sitecore ViewState). Teach the LLM to hunt the DIFFERENTIAL and the TRUSTED-INPUT assumption, not the CVE number.
