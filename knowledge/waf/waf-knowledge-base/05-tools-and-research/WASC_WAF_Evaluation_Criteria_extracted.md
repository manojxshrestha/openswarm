---
id: PAPERS-WASC_WAF_Evaluation_Criteria
title: WASC WAF Evaluation Criteria
category: Research Papers
severity_range: Informational
source_file: (archived) papers/WASC WAF Evaluation Criteria.pdf
---

# WASC WAF Evaluation Criteria

**Category:** Research Paper
**Original file:** (archived) papers/WASC WAF Evaluation Criteria.pdf
**Version:** 1.0 (January 16, 2006)
**Copyright:** 2005,2006 Web Application Security Consortium (http://www.webappsec.org)

## Introduction

Web Application Firewalls (WAF) represent a new breed of information security technology that is
designed to protect web sites (web applications) from attack. WAF solutions are capable of preventing
attacks that network firewalls and intrusion detection systems can't. They also do not require modification
of the application source code. As today's web application attacks expand and their relative level of
sophistication increases, it is vitally important to develop a standardised criteria for product evaluation.

The goal of this project is to develop a set of web application firewall evaluation criteria; a testing
methodology that can be used by any reasonably skilled technician to independently assess the quality of
a WAF solution. However, our aim is not to document the features that must be supported in order for a
product to be called a web application firewall.

The purpose of this document is to draw one's attention to the features that are of potential importance
to a given project. This comprehensive list should be used as basis to form a much shorter list of features
that are required for the project. The shorter list should then be used to evaluate multiple web application
firewall products.

Current categories:
1. Deployment Architecture
2. HTTP Support
3. Detection Techniques
4. Protection Techniques
5. Logging
6. Reporting
7. Management
8. Performance
9. XML

## Contributors

Robert Auger (SPI Dynamics), Ryan C. Barnett (EDS), Charlie Cano (F5), Anton Chuvakin
(netForensics), Matthieu Estrade (Bee Ware), Sagar Golla (Secureprise), Jeremiah Grossman
(WhiteHat Security), Achim Hoffmann (Individual), Amit Klein (Individual), Mark Kraynak (Imperva),
Vidyaranya Maddi (Cisco Systems), Ofer Maor (Hacktics), Cyrill Osterwalder (Seclutions AG),
Sylvain Maret (e-Xpert Solutions), Gunnar Peterson (Arctec Group), Pradeep Pillai (Cisco Systems),
Kurt R. Roemer (NetContinuum), Kenneth Salchow (F5), Rafael San Miguel (daVinci Consulting),
Greg Smith (Citrix Systems), David Movshovitz (F5), Ivan Ristic (Thinking Stone) [Project Leader],
Ory Segal (Watchfire), Ofer Shezaf (Breach Security), Andrew Stern (F5), Bob Walder (NSS Group).

## Section 1 - Deployment Architecture

### 1.1 Modes of Operation

Can the device be operated in both passive and active (inline) mode?

Active modes of operation:
1. **Bridge** - Can be installed as a transparent bridge. Can it be configured to fail open?
2. **Router** - Network must be reconfigured to direct traffic through the WAF.
3. **Reverse Proxy** - Traffic is re-directed to flow through the WAF by making changes to DNS or by traffic redirection at the network level.
4. **Embedded** - WAF is installed as a web server plug-in. Which web servers are supported? Explain the level of integration with the web server.

### 1.2 SSL

Describe how the WAF can be deployed to access the protected data:
1. **Terminates SSL** - Network is re-configured to move SSL operations to the WAF. WAF decrypts traffic to access HTTP data.
2. **Passively decrypts SSL** - Configured with a copy of the web server's SSL private key. WAF decrypts SSL traffic while the original stream travels unaffected.
3. **Not Applicable** - Working embedded in a web server, positioned just after SSL decryption.

Client certificates:
- Are client certificates supported in passive mode?
- Are client certificates supported in active mode?
- In termination mode, can client certificate content be sent to the application via alternative transport (e.g. request headers)?

Other SSL criteria:
- Can backend traffic be encrypted via SSL?
- Does the WAF support client certificates for backend communication?
- Are all major cipher suites supported?
- Can SSL keys be retrieved from an external key storage facility (e.g. HSM)?
- Is the SSL implementation FIPS 140-2 certified?
- Is there support for hardware-based SSL acceleration?

### 1.3 Traffic Blocking

Blocking mechanisms:
1. **Connection Intermediation** - Traffic is intercepted and connections are terminated on the WAF.
2. **Connection Interruption** - Traffic is inspected but not terminated; attacks blocked by stopping the connection to the destination.
3. **Connection Reset** - Attacks blocked by resetting TCP connections.
4. **Blocking via third-party device** - WAF notifies other devices (e.g. router, firewall) to block.

Scope of blocking:
- Blocks the HTTP request
- Blocks the connection
- Blocks the IP address
- Blocks the application session
- Blocks the application user

Can the WAF present a friendly message with a unique transaction ID when blocking?

Can blocking be turned off completely or for certain request types dynamically?

### 1.4 Method of Delivery

1. **Appliance** - Software bundled with hardware. May contain specialised hardware.
2. **Software only** - Can be installed on generic hardware. Reference configuration described. Which OS are supported?

### 1.5 High Availability

1. Can the WAF be configured to fail open in active mode?
2. Does the WAF support multi-node operation?
3. In a two-node HA system, how does failover work and in what timeframe?
4. Can the second node share the load?
5. Is node state shared (including SSL sessions)?
6. Can multiple nodes work in a cluster (max nodes)?
7. Can nodes be geographically distributed?

### 1.6 Inline Operation

1. Does the WAF support complete virtualisation of external application representation?
   - Virtual hosts, network ports, URL mappings, authentication realms, cookies, sessions
2. Does the WAF support HTML (response) rewriting?
3. Is rewriting functionality exposed to the user for:
   - Request headers, response headers, parameters (QUERY_STRING, POST, multipart), request body (raw, XML, other), response body (raw, HTML, other)
4. Is there support for caching?
5. Is there support for transparent response compression?
6. Can the WAF completely rebuild back-end requests?

### 1.7 Support for non-HTTP traffic

Is there support for protocols other than HTTP (FTP, DNS, LDAP)? Is network-level firewall functionality supported?

## Section 2 - HTTP and HTML Support

### 2.1 Supported HTTP Versions

- HTTP/0.9, HTTP/1.0, HTTP/1.1

### 2.2 Widely-Used Encoding Types

- application/x-www-form-urlencoded
- multipart/form-data
- v0 cookies
- v1 cookies
- Chunked encoding in requests
- Chunked encoding in responses
- Request compression
- Response compression

### 2.3 Strict Protocol Validation

- Can restrict methods used
- Can restrict protocols and protocol versions
- Strict (per-RFC) request validation
- Validate URL-encoded characters
- Validation of non-standard %uXXYY encoding
- Can enforce cookie types used

Restrictions:
- Element content, length, byte range
- Character set validation (e.g. UTF-8)
- Flexibility: restrictions at application, object, and/or parameter level?

### 2.3 Additional Protocol Limits

- Request method length
- Request line length
- Request URI length
- Query string length
- Protocol (name and version) length
- Number of headers
- Header name length
- Header value length
- Request body length
- Cookie name length
- Cookie value length
- Number of cookies

### 2.4 HTML Restrictions

- Parameter name length
- Parameter value length
- Number of parameters
- Combined parameter length (names + values)

### 2.5 File Transfers

- Support for POST file uploads (multipart/form-data)
- Support for PUT file uploads
- Individual file size restriction
- Combined file size restriction
- Number of files per request restriction
- Custom logic for file inspection

### 2.6 Support for Different Character Encodings

WAF must evaluate request data in the character encoding used by the application.

### 2.7 Authentication

Can WAF support applications that use:
- Basic, Digest, NTLM Authentication
- Client SSL certificates

Can WAF provide an additional authentication layer:
- Basic, Digest, NTLM Authentication
- Client SSL certificates
- Two-factor authentication

Backend integration:
- LDAP, RADIUS, etc.
- SAML (1.0, 1.1, 2.0)
- Liberty-ID-FF (1.0, 1.1, 1.2)
- WS-Trust

### 2.8 Response Filtering

Is the WAF capable of analysing outgoing responses?
- Response headers
- Response body
- Response status

## Section 3 - Detection Techniques

### 3.1 Normalisation Techniques

Does the WAF support:
- URL-decoding (%XX)
- Null byte string termination
- Self-referencing paths (/./ and encoded equivalents)
- Path back-references (/../ and encoded equivalents)
- Mixed case
- Excessive whitespace
- Comment removal (e.g. DELETE/**/FROM -> DELETE FROM)
- Backslash to forward slash conversion (Windows)
- IIS-specific Unicode encoding (%uXXYY)
- HTML entity decoding (&#99;, &quot;, &#xAA;)
- Escaped characters (\t, \001, \xAA, \uAABB)

### 3.2 Negative Security Model

Transactions allowed by default; only attacks rejected.
1. **Signature-based** - String or regex matching against traffic.
2. **Rule-based** - Complex logic (AND, OR) targeting specific parts of transactions.

### 3.3 Positive Security Model

All transactions denied by default; rules allow only known-valid transactions.
1. Is positive security model supported?
2. Can it be configured manually?
3. Can it be configured automatically (training)?
4. Does the tool support model updates without re-training?

### 3.4 Signature and Rule Database

1. Does the product come with a signature/rule database?
2. How many products does the database support?
3. How often is it updated?
4. Is it cross-referenced to OS, applications, and versions?

### 3.5 Extension APIs

Allow programmers to build plug-ins with custom logic.

## Section 4 - Protection Techniques

### 4.1 Brute Force Attacks Mitigation

1. Detect brute force against access controls (HTTP 401)
2. Detect brute force against any part of the application
3. Custom brute force detection (regex on response)
4. React by slowing or blocking
5. Detect brute force against session management
6. Detect automated clients (too-fast session requests)

### 4.2 Cookie Protection Measures

1. Sign cookies to prevent modification
2. Encrypt cookies to hide contents
3. Hide cookies (virtualisation: send unique IDs)
4. Configure per application

### 4.3 Session Attacks Mitigation

1. Complete virtualisation of session handling:
   - Cookies, form parameters, URI rewriting
2. Can session IDs be tied to SSL session IDs?
3. Can session IDs be tied to authentication?
4. Configure per application

### 4.4 Hidden Form Fields Protection

Is there a mechanism to protect hidden form fields from modification?

### 4.5 Cryptographic URL and Parameter Protection

Does the WAF support cryptographic URL encryption to protect against forceful browsing, session riding?

### 4.6 Strict Request Flow Enforcement

Monitor user sessions and track which links can be followed at any given time.

## Section 5 - Logging

### 5.1 Unique Transaction IDs

Unique ID assigned to every HTTP transaction (request + response pair).

### 5.2 Access Logs

1. Can be exported as files
2. Common log formats supported
3. Customisable format
4. Syslog delivery
5. Periodic upload (FTP, SFTP, WebDAV, SCP)

### 5.3 Event Logs and Notification

Notification methods:
- Email, Syslog, SNMP Trap, OPSEC ELA, HTTP(S) push, periodic upload

Format:
- Plain-text, XML, or custom API

### 5.4 Full Transaction Logs

1. Well-documented format
2. Configurable detail level (e.g. request bodies but not response bodies)
3. Configurable which transactions are logged
4. Start logging full session data on suspicious transaction

### 5.5 Log Access

1. Export via FTP/SCP periodically or on demand
2. Direct DB access via ODBC/JDBC with published schema
3. API access (pull)
4. Plugin API for log manipulation (push)
5. Digital signatures to prevent tampering

### 5.6 Syslog Support

1. UDP-based Syslog
2. Connection-oriented Syslog
3. SSL-wrapped Syslog
4. Client and server certificates

### 5.7 Log Retention

1. Maximum age policy
2. Maximum size policy
3. Multiple retention policies
4. Automatic backup before deletion

### 5.8 Handling of Sensitive Data

1. Can the WAF sanitise sensitive data from logs?
2. Configurable sanitisation
3. Automatic detection of sensitive data
4. Obfuscation methods (e.g. character replacement, reversible transformation)

## Section 6 - Reporting

### 6.1 Event Reports

1. Comprehensive event reports with filters:
   - Date/time ranges, IP ranges, incident types, other
2. On-demand generation
3. Scheduled generation (daily, weekly)

### 6.2 Report Formats

Word, RTF, HTML, PDF, XML

### 6.3 Report Presentation

1. Visual customisation (colour, logo)
2. Content customisation (target groups)
3. Graphs included
4. Out-of-the-box target groups

### 6.4 Report Distribution

- Automatically via email (push)
- Automatically via FTP (push)
- Through a report portal (pull)

## Section 7 - Management

### 7.1 Policy Management

**7.1.1** Simplicity to relax automatically-built policies
**7.1.2** Simplicity to manually accept false positives
**7.1.3** Ability to define different policies for different applications
**7.1.4** Ability to create custom attack signatures or events
**7.1.5** Ability to customise Denial of Service policies
**7.1.6** Ability to combine detection and prevention (granular per component)
**7.1.7** Policy roll-back mechanism
**7.1.8** Policy management across multiple systems (share, synchronise, export, versioning)

### 7.2 Profile Learning Process

**7.2.1** Ability to recognise trusted hosts
**7.2.2** Ability to learn application without human intervention (spider/crawler)
**7.2.3** Ability to adjust policies outside the GUI (low-level changes)
**7.2.4** Ability to inspect policy (audit, log changes)

### 7.3 Configuration Management

**7.3.1** Role-based management with user authentication
**7.3.2** Support for trusted hosts (suppress prevention, ignore traffic)
**7.3.3** Automatic signature update and install
**7.3.4** Ability to remotely manage sensors (encrypted, traverse firewalls)

### 7.4 Logs and Monitoring

**7.4.1** Ability to identify and notify system faults and performance loss
**7.4.2** Ability to suppress logs (aggregation)
**7.4.3** Ability to generate service and system statistics (requests/sec, % malicious, % blocked, errors, browser types, top URLs)

### 7.5 Miscellaneous

**7.5.1** Interface robustness and reliability (error handling, rollback on push failure)
**7.5.2** Management UI: Native application or web-based?
**7.5.3** Management interface: Separate network interface? SSH/HTTPS? Serial console?
**7.5.4** Backend Control API: Can backend applications influence WAF behaviour (terminate session, block IP)?
**7.5.5** WAF Security: OS base, patching process, automation?

## Section 8 - Performance

### 8.1 HTTP-Level Performance

1. Maximum new connections per second
2. Maximum throughput per second (32KB HTML page)
3. Maximum requests per second (Keep-Alive enabled)
4. Maximum concurrent connections
5. Request latency

### 8.2 HTTP-Level Performance with SSL

1. Maximum new (non-resumed) SSL connections per second
2. Maximum SSL session resumptions per second
3. Maximum SSL throughput with given encryption algorithm
4. Maximum requests per second (Keep-Alive)
5. Maximum concurrent connections
6. Request latency

### 8.3 Performance Under Load

How is manageability affected by production traffic load? Is the box manageable under high attack loads?

## Section 9 - XML

1. Does the WAF support protection of XML Web Services?
2. Can WS-I Basic conformance be specified?
3. Can the WAF restrict XML Web Services access to WSDL-defined methods?
   - Deny access to admin-defined WSDL methods?
   - Restrict inputs to admin-defined data types and formats?
4. Does the WAF perform validation for Web Services RPC communications?
5. Does the WAF perform validation for Web Services XML Documents?

## A. Licence

This work is licensed under the Creative Commons Attribution License.
http://creativecommons.org/licenses/by/2.5/
