---
id: PAPERS-Side_Channel_Timing_Attacks_fo
title: Side Channel (Timing) Attacks for Fingerprinting WAF Rules
category: Research Papers
severity_range: Informational
source_file: (archived) papers/Side Channel (Timing) Attacks for Fingerprinting WAF Rules.pdf
---

# Side Channel (Timing) Attacks for Fingerprinting WAF Rules

**Category:** Research Paper
**Original file:** (archived) papers/Side Channel (Timing) Attacks for Fingerprinting WAF Rules.pdf

**Authors:** Isabell Schmitt, Sebastian Schinzel
**Affiliation:** University of Erlangen-Nuremberg, Chair for IT Security Infrastructures

## Abstract

Web Application Firewalls (WAFs) are used to detect and block attacks against vulnerable web
applications. They distinguish benign requests from rogue requests using a set of filter rules. We
present a new timing side channel attack that an attacker can use to remotely distinguish passed
requests from requests that the WAF blocked. The attack works also for transparent WAFs that
do not leave any trace in responses. The attacker can either conduct our attack directly or indirectly
by using Cross Site Request Forgeries (CSRF). The latter allows the attacker to get the results of
the attack while hiding his identity and to circumvent any practical brute-force prevention mechanism
in the WAF. By learning which requests the WAF blocks and which it passes to the application,
the attacker can craft targeted attacks that use any existing loopholes in the WAF's filter rule set.
We implemented this attack in the WAFFle tool and ran tests over the Internet against ModSecurity
and PHPIDS. The results show that WAFFle correctly distinguished passed requests from blocked
requests in more than 95% of all requests just by measuring a single request.

## I. Introduction

Web application security has become a crucial topic for the success—sometimes even for the
survival—of many companies. Examples for critical security vulnerabilities in web applications are
Cross Site Scripting (XSS), SQL Injection (SQLi), or Directory Traversal. To attack these vulnerabilities,
the attacker sends rogue requests to a vulnerable web application. If the application confuses the
payload of the rogue requests with commands, the attack succeeded and the attacker can read,
change, or delete sensitive information from the application.

Web Application Firewalls (WAF) are mitigations for these vulnerabilities that do not aim at fixing
the actual vulnerable application, but that try to detect and to prevent rogue requests. To distinguish
normal requests from rogue requests, WAFs use a set of filter rules in the form of white-lists,
black-lists, or a combination of both. Commonly, the WAF will pass only those requests to the
application that are classified as normal requests. Requests classified as rogue are usually blocked
and thus not passed on to the application. Creating filter rule sets is challenging because on the
one hand if the WAF blocks some normal requests (false positive), then the application may not
function any more. On the other hand, if the WAF does not block all rogue requests (false negative),
then the attacker may circumvent the WAF and exploit a vulnerability in the application.

Side channel vulnerabilities—or side channels—are unintentional and hidden communication channels
that appear if the publicly observable behavior of a process correlates with sensitive information [23].
Side channel analysis was traditionally used to break implementations of cryptographic algorithms
[12], [3]. On the web, side channel attacks are widely spread and a serious threat to the confidentiality
of information on the web. They can be separated in timing side channels [8], [2], [18] and storage
side channels [9]. Timing side channels appear if the response time of a web application correlates
with confidential information. Storage side channels appear for example if protocol header data or
the indentation of markup language documents correlates with confidential information.

We present a practical timing side channel attack that allows to remotely distinguish passed and
blocked requests. This allows a remote attacker to determine loopholes in the WAF's filter rules and
to adjust the attack in a way that it evades the WAF. Furthermore, we extend the attack so that
multiple unsuspecting web users perform the attack, thus hiding the identity of the actual attacker.
The attack was implemented in the tool "WAF Fingerprinting utilizing timing side channels" (WAFFle).

**Contributions:**
- We describe a timing side channel attack against WAFs that directly distinguishes passed requests
  from blocked requests without relying on ambiguous error messages.
- We combine our timing attack with Cross Site Request Forgeries, which hides the attacker's identity
  and prevents the WAF from blocking the attack assuming that the attacker distributes the attack
  to many other users.
- We test the attack over an Internet connection against three common WAF deployment setups and
  show that the attack is highly practical.

### Related Work

Bortz, Boneh, and Nandy [2] introduced the concept of cross-site timing attacks with which they could
determine whether a user is currently logged on to a site. We extend this approach by combining CSRF
attacks [25] with timing attacks, in order to hide the identity of the attacker.

Firewalk [15] is a tool that fingerprints rules of packet filtering firewalls. It sends out TCP and UDP
packets with a TTL that is one greater as the amount of hops from the sender to the firewall. If the
packet passes the firewall, the next hop discards the packet and sends an ICMP TIME EXCEEDED
message to the sender. Firewalk cannot be used to fingerprint application layer filtering firewalls
because they create separate connections to the application.

WAFW00f [21] can detect if a web page is protected by a WAF and differentiate between 22 different
WAF producers. It sends normal and rogue requests to the same URL and compares the responses.
However, the tool does not distinguish between "blocked by WAF" error responses and "caused error
in web application" error responses which were possibly rewritten (cloaked) by the WAF.

WAF Tester [6] fingerprints WAF filter rules by analyzing HTTP status codes and whether the WAF
drops or rejects the HTTP request on the TCP layer. It has similar assumptions to WAFW00F.

## II. Web Application Firewalls

Besides blocking rogue inbound requests, WAFs are also used to "cloak" those outgoing responses
that contain sensitive information such as error messages or stack traces. A securely configured WAF
substitutes these error messages with a single generic error page. In this paper, we assume a cloaking
WAF where the different error conditions (e.g. an error occurred in application or a rogue request was
detected) are indistinguishable for an attacker that analyzes the responses.

### A. Filter Rules

WAFs detect rogue requests from a set of filter rules. Although the rule languages differ from product
to product, they basically consist of a regular expression and an action. The WAF executes the action
if the regular expression matches a request.

**Examples for Passing Actions:**
- `log` - This action causes ModSecurity to log a match in the apache error log.
- `pass` - Mostly used together with the log action if someone only wants to log a match.
- `allow` - Will not only let a request pass a particular match but will allow it through the whole filter set.

**Examples for Blocking Actions:**
- `deny` - Stops further processing immediately and returns a HTTP 500 error to the client.
- `block` - Stops further processing immediately and terminates the TCP connection by sending a TCP FIN packet.

### B. WAF Network Topologies

Three common ways to deploy a WAF:

1. **Standalone (reverse-proxy):** Clients connect to the WAF IP. The WAF forwards to the web application.
2. **Web server plugin:** The WAF loads as a plugin into the same web server that serves the application.
3. **Programming library:** The WAF is included directly into the web application as a library.

```
(a) Standalone WAF         (b) Web server plugin      (c) Programming library

    Internet                   Internet                     Internet
        |                          |                            |
    +-------+                  +-------+                    +-------+
    |  WAF  |                  |  Web  |                    |  Web  |
    |(proxy)|                  | Server|                    | App   |
    +-------+                  |+ WAF |                    |+ WAF  |
        |                      +-------+                    +-------+
    +-------+                      |                            |
    |  Web  |                  +-------+                        |
    |  App  |                  |  App  |                        |
    +-------+                  +-------+                        |
```

### C. A Timing Side Channel in WAFs

The tools WAFW00F [21] and WAF Tester [6] exploit storage side channels. All they can observe
are the following three different responses:

1. **WAF error message** - The WAF responds with a unique error message. Could mean blocked or cloaked.
2. **Webapp error message** - Different from the WAF error. Clear that the WAF neither blocked nor cloaked.
3. **Normal response** - No error. Could mean sanitization, ignored payload, or blind injection.

Thus, just from observing responses, one cannot distinguish passed from blocked requests. In this
paper, we introduce a timing side channel attack against WAFs that allows us to directly distinguish
blocked requests from passed requests without relying on ambiguous error messages. A blocked
request finishes earlier than a request that is passed on to the web application.

## III. General Methodology of the Timing Attack

Blocked requests finish earlier than passed requests because the actual application logic that processes
the request is never reached. The timing difference equals the processing time of the application logic.
The attacker is free to choose URLs with long running processes to ease the fingerprinting process.

### A. Attack Idea

The attacker selects a target and wants to find out whether a WAF protects the application and what
filter rules are active.

The attacker guesses two different requests:
1. A request that should result in a passed response (normal-looking).
2. A request containing a malicious payload that any WAF would block, e.g. `' OR '1'='1`.

These are sent to the WAF and response times are measured.

### B. Analyzing the Timing Measurements

The attack splits into a learning phase and an attack phase:

```
                    Passed requests
Learning phase:     X X X X X X X X
                    ++++++++++++++++
                    |               |
                    |  Blocking     |
                    |  boundary     |
                    |               |
Attack phase:       X (blocked)  # (candidate for passed)
```

**Learning phase:** Measure response times T = <t1, t2, ..., tn> of n passed requests and define a
"blocking boundary": `tboundary = min(T) - ε`

**Attack phase:** Any timing measurement `t < tboundary` denotes a blocked request. Any timing
measurement `t >= tboundary` is a candidate for a passed request. The attacker repeats the measurement
to confirm.

## IV. Black-Box Fingerprinting of WAF Filter Rules

We constructed all three WAF network topologies described in section II-B. We chose ModSecurity
2.5.12-1 for scenarios (a) and (b), and PHPIDS 0.5.6 for scenario (c). We used phpBB as the web
application, hosted at OVH (France). Measurements were taken from the University of Mannheim in
Germany.

WAFFle starts by initiating the learning phase, determining whether a WAF exists. If a WAF exists it
calculates the blocking boundary.

```
Passed request:  GET /?p=1234567890 HTTP/1.1
Blocked request: GET /?p=%27%20or%201=1-- HTTP/1.1
```

WAFFle then crawls the web application to find all URL+parameter combinations, sends rogue
payloads within the found parameters, and measures response times.

### A. Direct Fingerprinting of WAF Filter Rules

Polymorphic representations of malicious payloads:

```
Malicious payload:        ' OR '1'='1
Polymorphic:              ' OR '2'='2
Polymorphic:              ' OR '1' = '1
```

We sent these payloads to all URLs and all parameters of phpBB (4797 total requests).

| WAF Topology | Figure | Timing Difference | Correct |
|-------------|--------|-------------------|---------|
| Standalone | 1(a) | 62.63 ms | 95.2% |
| Web server plugin | 1(b) | 81.86 ms | 95.4% |
| Programming library | 1(c) | 48.22 ms | 96.3% |

**Table I: Timing difference between blocked requests and passed requests per WAF topology.**

Already 95.2% of all measurements correctly indicated passed or blocked requests without any
measurement repetitions. Perfect conditions can be reached with only few measurement repetitions.

## V. Cross-Site Fingerprinting of WAF Filter Rules

The direct timing attack can be improved to disguise the identity of the attacker and to prevent the
WAF from blocking the fingerprinting attack. For this, we combine our timing attack with a CSRF attack.

```
+--------+     2) Malicious request        +------------------+
|        | ------------------------------> |                  |
|  Web   |                                 |  Victim Web App  |
|  User  |                                 |  +--+            |
|        |     3) Response time            |  |WAF|           |
|        | <------------------------------ |  +--+            |
+--------+                                 +------------------+
    ^                                              |
    | 1) Visits                                    |
    | malicious                                    |
    | site                                          v
+--------+                                     +----------+
|Attacker| <--- 4) Measurements ------------> | Attacker |
+--------+                                     +----------+
```

The attacker creates an image tag and times the request:

```javascript
<script>
var time;
var img = document.createElement('img');
img.onerror = function()
{
    var end = new Date();
    time = end - start;
    sendResult(time); // send result to attacker
}
img.style.display = 'none';
document.body.appendChild(img);
var start = new Date();
img.src = "http://domain.tld/path?" + parameter + "=" + exploit;
</script>
```

This cross-site attack only works reliably with the timing attack, because the Same Origin Policy [28]
of web browsers does not allow reading response bodies from other origins. The cross site extension
to WAFFle reliably distinguishes blocked and passed requests. The attack can be distributed to many
different web users, preventing the WAF from blocking by IP.

## VI. Conclusion

We present a new fingerprinting attack that allows to remotely distinguish requests that were blocked
by the WAF or passed by the WAF. The attack does not rely on error messages. Instead, it distinguishes
blocked from passed requests solely by analyzing the response time. This makes our attack difficult
to prevent.

Furthermore, we extend the timing attack by combining it with Cross Site Request Forgeries, which
hides the identity of the attacker. If this attack is spread to many users, the WAF cannot block the
fingerprinting attack simply by blocking IP addresses.

Preventing timing attacks in networked applications by artificially delaying responses is difficult in
practice. Random delays are known to be ineffective and padding to the worst case execution time
is not practical. Adding a deterministic and unpredictable delay may be a solution [22].

The best mitigation for our fingerprinting attack is to have no loopholes in the WAF's rule set.

## References

[1] Alexander Klink and Julian Walde. Efficient denial of service attacks on web application platforms, 2011.
[2] Andrew Bortz, Dan Boneh, and Palash Nandy. Exposing private information by timing web applications. WWW, 2007.
[3] David Brumley and Dan Boneh. Remote timing attacks are practical. Computer Networks, 2005.
[4] Scott A. Crosby and Dan S. Wallach. Denial of service via algorithmic complexity attacks. USENIX Security, 2003.
[5] Scott A. Crosby, Dan S. Wallach, and Rudolf H. Riedi. Opportunities and limits of remote timing attacks. ACM TISSEC, 2009.
[6] Deniz Cevik. Waf tester v1.0, 2012.
[7] Gordon Fyodor Lyon. Nmap network scanning, 2009.
[8] Edward W. Felten and Michael A. Schneider. Timing attacks on web privacy. ACM CCS, 2000.
[9] Felix C. Freiling and Sebastian Schinzel. Detecting hidden storage side channel vulnerabilities. IFIP/SEC, 2011.
[10] Kevin Spett. Blind sql injection, 2003.
[11] Amir R. Khakpour et al. Firewall fingerprinting. INFOCOM, 2012.
[12] Paul C. Kocher. Timing attacks on implementations of diffie-hellman, RSA, DSS, and other systems. CRYPTO, 1996.
[13] Mario Heiderich, Christian Matthies, and Lars H. Strojny. PHP-IDS, 2012.
[14] Michal Zalewski. p0f v3, 2012.
[15] Mike Schiffman and David Goldsmith. Firewalk, 1999.
[16] ModSecurity Wiki. Reference Manual: Actions, 2012.
[17] Darren Mutz et al. Reverse engineering of network signatures. AUSCERT, 2005.
[18] Yoshitaka Nagami et al. An independent evaluation of web timing attack. ARES, 2008.
[19] Robert "RSnake" Hansen. XSS Cheat Sheet, 2012.
[20] Taghrid Samak, Adel El-Atawy, and Ehab Al-Shaer. Firecracker: Inferring firewall policies using smart probing. ICNP, 2007.
[21] Sandro Gauci and Wendel G. Henrique. WAFW00F, 2012.
[22] Sebastian Schinzel. An efficient mitigation method for timing side channels on the web. COSADE, 2011.
[23] Sebastian Schinzel. Unintentional and Hidden Information Leaks in Networked Software Applications. PhD thesis, 2012.
[24] Sebastian Schinzel. Time is on my side - exploiting timing side channel vulnerabilities on the web. 28C3, 2011.
[25] Chris Shiflett. Foiling cross-site attacks, 2003.
[26] Trustwave's SpiderLabs Team. ModSecurity, 2012.
[27] Vigna, Robertson, and Balzarotti. Testing network-based intrusion detection signatures using mutant exploits. ACM CCS, 2004.
[28] W3C Wiki. Same origin policy, 2012.
