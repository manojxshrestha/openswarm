---
id: PAPERS-Qualys_Guide__Protocol_Level_W
title: Qualys Guide - Protocol-Level WAF Evasion
category: Research Papers
severity_range: Informational
source_file: (archived) papers/Qualys Guide - Protocol-Level WAF Evasion.pdf
---

# Qualys Guide - Protocol-Level WAF Evasion

**Category:** Research Paper
**Original file:** (archived) papers/Qualys Guide - Protocol-Level WAF Evasion.pdf

**Author:** Ivan Ristic
**Version:** 1.1 (18 July 2012)
**Copyright:** 2012 Qualys
**Website:** www.qualys.com

## Introduction

Web application firewalls (WAFs) are security tools designed to provide an independent
security layer for web applications. Implemented as appliances, network sniffers, proxies, or
web server modules, they analyze inbound and outbound data and detect and protect against
attacks.

At some point in the last couple of years, WAFs became an accepted best practice in security.
It took a lot of time and a lot of struggle, and it was not going to happen until the PCI Council
gave the WAFs a serious push when they made them an integral part of PCI compliance [1].
Today, we have a wide deployment of WAFs, although the doubts and controversies remain.

I want to discuss something else: how good are WAFs at doing the job? More specifically, I want
to focus on protocol-level evasion, which is a fairly low-level aspect of WAF operation—and one
that is often forgotten.

My main reason for being here today is my desire to expose the inner workings of web
application firewalls, to increase transparency, and to improve things a notch.

### Are WAFs Any Good?

When I am asked this question, I usually reframe the discussion away from "Are WAFs any
good?" to "Are the currently available implementations any good?" I prefer to think about
what is possible, rather than about what we have today. Even at that level of discussion, there
is no easy answer. I think the answer can be yes, but web application firewalls are complex
technology, and to use them you need to have someone pretty knowledgeable in the driver's
seat. Anecdotal evidence tells us that in most deployments, problems arise from mismatched
expectations, lack of expertise and time, and usability issues.

It does not help that despite the continuous vocal opposition to web application firewalls,
security researchers and penetration testers aren't actually ensuring that the technical
weaknesses of WAFs are discussed properly. The concept behind WAFs is sound, but we still
have a long way to go.

In terms of protection, we should accept WAFs for what they really are: a method of increasing
the cost of attacks, but not necessarily one that might repel every attacker. I have a feeling that
WAFs could be much more useful if more organizations stopped treating them as specialized
IPS tools for HTTP. There are many other use cases with tremendous potential, such as
application security monitoring (ASM), attack surface reduction, application hardening,
policy enforcement, and others.

### IDS, IPS, and Deep-Inspection Firewalls

Virtually all of the information here applies not only to WAFs, but also to IDS and IPS tools and to
deep-inspection firewalls. In fact, bypassing network-centric security tools is bound to be easier
because in general, they perform less HTTP processing (parsing) than web application firewalls.

### Prior Work

There is a decent amount of papers and research notes on HTTP evasion [2], and I've made an
attempt to include in this document references to the earliest works and examples known to
me. Most of the available research is focused on network-level tools, such as IDS and IPS.
Many of the techniques apply to web application firewalls, but WAFs typically operate on a
higher network level, and that brings a different set of challenges.

Even though I believe that this paper introduces new techniques, my main goal was to discuss
protocol-level evasion in the context of web application firewalls, which is something that has
not been done so far. My other big goal was to start to enumerate all evasion techniques.

## WAF Implementation Challenges

The most important selling point of a WAF is that it fully understands and processes HTTP, as
well as the many subprotocols and data formats carried over HTTP. After all, you could deploy
an IPS tool to inspect the traffic byte streams, but today's web vulnerabilities are too complex
for lower-level devices to handle.

The job is nontrivial. As any IDS vendor will tell you, passive interpretation of traffic is fraught
with traps and problems. WAFs have the luxury of more available CPU cycles to perform traffic
parsing and analysis, but the smarter you get in your parsing, the easier it is for the complexity
to overwhelm you, and then you become a victim of evasion.

On one end is a simple byte stream inspection, in which you treat a TCP stream or some major
part of a HTTP transaction as a series of bytes and try to match your signatures against that.
This approach is powerful, as it can treat any data (no protocol parsing is necessary), but it
can be easily evaded. For example, think about the support for header folding in HTTP. The
mechanism can be used to split a single header value across several lines.

On the other end is smart in-context inspection, with full protocol parsing and evaluation of
data in the appropriate context. For example, you know that a piece of data is a value of
a request header, and you treat the data as such. This approach is very powerful, but very
difficult to implement successfully because you have to deal with dozens of different backend
implementations and their parsing quirks.

I experienced this problem firsthand, in the years of working on ModSecurity [3], which is a
popular open source web application firewall. I started ModSecurity in 2002 and worked on it
until 2009. I always wanted ModSecurity to be very smart, but every time I pushed it into that
direction, I discovered that being smart is not always the best approach. What I eventually
realized is that you need to be smart and dumb at the same time.

During my research on this topic, I used ModSecurity and ModSecurity Core Rule Set [4]
(a separate distribution of security rules) to test against. In the process, I discovered
two previously unaddressed issues. They were disclosed to Trustwave in June 2012 [5] and
consequently fixed in ModSecurity 2.6.6 and ModSecurity Core Rule Set 2.2.5.

### Impedance Mismatch

There's a term for what I am talking about; it's called impedance mismatch [6]. This is a very
important concept for security tools: you're interpreting the stream of data in one way, but
there's a danger that whatever you are protecting is interpreting the same data differently.

I'll give you one example: years ago I was testing a passive web application firewall. Back
then, passive WAFs were easy to sell because people wanted security but didn't want the risk
of downtime. To configure this particular WAF to monitor a web site, you had to put it on a
network somewhere, where it could see all traffic, and input a web site's hostname.

I succeeded in bypassing this device on my first attempt; I did it by adding a single character
to the request payload. Here's the request I sent:

```
GET /index.php?p=SOME_SQLI_PAYLOAD_HERE HTTP/1.0
Host: www.example.com.
User-Agent: Whatever/1.0
```

To make this request bypass the WAF, I added a single dot character to the end of the Host
request header. Apparently, the WAF developers had not considered the various alternative
representations of the hostname—they implemented only what worked for them.

There are a bunch of other things that I could have tried here. Omitting the Host request
header or using a nonexistent hostname often works. A WAF may be configured to select
sites and policies based on the hostname, whereas the backend server may always simply fall
back to the default site when the hostname is not recognized.

The main lesson here is that security products must be designed to use their most restrictive
policy by default and relax policy only when there is a good reason to do so. In other words,
they must be designed to fail securely.

### Decision Point Exploitation

I want to go back to decision points, because it's a very important concept to understand. A
decision point occurs at any place in the code where the implementation logic has to branch.
In the previous evasion example, the key decision point occurred when the WAF examined the
hostname and determined that it did not match the site that is being protected.

Any decision point can be potentially turned into an evasion point by performing the following
steps:

1. Pick a target technology stack.
2. Identify the processing decision points involved in the processing of some data.
3. Generate a number of request variations, each differing in some small detail, and
   designed to exercise an individual decision point.
4. Note which variations are ignored.
5. Try the same variations when a WAF is present, without any attack payload (you want
   to see whether the WAF will pick up the anomaly itself and not any other payload you
   might have in the request).
6. If the variations are not blocked and detected outright, attempt to develop an exploit.

I am releasing a catalog of evasion techniques, and there the goal is to enumerate everything.
In addition, I am also releasing a number of tests along with a simple tool that you can use to
test these things yourselves. All these things are now part of the IronBee WAF Research Project [7].

### Virtual Patching

Virtual patching is the process of addressing security issues in web applications without
making changes to application code. For various reasons, organizations are often unable to
address security issues in a timely manner (e.g., no development resources, not allowed to
make modification to the source code). In such situations, virtual patching can mitigate the
problem to reduce the window of opportunity for the attack.

Virtual patching is probably one of the most loved WAF features because of its narrow focus
(breakage potential is limited) and potential high value (vulnerability is mitigated).

However, the same aspect that makes virtual patches so useful (precision, and the ability to
control exactly what is allowed through) also makes them prone to bypasses. A large number
of decision points are required to deliver the precision, but the more decision points there
are, the more opportunities for evasion there are.

My definition of a virtual patch is strict: a virtual patch is what you produce when you take the
time to understand the part of the application that is vulnerable and the time to understand
the flaw, and in the end produce a patch in which you accept only data that you know to be
valid. This approach is also known as whitelisting, or a positive security model.

Broadly speaking, virtual patches generally consist of two steps:
1. Activation: examine the request path to determine whether the patch should be enforced.
2. Inspection: examine the vulnerable parameter(s) to determine whether they are safe.

#### Attacking Patch Activation

To activate a patch, the WAF needs to examine the request path and match it against the path
of the virtual patch.

Let's suppose that we have an application vulnerable to SQL injection:
```
/myapp/admin.php?userid=1PAYLOAD
```

To address this problem, I might write a patch like this:
```
<Location /myapp/admin.php>
    # Allow only numbers in userid
    SecRule ARGS:userid "!^\d+$"
</Location>
```

##### Warming up with PATH_INFO and path parameters

Surprisingly, some WAFs are still missing the concept of extra path contents (PATH_INFO).
Against such WAFs, the following simple path change works:
```
/myapp/admin.php/xyz?userid=1PAYLOAD
```
Simply by appending some random content to the path, you completely evade the virtual patch.

Not all web servers support PATH_INFO, or at least not in all situations. In such cases, a similar
feature called path parameters may come in handy:
```
/myapp/admin.php;param=value?userid=1PAYLOAD
```

##### Attacking self-contained ModSecurity rules

ModSecurity patches are sometimes written to be self-contained:
```
SecRule REQUEST_FILENAME "@streq /myapp/admin.php" \
    "chain,phase:2,deny"
SecRule ARGS:user "!^[a-zA-Z0-9]+$"
```

On the surface, the example chain works as expected, but it suffers from more than
one problem. First, it is vulnerable to the PATH_INFO attack. Second, the rule does not
anticipate the use of any path obfuscation techniques, such as:
```
/myapp//admin.php
/myapp/./admin.php
/myapp/xyz/../admin.php
```

When the Location tag is used, Apache handles path normalization. But with self-contained
ModSecurity rules, rule writers are on their own. ModSecurity has a great feature to address
this: transformation pipelines [8]. We can apply the normalizePath transformation:
```
SecRule REQUEST_FILENAME "@beginsWith /myapp/admin.php" \
    "chain,phase:2,t:none,t:normalizePath,deny"
SecRule ARGS:user "!^[a-zA-Z0-9]+$"
```

##### Variations in underlying web server platforms

Further evasion techniques when Apache is a reverse proxy for a Windows server:
```
/myapp\admin.php
/myapp\ADMIN.PHP
```

The first attack works because Windows accepts backslash as a path separator. The second
works because Windows filesystems are not case sensitive.

To counter these in Apache, use pattern-based location matching:
```
<Location ~ (?i)^[\x5c/]+myapp[\x5c/]+admin\.php>
    SecRule ARGS:userid "!^\d+$"
</Location>
```

ModSecurity's better approach is using normalizePathWin in the transformation pipeline:
```
SecRule REQUEST_FILENAME "@beginsWith /myapp/admin.php" \
    "chain,phase:2,t:none,t:lowercase,t:normalizePathWin,deny"
SecRule ARGS:userid "!^[0-9]+$"
```

##### Path parameters again

Path segment parameters can appear in any segment. The following works against Tomcat:
```
/myapp;param=value/admin.php?userid=1PAYLOAD
```
Even a single semicolon suffices:
```
/myapp;/admin.php?userid=1PAYLOAD
```

##### Short names on Apache running on Windows

Windows supports short filenames (8.3 format) for legacy compatibility. Every file with a long
name also has a short name. These short names are great for evasion because they are like a
passage to your application hidden from the WAF but known to the web server.

##### Further problems with older IIS versions

IIS 5.1 allows many evasion techniques:
- Overlong UTF-8 characters representing `/` (%c0%af, %e0%80%af) or `\` (%c1%9c, %e0%81%9c)
- Best-fit mapping of UTF-8 [9]; e.g., U+0107 becomes c
- Best-fit mapping of %u-encoded characters
- Full-width mapping [10] with UTF-8; e.g., U+FF0F becomes /
- Full-width mapping of %u encoding
- Terminate URL path using a URL-encoded NUL byte (%00)

Against IIS 5 and IIS 6:
- Encode slashes using %u encoding

Against some very old IIS installations:
- Bypass using Alternate Data Streams [11] (append `::$DATA` to the path)

#### Attacking Parameter Verification

##### Multiple parameters and parameter name case sensitivity

Submit more than one parameter, with some containing innocent data and some containing
attack payloads:
```
/myapp/admin.php?userid=1&userid=1PAYLOAD
```

##### PHP's treatment of cookies as parameters

In PHP, configuration can dictate that request parameters are extracted not only from the
query string and request body, but also from cookies:
```
GET /myapp/admin.php
Cookie: userid=1PAYLOAD
```

##### HTTP Parameter Pollution

HTTP Parameter Pollution (HPP) [12] exploits the fact that there is no standard way to handle
multiple occurrences of same-name parameters.

```
/myapp/admin.php?userid=1&userid=2
```

| Technology | Behavior | Example |
|------------|----------|---------|
| ASP | Concatenate | userid=1,2 |
| PHP | Last occurrence | userid=2 |
| Java (JSP) | First occurrence | userid=1 |

##### Tricks with parameter names

PHP transforms parameter names: whitespace is removed from edges, and whitespace and
some other characters inside parameter names are converted to underscores:
```
/myapp/admin.php?+userid=1PAYLOAD
```

##### Invalid URL encoding

ASP will remove the `%` character from the string if you supply invalid URL encoding:
```
/myapp/admin.php?%userid=1PAYLOAD
```

Custom URL decoders in C-based applications:
```
/myapp/admin.php?user%69d=1PAYLOAD     (proper)
/myapp/admin.php?user%}9d=1PAYLOAD     (incorrect decoder)
```

#### Writing Good Virtual Patches

1. Enumerate all parameters.
2. For each parameter, determine how many times it can appear in the request.
3. For each parameter, confirm that the value conforms to the desired format.
4. Reject requests that contain unknown parameters.
5. Reject requests that use invalid encoding (as part of global WAF configuration).

Example using ModSecurity:
```
<Location /index.php>
    SecDefaultAction phase:2,t:none,log,deny
    # Validate parameter names
    SecRule ARGS_NAMES "!^(articleid)$" \
        "msg:'Unknown parameter: %{MATCHED_VAR_NAME}'"
    # Expecting articleid only once
    SecRule &ARGS:articleid "!@eq 1" \
        "msg:'Parameter articleid seen more than once'"
    # Validate parameter articleid
    SecRule ARGS:articleid "!^[0-9]{1,10}$" \
        "msg:'Invalid parameter articleid'"
</Location>
```

### Attacking Parameter Parsing

#### Omitting Content-Type or supplying an arbitrary value

You can try to confuse the WAF by not providing a Content-Type header. That approach may
cause it to skip processing the body, whereas the backend application may proceed because
its processing is hard-coded.

If the WAF rejects transactions without Content-Type, submit a random value that does not
match the type of the payload. The WAF will not be able to process it correctly, but the
backend will happily handle the data.

In the most difficult case, submit multipart/form-data in the Content-Type header, along
with a request body that can be parsed as both urlencoded and multipart format.

#### Attacks against format detection

Apache Commons FileUpload [13] treats any MIME type that begins with `multipart/` as
multipart/form-data. This means you can send `multipart/whatever` as the MIME type with
the body in multipart/form-data format.

#### Evading ModSecurity

By default, ModSecurity has only a small number of rules in its default configuration. If you are
using ModSecurity, but not the separate Core Rule Set package, you need to add custom rules
to ensure that only known MIME types are allowed through. ModSecurity does not perform
byte-stream inspection of unknown content.

#### Evading ModSecurity Core Rule Set

The CRS allows only requests using known MIME types. However, the implementation was
flawed. The rule uses the `@within` operator which looks for a substring match:
```
SecRule REQUEST_CONTENT_TYPE "!@within \
    application/x-www-form-urlencoded multipart/form-data"
```
A substring match means we can use `multipart/` as the MIME type, which Apache Commons
FileUpload will accept as multipart/form-data, but ModSecurity will not process.

### Multipart Evasion

Multipart parsing has always been my favorite area of evasion. Not only is the specification
very shallow and ambiguous, but the multipart/form-data encoding is often forgotten
because it's needed only by the sites that need file uploads.

Multipart processing flow:
1. Recognize presence of multipart/form-data request body
2. Extract boundary
3. Process request body data
   a. Extract parts
   b. Determine part type
   c. Extract part name
   d. Extract part value

#### Content-Type evasion

```
Content-Type: multipart/form-data ; boundary=0000
Content-Type: mUltiPart/ForM-dATa; boundary=0000
Content-Type: multipart/form-datax; boundary=0000
Content-Type: multipart/form-data, boundary=0000
Content-Type: multipart/form-data boundary=0000
Content-Type: multipart/whatever; boundary=0000
Content-Type: multipart/; boundary=0000
```

#### Boundary evasion

```
Content-Type: multipart/form-data; boundary =0000; boundary=1111
Content-Type: multipart/form-data; boundary=0000; boundary=1111
Content-Type: multipart/form-data; boundary=0000; BOUNDARY=1111
Content-Type: multipart/form-data; BOUNDARY=1111; boundary=0000
Content-Type: multipart/form-data; boundary=ABCD
Content-Type: multipart/form-data; boundary="0000"
Content-Type: multipart/form-data; boundary=0000'1111
```

In 2009, Stefan Esser reported [14] that the last example was effective against F5 ASM [15].

#### Part evasion

The multipart format allows arbitrary data to appear before the first part and after the
last part. PHP used to process all parts, even those that appeared after the part marked
as being last, which could bypass ModSecurity [14].

#### Parameter name evasion

```
Content-Disposition: form-data; name="one"; name="two"
Content-Disposition: form-data; name="one"; name ="two"
```

PHP will always use the last parameter value (two in the first example), but it's also picky
about parsing and may "miss" the value if not in the right format (one in the second example).

#### Parameter type evasion

A file parameter has a `filename` parameter in the Content-Disposition header:
```
Content-Disposition: form-data; name="f"; filename="test.exe"
```

If filename is present, the part is considered a file. If not, it's a normal parameter. Some
WAFs (including ModSecurity) do not inspect file content.

Stefan Esser discovered [14] that PHP supports single quotes for escaping in the Content-
Disposition header, whereas ModSecurity supported only double quotes. ModSecurity was
subsequently patched.

PHP's parsing behavior:
```
Content-Disposition: form-data; name=1"2;3"4; filename=5
```

Double quotes shield the semicolon (the termination character). Once you understand this,
you can exploit it:
```
Content-Disposition: form-data; name=x';filename="';name=userid"
```

PHP sees: `name = userid` (second overwrites first).
ModSecurity sees: `name = x'`, `filename = ';name=userid`.
The part is treated as a file and bypasses all inspection.

## Future Work

Further topics include:
- HTTP message parsing
- Request line parsing
- Request header parsing
- Hostname parsing
- Cookie parsing
- Unicode issues
- Character encoding handling

## Acknowledgments

Thanks to Johannes Dahse, Mario Heiderich, Krzysztof Kotowicz, Marc Stern, and Josh Zlatin
for providing feedback on the draft versions of this paper.

## References

1. PCI Data Security Standard (PCI DSS): Application Reviews and Web Application Firewalls Clarified (2008)
2. One of the first researchers to discuss this topic was Rain Forest Puppy in 1999, with his seminal work *A look at whisker's anti-IDS tactics*.
3. http://www.modsecurity.org/
4. https://www.owasp.org/index.php/Category:OWASP_ModSecurity_Core_Rule_Set_Project
5. ModSecurity and ModSecurity Core Rule Set Bypasses, by Ivan Ristic (2012)
6. External Web Application Protection: Impedance Mismatch, by Ivan Ristic (2005)
7. https://github.com/ironbee/waf-research
8. ModSecurity 2 Reference Manual: Transformation Functions (2006)
9. Crypto-Gram: Security Risks of Unicode (Bruce Schneier, 2000)
10. README.http_inspect (Snort project, 2005)
11. GS07-01 Full-Width and Half-Width Unicode Encoding IDS/IPS/WAF Bypass Vulnerability (GamaTEAM, 2007)
12. HTTP Parameter Pollution (Luca Carettoni and Stefano di Paola, 2009)
13. http://commons.apache.org/fileupload/
14. Shocking News in PHP Exploitation (Stefan Esser, 2009)
15. https://www.f5.com/products/big-ip/application-security-manager.html
16. %u encoding IDS bypass vulnerability (eEye Digital Security, 2001)
17. HTTP IDS Evasions Revisited (Daniel J. Roelker, 2003)
18. URL Embedded Attacks (Gunter Ollmann, 2002)
19. Bypassing Content Filtering Software (3APA3A, 2002)
20. PHP Peculiarities for ModSecurity Users (Ivan Ristic, 2007)
