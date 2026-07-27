---
id: PRESENTATIONS-WEb_Application_Firewall_Bypas
title: WEb Application Firewall Bypassing (How to Defeat the Blue Team)
category: Conference Presentations
severity_range: Informational
source_file: (archived) presentations/WEb Application Firewall Bypassing (How to Defeat the Blue Team).pdf
---

# Web Application Firewall Bypassing - How to Defeat the Blue Team

**Category:** Conference Presentation
**Original file:** (archived) presentations/WEb Application Firewall Bypassing (How to Defeat the Blue Team).pdf

**Author:** Khalil Bijjou, Cyber Risk Services, Deloitte
**Date:** 29th October 2015

## Structure

- Motivation & Objective
- Introduction to Web Application Firewalls
- Bypassing Methods and Techniques
- Approach for Penetration Testers
- The Tool WAFNinja
- Results
- Conclusion

## Motivation & Objective

**Motivation:**
- Number of deployed Web Application Firewalls (WAFs) is increasing
- WAFs make a penetration test more difficult
- Attempting to bypass a WAF is an important aspect of a penetration test

**Objective:**
Provide a practical approach for penetration testers which helps to ensure accurate results.

## Introduction to Web Application Firewalls

### Overview

- Protects a web application by adding a security layer
- Stands between a user and a web server
- Understands HTTP traffic better than traditional firewalls
- Checks for malicious traffic and blocks it

### Functionality

1. **Pre-processor:** Decide whether a request will be processed further
2. **Normalization:** Standardize user input
3. **Validate Input:** Check user input against policies

### Normalization Functions

| Function | Description |
|----------|-------------|
| compressWhitespace | Converts whitespace chars to spaces |
| hexDecode | Decodes a hex-encoded string |
| lowercase | Converts characters to lowercase |
| urlDecode | Decodes a URL-encoded string |

### Input Validation

- Security Models define how to enforce policies
- Policies consist of regular expressions
- Three Security Models:

| Positive Security Model (Whitelist) | Negative Security Model (Blacklist) |
|--------------------------------------|--------------------------------------|
| Deny all but known good | Allow all but known bad |
| Prevents Zero-day Exploits | Shipped with WAF |
| More secure than blacklist | Fast adoption |
| Comprehensive understanding needed | Little knowledge needed |
| Creating policies is time-consuming | Protect several applications |
| Tends to false positives | Resource-consuming |

## Bypassing Methods and Techniques

### Overview

- **Pre-processor Exploitation:** Make WAF skip input validation
- **Impedance Mismatch:** WAF interprets input differently than backend
- **Rule Set Bypassing:** Use payloads not detected by the WAF

### Pre-processor Exploitation

#### Bypassing Parameter Verification

- PHP removes whitespaces from parameter names or transforms them into underscores
- ASP removes % character that is not followed by two hexadecimal digits
- A WAF which does not reject unknown parameters may be bypassed

```
http://www.website.com/products.php?%20productid=select 1,2,3
http://www.website.com/products.aspx?%productid=select 1,2,3
```

#### X-* Headers

- WAF may be configured to trust certain internal IP Addresses
- Input validation is not applied on requests originating from these IPs
- If WAF retrieves these IPs from headers which can be changed by a user, a bypass may occur

Headers a user can control:
- `X-Originating-IP`
- `X-Forwarded-For`
- `X-Remote-IP`
- `X-Remote-Addr`

#### Malformed HTTP Method

- Misconfigured web servers may accept malformed HTTP methods
- A WAF that only inspects GET and POST requests may be bypassed

#### Overloading the WAF

- A WAF may be configured to skip input validation if performance load is heavy
- Often applies to embedded WAFs
- A great deal of malicious requests can be sent with the chance that the WAF will overload and skip some requests

### Impedance Mismatch

#### HTTP Parameter Pollution

Sending multiple parameters with the same name. Technologies interpret this differently:

| Backend | Behavior | Example |
|---------|----------|---------|
| ASP.NET | Concatenate with comma | productid=1,2 |
| JSP | First Occurrence | productid=1 |
| PHP | Last Occurrence | productid=2 |

```
http://www.website.com/products/?productid=1&productid=2
```

#### Impedance Mismatch Example

The following payload can be divided: WAF sees two individual parameters, ASP.NET concatenates:

```
?productid=select 1,2,3 from table
?productid=select 1&productid=2,3 from table
```

#### HTTP Parameter Fragmentation

Splitting subsequent code between different parameters:

```
sql = "SELECT * FROM table WHERE uid = "+$_GET['uid']+" and pid = "+$_GET['pid']
http://www.website.com/index.php?uid=1+union/*&pid=*/select 1,2,3
sql = "SELECT * FROM table WHERE uid = 1 union/* and pid = */select 1,2,3"
```

#### Double URL Encoding

WAF normalizes URL encoded characters into ASCII text. The WAF may be configured to decode characters only once. Double URL encoding a payload may result in a bypass.

```
's' -> %73 -> %25%37%33
1 union %25%37%33elect 1,2,3
```

### Rule Set Bypassing

Two methods:
1. Brute force by enumerating payloads
2. Reverse-engineer the WAFs rule set

## Approach for Penetration Testers

Similar to the phases of a penetration test, divided into six phases (Phase 0 may not always be possible).

### Phase 0 - Identifying Vulnerabilities with a Disabled WAF

Objective: Find security flaws in the application more easily.
- Assessment of the security level is more accurate
- Allows a more focused approach when the WAF is enabled
- May not be realizable in some penetration tests

### Phase 1 - Reconnaissance

Objective: Gather information to get a good overview of the target.
- Basis for subsequent phases
- Gather information about: web server, programming language, WAF & Security Model, Internal IP Addresses

### Phase 2 - Attacking the Pre-processor

Objective: Make the WAF skip input validation.
1. Send individual requests that differ in the location of a payload
2. Observe which requests are blocked
3. Attempt to develop an exploit

### Phase 3 - Attempting an Impedance Mismatch

Objective: Make the WAF interpret a request differently than the backend.
- Knowledge about backend technologies is needed

### Phase 4 - Bypassing the Rule Set

Objective: Find a payload not blocked by the WAF's rule set.
1. Brute force by sending different payloads
2. Reverse-engineer the rule set:
   a. Send symbols and keywords that may be useful
   b. Observe which are blocked
   c. Attempt to develop an exploit

### Phase 5 - Identifying Miscellaneous Vulnerabilities

Objective: Find other vulnerabilities that can not be detected by the WAF.
- Broken authentication mechanism
- Privilege escalation

### Phase 6 - Post Assessment

Objective: Inform customer about the vulnerabilities.
- Advise customer to fix the root cause
- For the time being, virtually patch by adding specific rules to the WAF
- Explain that the WAF can help to mitigate, but can not thoroughly fix a vulnerability

## WAFNinja

### Overview

- CLI Tool written in Python
- Automates parts of the approach
- Already used in several penetration tests
- Supports: HTTPS connections, GET and POST parameters, cookies

### Most Important Functions

**Fuzz:**
- Reverse-engineer a WAFs rule set by sending different symbols and keywords
- Analyzes the response of every request
- Results displayed clearly
- Fuzzing strings can be extended with insert-fuzz function

**Bypass:**
- Brute forcing the WAF by enumerating payloads
- Analyzes the response of every request
- Results displayed clearly
- Payloads can be extended with insert-bypass function

## Results

Results of using WAFNinja to bypass three WAFs in a test environment with standard configuration.

### Comodo WAF

- Most intelligent rule set of the three tested WAFs
- SQL Injection payload found: disclosure of sensitive information
```
0 union/**/select 1,version(),@@datadir
```

### ModSecurity

- Highly restrictive rule set
- SQL Injection payload found but was not processed by the backend
```
1+uni%0Bon+se%0Blect+1,2,3
```

### Aqtronix WebKnight

- Most vulnerable rule set of all three WAFs
- SQL Injection payloads:
```
0 union(select 1,@@hostname,@@datadir)
0 union(select 1,username,password from(users))
```
- XSS payload found:
```
<img src=x onwheel=prompt(1)>
```

## Conclusion

- Different Bypass Methods and Techniques have been gathered and categorized
- Based on these techniques a practical approach is described
- A tool which facilitates this approach was developed
- The tool's results contributed to finding several bypasses
- The given approach can improve the accuracy of penetration test results
- The listing of bypassing techniques can be used by vendors to improve their WAFs
- WAF vulnerabilities found were reported to the particular WAF vendors
- Ultimately: WAFs make exploiting vulnerabilities more difficult, but do not guarantee that a security breach will not happen
