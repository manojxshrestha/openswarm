---
id: PRESENTATIONS-BlackHat_US_16__Analysis_of_At
title: BlackHat US 16 - Analysis of Attack Detection Logic
category: Conference Presentations
severity_range: Informational
source_file: (archived) presentations/BlackHat US 16 - Analysis of Attack Detection Logic.pdf
---

# BlackHat US 16 - Analysis of Attack Detection Logic

**Category:** Conference Presentation

## Web Application Firewalls: Attacking detection logic mechanisms

Vladimir Ivanov
@httpsonly
/whoam/i

MSc Information Security (merit) - RHUL (UK)
Web App penetration tester at Positive Technologies (ptsecurity.com)

## Agenda

1. Introduction
2. Detection logic in WAF
3. METHOD I: Syntax bypass
4. METHOD II: Logical bypass
5. METHOD III: Unexpected by primary logic bypass
6. Takeaways

## Motivation

The Standoff:

1. Attackers. Mix of various techniques, rarely understand root cause.
2. Defenders. WAFs protect against automative testing, every vendor implements additional functionality.

Result: No careful whitebox analysis

## WAF workflow example

Stage 1: Parse HTTP(s) packet from client
Stage 2: Chose rule set depending on type of incoming parameter
Stage 3: Normalise data
Stage 4: Apply detection logic
Stage 5: Make detection decision

## Detection logic

OWASP CRS 2, OWASP CRS 3dev, OWASP CRS 3rc, PHPIDS, Comodo rules,
QuickDefenceWaf, Vultureproject, Waf.red, ShadowD, etc.

Tokenizer (libinjection), Reputation (repsheet), Score Builder (NAXSI),
Anomaly detection (HMM)

## Regular expression

...is a sequence of characters that define a search pattern

```
(?i)(<script[^>]*>.*?)
```

## Sources

500+ regular expressions:
- OWASP CRS2 (modsecurity)
- OWASP CRS3dev (modsecurity)
- OWASP CRS3rc1 (modsecurity)
- PHPIDS
- Comodo WAF
- QuickDefense

43.3% XSS, 43.8% SQL, 12.8% Other: LFI/RFI, PHP, OS exec, etc

## Results

300+ potential bypasses

Most "vulnerable": PHPIDS (E = 1,15)
Less "vulnerable": Comodo WAF (E = 0,32)
Most "exploitable": OWASP CRS3-rc (E = 0,89)

E = Potential bypasses / Total rules

## METHOD I: Syntax bypass of regular expressions

Enumerate all possible and invent all impossible mistakes

### What's wrong with regexp? Level: Easy

```
(?i:     )
1. atTacKpAyloAd
```

### Level: Easy

```
(?i:     )
^        $
1. atTacKpAyloAd
2. attackpayload
```

### Level: Easy

```
(?i:     )
^        $
{1,3}
1. atTacKpAyloAd
2. attackpayload
3. attackpayloadattackpayloadattackpayloadattackpa...
```

### Level: Medium — ReDoS

```
Repetitions: + *
```

### Level: Medium — ReDoS

Blacklisting wildcards in a set

### Level: Advanced

Non-standard diapasons
POSIX character classes
Operators
Backlinks, wildcards

## Regular expressions: Security cheatsheet

2 parts: theoretical "whitepaper" and practical "code".
Hack regular expressions with regular expressions!

- SAST: Assists with whitebox analysis of regular expressions in source code
- Low false positives: Focused on finding high severity security issues
- Opensource on Github!
- Does not dynamically analyze lexis (yet).

<https://github.com/attackercan/REGEXP-SECURITY-CHEATSHEET>

## Target audience

Not only WAFs use Reg Exp Detection Logic:
- XSS Auditors
- Backend parsers
- Front-end analyzers

Developers, security auditors, bughunters

## Demo

### Regex Security Cheatsheet DEMO

```
^(?:ht|f)tps?://(.*)$
```

### Comodo WAF

```
Att4ck is bl0cked!
```

### QuickDefense WAF

```
(\bunion[\s\\*\/]{1,100}?\bselect\b)
```

Attackers are lazy enough

### JavaScript checker in real-life web app

We can make ReDoS on client-side by supplying specially crafted email as input.
But what if backend also has same regex for checking?

### EdgeHTML.dll — IE+Edge XSS Auditor

Result: blocked
Regexp bypass. Result: alert!

Thx @ahack_ru for payload

```
(?:div|like|between|and|not )\s+\w)
```

<https://github.com/PHPIDS/PHPIDS/commit/667e63af93e8fd2ee4df99dd98cb41acdf480906>

## What's next?

1. Identify WAF vendor and version using "signature" vulnerabilities.
2. Reveal and apply bypasses depending on a situation
3. Craft string which bypasses all regexp-based rules.
4. ...
5. Dig deeper!

### ModSecurity SQLi Bypass

Basic SQLi is given:
```
-1'OR#foo
id=IF#foo
(ASCII#foo
((SELECT-version()/1.))<250,1,0) #
```

All SQLi Regexp bypass:
```
-1'OR#foo
id=IF#foo
(ASCII#foo
((SELECT-version()/1.))<250,1,0) #
```

## METHOD II: Logical bypass

Manual review analysis
- Non-standard findings
- Subjective

### Blacklists fail

1. <https://github.com/netty/netty/issues/5535>
2. ...

### NAXSI

```
0x
0b10101
b'10101'
```

### ModSecurity 2.2.9 XSS Rule 973300

```
<(a|abbr|acronym|...
<non_existing_tag onmouseover=alert(1)>hover this!
```

### ModSecurity 3RC-1 OS-Commands.data

```
adduser, useradd, ipconfig, ifconfig, copy, move, cp, mv
```

Researches success @mazen160

## METHOD III: Unexpected by primary logic bypass

### XSS Fuzzer / libinjection

<https://github.com/attackercan/CPP-SQL-FUZZER>

- Receive SQL query as input
- Fuzz it (mysql.h, SQLAPI.h, ODBC?)
- Record every query except syntax errors
- Parse output!

- Current MySQL.h performance: 21M symbols in <1 hour; speed = 9k QPS
- Up to 1.6M QPS!

### SQL fuzzer: Examples

### SQL Fuzzer: Results

## Contribution

- Regexp security cheatsheet + SAST
- Blacklist improvement
- SQL Fuzzer: Classified tables

<https://github.com/attackercan>

## TODO

1. Update Regular Expression Security Cheatsheet
2. Create regular expression Dynamic analysis tool
3. "Clever fuzzing" + scalable (MySQL allows 1.6M QPS)

## Questions?

Thank you

Arseniy Sharoglazov <mohemiv@gmail.com>
(Contribution to Regex Security Cheatsheet)

Dmitry Serebryannikov @dsrbr
(Contribution to SQL fuzzer)

Andrey Evlanin @xpathmaster

All @ptsecurity team ;)
