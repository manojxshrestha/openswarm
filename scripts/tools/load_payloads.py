#!/usr/bin/env python3
"""
Payload Loader — Load vulnerability payloads from knowledge base.
Usage:
    python3 load_payloads.py --class xss --vendor cloudflare
    python3 load_payloads.py --tech nextjs
    python3 load_payloads.py --list-techs
"""

import argparse
import sys
from pathlib import Path
import os

# Use environment variable or relative to script location
SCRIPT_DIR = Path(__file__).resolve().parent
OPENSWARM_ROOT = Path(os.environ.get("OPENSWARM_ROOT", SCRIPT_DIR.parent.parent))
KNOWLEDGE = OPENSWARM_ROOT / "knowledge" / "payloads"
WAF_KNOWLEDGE = OPENSWARM_ROOT / "knowledge" / "waf" / "waf-knowledge-base" / "04-known-bypasses"
TECH_KNOWLEDGE = OPENSWARM_ROOT / "knowledge" / "waf" / "waf-knowledge-base" / "06-tech-specific-bypasses"

# Mapping from vuln class to payload directory
CLASS_MAP = {
    "xss": "XSS Injection",
    "sqli": "SQL Injection",
    "ssrf": "Server Side Request Forgery",
    "ssti": "Server Side Template Injection",
    "lfi": "File Inclusion",
    "rce": "Command Injection",
    "xxe": "XXE Injection",
    "idor": "Insecure Direct Object References",
    "csrf": "Cross-Site Request Forgery",
    "cors": "CORS Misconfiguration",
    "open-redirect": "Open Redirect",
    "prototype-pollution": "Prototype Pollution",
    "file-upload": "Upload Insecure Files",
    "jwt": "JSON Web Token",
    "nosqli": "NoSQL Injection",
    "ldap": "LDAP Injection",
    "xpath": "XPATH Injection",
    "xslt": "XSLT Injection",
    "ssi": "Server Side Include Injection",
    "csrf": "Cross-Site Request Forgery",
    "clickjacking": "Clickjacking",
    "web-cache-deception": "Web Cache Deception",
}

# WAF vendor to bypass file
WAF_MAP = {
    "cloudflare": "bypass-cloudflare.md",
    "modsecurity": "bypass-modsecurity.md",
    "aws": "bypass-aws-waf.md",
    "f5": "bypass-f5.md",
    "imperva": "bypass-imperva.md",
    "akamai": "bypass-akamai.md",
    "fastly": "bypass-fastly.md",
    "signalsciences": "bypass-signalsciences.md",
    "sucuri": "bypass-sucuri.md",
    "cloudbric": "bypass-cloudbric.md",
    "cerber": "bypass-cerber.md",
    "barracuda": "bypass-barracuda.md",
    "airlock": "bypass-airlock.md",
    "360": "bypass-360.md",
}

# Technology-specific bypasses
TECH_MAP = {
    "nextjs": "nextjs-bypasses.md",
    "springboot": "springboot-bypasses.md",
    "laravel": "laravel-bypasses.md",
    "django": "django-bypasses.md",
    "nodejs": "nodejs-bypasses.md",
    "express": "express-bypasses.md",
}

def list_vendors():
    return sorted(WAF_MAP.keys())

def list_techs():
    return sorted(TECH_MAP.keys())

def load_payloads(vuln_class: str = None, vendor: str = None, tech: str = None):
    """Load payloads for a vulnerability class, optionally filtered by WAF vendor or tech."""
    results = []
    
    # Load from vulnerability class directory
    if vuln_class:
        class_dir = CLASS_MAP.get(vuln_class.lower())
        if class_dir:
            class_path = KNOWLEDGE / class_dir
            if class_path.exists():
                for ext in ["*.md", "*.txt"]:
                    for f in class_path.rglob(ext):
                        if "intruder" in str(f).lower() or "files" in str(f).lower() or "images" not in str(f).lower():
                            try:
                                content = f.read_text(encoding="utf-8", errors="ignore")
                                if content.strip():
                                    results.append(f"# {f.relative_to(KNOWLEDGE)}\n{content[:8000]}")
                            except:
                                pass
    
    # Load WAF-specific bypasses if vendor specified
    if vendor and vendor.lower() in WAF_MAP:
        waf_file = WAF_KNOWLEDGE / WAF_MAP[vendor.lower()]
        if waf_file.exists():
            content = waf_file.read_text(encoding="utf-8", errors="ignore")
            results.append(f"# WAF Bypass: {vendor} ({waf_file.name})\n{content}")
    
    # Load tech-specific bypasses
    if tech and tech.lower() in TECH_MAP:
        tech_file = TECH_KNOWLEDGE / TECH_MAP[tech.lower()]
        if tech_file.exists():
            content = tech_file.read_text(encoding="utf-8", errors="ignore")
            results.append(f"# Tech Bypass: {tech} ({tech_file.name})\n{content}")
    
    return "\n\n---\n\n".join(results) if results else f"No payloads found for class={vuln_class}, vendor={vendor}, tech={tech}"

def main():
    parser = argparse.ArgumentParser(description="Load payloads from knowledge base")
    parser.add_argument("--class", dest="vuln_class", help="Vulnerability class (xss, sqli, ssrf, etc.)")
    parser.add_argument("--vendor", help="WAF vendor (cloudflare, modsecurity, aws, f5, etc.)")
    parser.add_argument("--tech", help="Technology framework (nextjs, springboot, laravel, django, nodejs, express)")
    parser.add_argument("--list-vendors", action="store_true", help="List available WAF vendors")
    parser.add_argument("--list-classes", action="store_true", help="List available vulnerability classes")
    parser.add_argument("--list-techs", action="store_true", help="List available technology frameworks")
    args = parser.parse_args()

    if args.list_vendors:
        print("Available WAF vendors:")
        for v in list_vendors():
            print(f"  {v}")
        return

    if args.list_classes:
        print("Available vulnerability classes:")
        for c in sorted(CLASS_MAP.keys()):
            print(f"  {c}")
        return

    if args.list_techs:
        print("Available technology frameworks:")
        for t in list_techs():
            print(f"  {t}")
        return

    if not args.vuln_class and not args.vendor and not args.tech:
        parser.error("At least one of --class, --vendor, or --tech is required")

    output = load_payloads(args.vuln_class, args.vendor, args.tech)
    print(output)

if __name__ == "__main__":
    main()
