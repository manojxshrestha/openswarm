---
name: intel
description: Passive threat intelligence on a target — domain, spoofing, cloud storage, breach/identity intel
---

# /intel

Passive intelligence gathering — no requests to the target's own infrastructure.

## What This Does

1. Runs `scripts/tools/phase-intel.sh <domain>`:
   - WHOIS + Microsoft/Azure tenant discovery + Scopify scope analysis
   - SPF/DMARC spoofability (Spoofy)
   - Cloud storage bucket enumeration (S3, Azure Blob, GCP, DO Spaces)
2. For identity/credential depth (breach data, employee enumeration, social footprint), consult the `offensive-osint` skill; for M365/Azure/spoof/cloud depth, consult `pintel`

## Usage

```
/intel target.com
```

Install missing tools first with `phase-intel.sh --install`.

## Output

| File | Content |
|------|---------|
| `intel/domain_info_general.txt` | WHOIS + msftrecon output |
| `intel/azure_tenant_domains.txt` | Microsoft/Azure-related findings |
| `intel/scopify.txt` | Scopify scope analysis |
| `intel/spoof.txt` | SPF/DMARC spoofability report |

Feeds Phase 3 of the pipeline and `/surface` prioritization.

## Rules

- Passive only — no scanning, probing, or credential testing of the target's hosts
- `ip_info` (WHOISXML) is skipped unless the API key is configured
