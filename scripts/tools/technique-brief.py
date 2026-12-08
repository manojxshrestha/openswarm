import csv, os, re, textwrap
ledger = os.environ["LEDGER"]; rd = os.environ["RPT_DIR"]
af = os.environ.get("AGENT_F", ""); lim = int(os.environ.get("LIMIT") or 3)
domain = os.environ.get("DOMAIN", "")
NL = chr(10)

def parse(rid):
    p = os.path.join(rd, str(rid) + ".md")
    if not os.path.isfile(p): return None
    lines = open(p, encoding="utf-8", errors="ignore").read().splitlines()
    title = next((l[2:].strip() for l in lines[1:] if l.startswith("# ")), "(untitled)")
    sev = next((l.split("|")[2].strip() for l in lines if l.startswith("| Severity |")), "?")
    weak = next((l.split("|")[2].strip() for l in lines if l.startswith("| Weakness |")), "?")
    body = ""
    for i, l in enumerate(lines):
        if l.startswith("## Vulnerability Information"):
            body = NL.join(lines[i+1:]).strip()
            break
    body = re.sub(NL + "{3,}", NL + NL, body)
    return title, sev, weak, body, p

rows = list(csv.DictReader(open(ledger, newline="")))
pool = [r for r in rows if (not af or r["agent"] == af)]
sel = [r for r in pool if r["verdict"] == "matched-untested"][:lim]
for r in pool:
    if len(sel) >= lim: break
    if r["verdict"] == "untested" and r not in sel:
        sel.append(r)

out = []
out.append("# Technique brief - " + domain)
out.append("")
out.append("Read the disclosed report, then reproduce its bug shape on the target: same")
out.append("parameters, same request order, same trust assumption. Adapt host/path/ID only.")
out.append("")
for r in sel:
    out.append("## " + r["technique"])
    out.append("")
    out.append("- agent: " + r["agent"] + " | class: " + r["class"])
    out.append("- methodology: " + r["section"] + " (" + r["range"] + ") in .opencode/agents/" + r["agent"] + ".md")
    out.append("- queue state: " + r["verdict"])
    if r.get("evidence"):
        out.append("- prior evidence: " + r["evidence"][:170])
    ids = re.findall(r"\d{4,}", r["ids"] or "")
    if not ids:
        out.append("- H1 anchors: none; use the methodology section above")
        out.append("")
        continue
    out.append("- H1 anchors: " + ", ".join(ids))
    out.append("")
    for rid in ids[:2]:
        got = parse(rid)
        if not got:
            out.append("  - " + rid + " not cached: catalog-reports.sh pull " + domain)
            out.append("")
            continue
        title, sev, weak, body, path = got
        out.append("  ### H1 #" + rid + " - " + title)
        out.append("  severity " + sev + " | weakness " + weak)
        out.append("  full body: " + path)
        out.append("")
        ex = textwrap.shorten(body.replace(NL, " "), width=900, placeholder=" ...")
        if ex:
            for ln in textwrap.wrap(ex, 96)[:10]:
                out.append("    " + ln)
            out.append("")
        out.append("  Apply: replicate this on " + domain + ". If the report trust")
        out.append("  assumption exists there it is a finding; if the blocking control")
        out.append("  also exists, record blocked and name that control.")
        out.append("")
print(NL.join(out))
