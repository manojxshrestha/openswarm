#!/usr/bin/env python3
"""Auto-detect hunted targets: union of findings.db ids + filesystem dirs."""
import sqlite3, sys, os

sw = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/openswarm")
db = os.path.join(sw, "server", "data", "findings.db")

rows, last_ts = {}, {}
if os.path.exists(db):
    c = sqlite3.connect(db)
    tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for t in tables:
        cols = [r[1] for r in c.execute("PRAGMA table_info(%s)" % t)]
        if "engagement_id" not in cols:
            continue
        has_ts = "created_at" in cols
        sel = "engagement_id, COUNT(*)" + (", MAX(created_at)" if has_ts else "")
        for row in c.execute("SELECT %s FROM %s GROUP BY engagement_id" % (sel, t)):
            eid = row[0]
            if not eid:
                continue
            n = rows.get(eid, 0) + row[1]
            rows[eid] = n
            if has_ts and row[2]:
                prev = last_ts.get(eid, "")
                if str(row[2]) > prev:
                    last_ts[eid] = str(row[2])
    c.close()

# filesystem candidates
fs_ids = set()
recon = os.path.join(sw, "engagements", "recon")
if os.path.isdir(recon):
    fs_ids |= {d for d in os.listdir(recon) if os.path.isdir(os.path.join(recon, d))}
eng = os.path.join(sw, "engagements")
if os.path.isdir(eng):
    for d in os.listdir(eng):
        p = os.path.join(eng, d)
        if os.path.isdir(p) and d not in ("recon",):
            fs_ids.add(d)

all_ids = sorted(set(rows) | fs_ids)
print("id\trows\tlast_activity")
for eid in all_ids:
    print("%s\t%s\t%s" % (eid, rows.get(eid, 0), last_ts.get(eid, "-")))
