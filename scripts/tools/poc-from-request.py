#!/usr/bin/env python3
# ════════════════════════════════════════════════════════════════════
# poc-from-request.py — replay a RAW captured HTTP request with payload
# injection at any position. The experienced-hunter workflow:
#   capture in Burp → save raw text → inject → send → see full exchange.
#
# Usage:
#   poc-from-request.py -r captured.txt                      # replay as-is
#   poc-from-request.py -r captured.txt \
#       --set q.schema='nope" OR 1=1' \
#       --set body.data.options.name='bbx'                   # inject & send
#
#   --set TARGET=VALUE     TARGET grammar:
#                            q.<param>            query-string param
#                            h.<Header-Name>      header (replace/add)
#                            body                 whole body replaced
#                            body.json.<dotted.path>   (urlencoded form
#                              bodies whose value is JSON; also raw-JSON
#                              bodies) — creates missing keys automatically
#   --host HOST[:PORT]     override connection target (header Host kept)
#   --insecure             skip TLS verification
# Values may contain ANY bytes; single-quote or double-quote wrap freely.
# Output: the wire-format request AS SENT, then the raw response. No redaction.
# ════════════════════════════════════════════════════════════════════
import argparse, json, sys, ssl, urllib.parse

def parse_raw(text):
    head, _, body = text.partition("\n\n")
    if not body and "\r\n\r\n" in text:
        head, _, body = text.partition("\r\n\r\n")
    lines = head.replace("\r\n", "\n").split("\n")
    req_line = lines[0]
    method, target, version = req_line.split(" ", 2)
    headers = []
    for l in lines[1:]:
        if ": " in l:
            k, v = l.split(": ", 1); headers.append((k, v))
    return method, target, version, headers, body

def get_header(headers, name):
    for k, v in headers:
        if k.lower() == name.lower(): return v
    return None

def set_query(target, param, value):
    p = urllib.parse.urlsplit(target)
    qs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    qs = [(k, v) for k, v in qs if k != param] + [(param, value)]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path,
                                    urllib.parse.urlencode(qs), p.fragment))

def set_json_path(obj, path_parts, value):
    cur = obj
    for i, part in enumerate(path_parts[:-1]):
        nxt = path_parts[i + 1]
        key = int(part) if isinstance(cur, list) else part
        if isinstance(cur, list):
            while len(cur) <= key: cur.append({})
            cur = cur[key]
        else:
            if nxt.isdigit() and not isinstance(cur.get(part), (dict, list)):
                cur[part] = []
            cur = cur.setdefault(part, {} if not nxt.isdigit() else [])
        if isinstance(nxt, str) and nxt.isdigit() and isinstance(cur, dict) \
           and not isinstance(cur.get(part), (dict, list)):
            pass
    last = path_parts[-1]
    if isinstance(cur, list):
        key = int(last)
        while len(cur) <= key: cur.append(None)
        cur[key] = value
    else:
        cur[last] = value

def apply_body_injections(body, injections):
    """Returns (new_body, n_modified). Preserves the ORIGINAL encoding of
    every untouched pair byte-for-byte; only modified values get freshly
    encoded (single pass — no double-encoding)."""
    out = body
    total_mods = 0
    for (target, val) in injections:
        if not target.startswith("body.json."): continue
        dotted = target[len("body.json."):]
        parts = dotted.split(".")
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        new_pairs = []
        mods_here = 0
        for k, v in pairs:
            try:
                decoded = json.loads(urllib.parse.unquote_plus(v))
                if isinstance(decoded, (dict, list)):
                    set_json_path(decoded, parts, val)
                    enc = urllib.parse.quote_plus(
                        json.dumps(decoded, separators=(",", ":")))
                    new_pairs.append((k, enc))
                    mods_here += 1; continue
            except Exception:
                pass
            new_pairs.append((k, v))
        if mods_here:
            # manual join: untouched pairs keep ORIGINAL encoding verbatim
            body = "&".join(f"{k}={v}" for k, v in new_pairs)
            total_mods += mods_here
    return out if not total_mods else body, total_mods
    # raw-JSON body support
    stripped = body.strip()
    if not changed and stripped.startswith(("{", "[")):
        try:
            decoded = json.loads(body)
            for (target, val) in injections:
                if target.startswith("body.json."):
                    set_json_path(decoded, target[len("body.json."):].split("."), val)
                    changed = True
            if changed: out = json.dumps(decoded, separators=(",", ":"))
        except Exception: pass
    return out, changed

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-r", "--request-file", required=True)
    ap.add_argument("--set", dest="sets", action="append", default=[],
                    help="q.param=val | h.Header=val | body=val | body.json.a.b=val")
    ap.add_argument("--host-override", help="connect here instead of Host header")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="show transformed request, do not send")
    args = ap.parse_args()

    raw = open(args.request_file, encoding="utf-8", errors="replace").read()
    method, target, version, headers, body = parse_raw(raw)

    q_inject, h_inject, b_inject = [], [], None
    for s in args.sets:
        t, _, v = s.partition("=")
        if t.startswith("q."): q_inject.append((t[2:], v))
        elif t.startswith("h."): h_inject.append((t[2:], v))
        elif t == "body": b_inject = ("raw", v)
        elif t.startswith("body.json."): b_inject = (t, v)

    for p, v in q_inject:
        target = set_query(target, p, v)
    new_headers = []
    for k, v in headers:
        repl = next((val for hk, val in h_inject if hk.lower() == k.lower()), None)
        new_headers.append((k, repl if repl is not None else v))
    for hk, val in h_inject:
        if not any(hk.lower() == k.lower() for k, _ in new_headers):
            new_headers.append((hk, val))
    headers = new_headers

    if b_inject:
        if b_inject[0] == "raw":
            body = b_inject[1]
        else:
            body, _mods = apply_body_injections(body, [b_inject])

    host = get_header(headers, "Host") or ""
    connect = args.host_override or host
    tls = connect and not connect.startswith(("127.", "localhost")) and \
          not any(c.isdigit() and "." in connect for c in [connect])  # crude: https unless IP
    scheme = "https" if not any(connect.startswith(pfx) for pfx in ("127.", "10.", "192.168.", "172.")) else "http"
    netloc = connect
    final_target = target if not args.host_override else set_query(
        target, "__noop__", "") if False else target

    # rebuild request exactly
    req_lines = [f"{method} {target} {version}"] + [f"{k}: {v}" for k, v in headers]
    if not get_header(headers, "Content-Length") and body:
        req_lines.insert(1 + len([h for h in headers]), f"Content-Length: {len(body)}")
    wire = ("\r\n".join(req_lines) + "\r\n\r\n" + (body or ""))
    print("──────── REQUEST AS SENT ────────")
    print(wire)
    print("──────── RESPONSE ────────")

    if args.dry_run:
        print("(dry-run - nothing sent)")
        sys.exit(0)
    import http.client
    hostonly = connect.split(":")[0]
    port = int(connect.split(":")[1]) if ":" in connect else (443 if scheme == "https" else 80)
    if scheme == "https":
        conn = http.client.HTTPSConnection(hostonly, port, timeout=20,
            context=ssl._create_unverified_context() if args.insecure else None)
    else:
        conn = http.client.HTTPConnection(hostonly, port, timeout=20)
    conn.request(method, target, body=(body.encode() if body else None),
                 headers=dict(headers) if headers else {})
    resp = conn.getresponse()
    rbody = resp.read().decode(errors="replace")
    print(f"HTTP/1.1 {resp.status} {resp.reason}")
    for k, v in resp.getheaders(): print(f"{k}: {v}")
    print()
    print(rbody[:20000] + ("\n… (truncated display)" if len(rbody) > 20000 else ""))

if __name__ == "__main__":
    main()
