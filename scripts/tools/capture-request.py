#!/usr/bin/env python3
# ════════════════════════════════════════════════════════════════════
# capture-request.py — self-capture raw HTTP requests from the LIVE CDP
# browser session. No manual paste, no cookie export (fraud-system safe).
#
# Usage:
#   capture-request.py --match "/resource/" --action reload \
#       --out captured.txt [--host-header auto] [--timeout 20]
#
#   --match SUBSTR      first request whose URL contains this wins
#   --action reload|navigate:<URL>|eval:<JS>|none
#                       how traffic is generated (default none=passive listen)
#   --replay            after capture, re-execute the SAME request from INSIDE
#                       the page context (fetch) so cookies+fingerprint stay
#                       authentic, print response
#   --set q.<param>=VAL / body.json.<dotted.path>=VAL
#                       injections applied at capture AND replay
# ════════════════════════════════════════════════════════════════════
import argparse, json, sys, time, urllib.parse
from urllib.parse import urlsplit

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--match", required=True)
    ap.add_argument("--action", default="none")
    ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=int, default=25)
    ap.add_argument("--port", type=int, default=9222)
    ap.add_argument("--replay", action="store_true")
    ap.add_argument("--set", dest="sets", action="append", default=[])
    args = ap.parse_args()

    from playwright.sync_api import sync_playwright

    def parse_sets():
        q, bj = [], []
        for s in args.sets:
            t, _, v = s.partition("=")
            if t.startswith("q."): q.append((t[2:], v))
            elif t.startswith("body.json."): bj.append((t[len("body.json."):].split("."), v))
        return q, bj

    def set_q(url, param, val):
        sp = urlsplit(url)
        qs = [(k, v) for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if k != param]
        qs.append((param, val))
        return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path,
                                        urllib.parse.urlencode(qs), sp.fragment))

    def set_json(obj, path, val):
        cur = obj
        for p in path[:-1]:
            key = int(p) if isinstance(cur, list) else p
            cur = cur[key]
        last = path[-1]
        if isinstance(cur, list): cur[int(last)] = val
        else: cur[last] = val

    q_inj, bj_inj = parse_sets()

    with sync_playwright() as p:
        b = p.chromium.connect_over_cdp(f"http://127.0.0.1:{args.port}")
        ctx = b.contexts[0]
        pages = [pg for ctx_ in b.contexts for pg in ctx_.pages]
        if not pages:
            print("NO PAGES OPEN IN CDP BROWSER"); sys.exit(2)

        captured = {"req": None}

        def on_request(req):
            if captured["req"] is None and args.match in req.url:
                try:
                    hdrs = req.all_headers()
                except Exception:
                    hdrs = req.headers
                captured["req"] = {
                    "url": req.url, "method": req.method,
                    "headers": hdrs, "post": req.post_data,
                }

        for ctx_ in b.contexts:
            ctx_.on("request", on_request)

        # ── generate traffic ─────────────────────────────────────────
        act = args.action
        if act.startswith("navigate:"):
            pages[0].goto(act.split(":", 1)[1], wait_until="domcontentloaded", timeout=30000)
        elif act == "reload":
            frag = args.match.split("?")[0]
            frag_parts = [p for p in frag.split("/") if p]
            probe = frag_parts[-1][:30] if frag_parts else ""
            target_pg = next((pg for pg in pages if probe and probe in pg.url), None)
            (target_pg or pages[0]).reload(wait_until="domcontentloaded", timeout=30000)
        elif act.startswith("eval:"):
            js = act.split(":", 1)[1]
            if not q_inj and not bj_inj:
                pages[0].evaluate(js)
            else:
                # inject directly into the eval'd fetch: rewrite URL/body here
                pass
        # passive otherwise

        deadline = time.time() + args.timeout
        while time.time() < deadline and captured["req"] is None:
            pages[0].wait_for_timeout(250)

        if captured["req"] is None:
            print(f"CAPTURE TIMEOUT: no request matched '{args.match}' within {args.timeout}s")
            sys.exit(3)

        r = captured["req"]
        sp = urlsplit(r["url"])
        host_hdr = r["headers"].get("host") or sp.netloc
        lines = [f"{r['method']} {sp.path + (('?' + sp.query) if sp.query else '')} HTTP/1.1",
                 f"Host: {host_hdr}"]
        for k, v in sorted(r["headers"].items()):
            if k.lower() in ("host",): continue
            lines.append(f"{k}: {v}")
        raw_req = "\r\n".join(lines) + "\r\n\r\n" + (r["post"] or "")

        text = raw_req.replace("\r\n", "\n")
        if args.out:
            open(args.out, "w", encoding="utf-8").write(text)
            print(f"[+] captured → {args.out}")
        else:
            print(text)

        # ── optional in-browser replay (fingerprint-safe) ────────────
        if args.replay:
            pg = pages[0]
            url = r["url"]
            body = r["post"]
            for p_, v in q_inj:
                url = set_q(url, p_, v)
            BAD_HDR = ("host", "content-length", "accept-encoding",
                       "cookie", ":authority", ":method", ":path", ":scheme")
            hdrs = {k: v for k, v in r["headers"].items()
                    if k.lower() not in BAD_HDR and not k.startswith(":")}
            if bj_inj and body:
                ctype = r["headers"].get("content-type", "")
                try:
                    if "urlencoded" in ctype:
                        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
                        newp = []
                        for k, v in pairs:
                            dec = json.loads(urllib.parse.unquote_plus(v)) \
                                  if "=" in v and v[:1] in "%{\"[" else None
                            if isinstance(dec, dict):
                                for path, val in bj_inj:
                                    set_json(dec, path, val)
                                newp.append((k, urllib.parse.quote_plus(
                                    json.dumps(dec, separators=(",", ":")))))
                            else:
                                newp.append((k, v))
                        body = "&".join(f"{k}={v}" for k, v in newp)
                    elif body.strip().startswith(("{", "[")):
                        dec = json.loads(body)
                        for path, val in bj_inj:
                            set_json(dec, path, val)
                        body = json.dumps(dec, separators=(",", ":"))
                except Exception as ex:
                    print(f"[!] body injection skipped: {ex}")
            result = pg.evaluate("""async ([url, method, hdrs, body]) => {
                  const r = await fetch(url, {method, headers: hdrs,
                      credentials: 'include',
                      body: (method === 'GET' || method === 'HEAD') ? undefined : body});
                  const t = await r.text();
                  return {status: r.status, body: t};
              }""", [url, r["method"], hdrs, body])
            print("──────── IN-BROWSER REPLAY RESPONSE ────────")
            print(f"HTTP {result['status']}")
            print(result["body"][:8000])

if __name__ == "__main__":
    main()
