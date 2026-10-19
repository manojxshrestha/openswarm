#!/usr/bin/env bash
# auth-refresh.sh — refresh a captured engagement session via the app's same-origin
# refresh endpoint, verify it, and promote session.json + session.env.
#
# Why: captured sessions age out (observed target: access token ~1h after refresh,
# ~2h from login). Once stale, the app 307s to /session-refresh (or the signup
# page for anonymous), and tools silently receive ANONYMOUS content — wrong results,
# no error. This script makes recovery one command.
#
# Usage:
#   bash scripts/tools/auth-refresh.sh <domain>          # refresh + verify + promote
#   bash scripts/tools/auth-refresh.sh <domain> --check  # verify only (no rotation)
#
# Environment overrides:
#   REFRESH_PATH   default: /web/api/auth/refresh   (same-origin POST path)
#   VERIFY_URL     default: https://<domain>/settings/profile
#   VERIFY_MARKER  default: <title>Profile details  (grep -F against verify body)
#   TIMEOUT        default: 30 (curl seconds)
#   OPENSWARM_RECON_BASE  default: $HOME/openswarm/engagements/recon
#
# Exit codes: 0 = session fresh (or refreshed+verified); 1 = stale and refresh failed
#             (needs full recapture from a logged-in browser).
#
# Caution: refresh ROTATES refresh_token_web (old token invalidated). Only one
# consumer should refresh a session (this script OR the browser, not both).
set -u

DOMAIN="${1:?usage: auth-refresh.sh <domain> [--check]}"
MODE="${2:-refresh}"
AUTH_DIR="${OPENSWARM_RECON_BASE:-$HOME/openswarm/engagements/recon}/$DOMAIN/auth"
SESSION="$AUTH_DIR/session.json"
REFRESH_PATH="${REFRESH_PATH:-/web/api/auth/refresh}"
VERIFY_URL="${VERIFY_URL:-https://$DOMAIN/settings/profile}"
VERIFY_MARKER="${VERIFY_MARKER:-<title>Profile details}"
TIMEOUT="${TIMEOUT:-30}"

TMP="$(mktemp -d /tmp/openswarm-refresh.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

[ -f "$SESSION" ] || { echo "[!] missing $SESSION — capture a session in Phase 2b first"; exit 1; }
COOKIE=$(jq -r '[.cookies[] | "\(.name)=\(.value)"] | join("; ")' "$SESSION")
UA=$(jq -r '.headers["User-Agent"] // empty' "$SESSION")
[ -n "$UA" ] || UA="Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0"

verify_with() { # $1 = session json file to verify
  local m meta
  m=$(jq -r '[.cookies[] | "\(.name)=\(.value)"] | join("; ")' "$1")
  curl -sS --compressed --http2 --max-time "$TIMEOUT" -A "$UA" \
    -H "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" \
    -H "Accept-Language: en-US,en;q=0.9" \
    -b "$m" -o "$TMP/verify.html" -D "$TMP/verify.hdr" \
    -w "%{http_code} %{num_redirects} %{url_effective}" -L "$VERIFY_URL" > "$TMP/verify.meta" 2>/dev/null
  meta=$(cat "$TMP/verify.meta")
  echo "  verify: HTTP=$meta"
  if grep -qF "$VERIFY_MARKER" "$TMP/verify.html" && [ "$(printf '%s' "$meta" | cut -d' ' -f2)" = "0" ]; then
    return 0
  fi
  return 1
}

if [ "$MODE" = "--check" ]; then
  echo "[*] $DOMAIN: session check (no rotation)"
  if verify_with "$SESSION"; then echo "[+] session FRESH"; exit 0; fi
  echo "[!] session STALE — run without --check to refresh"
  exit 1
fi

echo "[*] $DOMAIN: POST https://$DOMAIN$REFRESH_PATH"
curl -sS --compressed --http2 --max-time "$TIMEOUT" -A "$UA" \
  -H "Accept: application/json, text/plain, */*" \
  -H "Content-Type: application/json" \
  -H "Origin: https://$DOMAIN" \
  -H "Referer: https://$DOMAIN/session-refresh" \
  -b "$COOKIE" -c "$TMP/jar" -o "$TMP/refresh.body" -D "$TMP/refresh.hdr" \
  --data '{}' -w "%{http_code}" "https://$DOMAIN$REFRESH_PATH" > "$TMP/refresh.code" 2>/dev/null
CODE=$(cat "$TMP/refresh.code")
echo "  refresh: HTTP=$CODE"
if [ "$CODE" != "200" ]; then
  echo "[!] refresh failed (HTTP $CODE) — refresh token may be dead; recapture session from a logged-in browser"
  exit 1
fi

python3 - "$SESSION" "$TMP/jar" "$TMP/merged.json" <<'PY'
import base64, json, sys, time
sess_path, jar_path, out_path = sys.argv[1:4]
rows = []
for line in open(jar_path):
    l = line.rstrip("\n")
    if not l.strip():
        continue
    if l.startswith("#HttpOnly_"):
        l = l[len("#HttpOnly_"):]
    elif l.startswith("#"):
        continue
    p = l.split("\t")
    if len(p) >= 7:
        rows.append((p[5], p[6]))
sess = json.load(open(sess_path))
by_name = {c["name"]: c for c in sess["cookies"]}
for name, val in rows:
    by_name[name] = {"name": name, "value": val}
merged = {
    "domain": sess.get("domain", ""),
    "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "cookies": list(by_name.values()),
    "headers": sess["headers"],
}
json.dump(merged, open(out_path, "w"), indent=2)
now = int(time.time())
for n, c in by_name.items():
    v = c.get("value", "")
    if n.endswith("token_web") and isinstance(v, str) and v.count(".") == 2:
        try:
            pad = "=" * (-len(v.split(".")[1]) % 4)
            d = json.loads(base64.urlsafe_b64decode(v.split(".")[1] + pad))
            if d.get("exp"):
                print(f"  {n}: remaining={d['exp'] - now}s purpose={d.get('purpose')}")
        except Exception:
            pass
print(f"  cookies: {len(merged['cookies'])} (jar overrides: {len(rows)})")
PY

if ! verify_with "$TMP/merged.json"; then
  echo "[!] refresh 200 but verify FAILED — not promoting (stale leftovers or wrong account); check $TMP/verify.hdr"
  exit 1
fi

cp "$TMP/merged.json" "$SESSION"
python3 - "$SESSION" "$AUTH_DIR/session.env" <<'PY'
import json, shlex, sys
d = json.load(open(sys.argv[1]))
cs = "; ".join(f"{c['name']}={c['value']}" for c in d["cookies"])
env = (
    f"# Refreshed via auth-refresh.sh | {d['captured_at']}\n"
    f"BBHUNT_COOKIE={shlex.quote(cs)}\n"
    f"BBHUNT_AUTH_HEADERS={shlex.quote('Cookie: ' + cs)}\n"
)
open(sys.argv[2], "w").write(env)
PY
chmod 600 "$SESSION" "$AUTH_DIR/session.env"
echo "[+] PROMOTED — session.json + session.env refreshed and verified"
