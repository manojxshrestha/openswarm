#!/usr/bin/env bash
# =============================================================================
# url-rank.sh — Advanced URL/endpoint risk scoring for hunt agents
#
# Based on: Burp Scanner audit prioritization (80/20 attack-surface/interest),
# OWASP Risk Rating (Likelihood × Impact), and bug bounty ROI methodology.
#
# Usage:
#   cat gf-xss.txt | bash url-rank.sh
#   bash url-rank.sh < gf-xss.txt
#   bash url-rank.sh file.txt
#   bash url-rank.sh --class sqli < gf-sqli.txt   # +gf-class match bonus
#   bash url-rank.sh --p1-only < gf-xss.txt        # only P1 (score >= 70)
#   bash url-rank.sh --limit 20 < gf-xss.txt       # top 20 only
#   bash url-rank.sh --json < gf-xss.txt           # JSON output
#
# Output format (default):
#   <score> <P1|P2|P3> <method> <url>
#   92 P1 POST /api/users/update?user_id=123
#
# Output format (--json):
#   [{"score":92,"priority":"P1","method":"POST","url":"..."}]
#
# Scoring model (0-100):
#   ATTACK SURFACE EXPOSURE (0-50): how much of the app this endpoint exposes
#     - Endpoint depth/category:        +0-25
#     - Parameter count & injectability: +0-15
#     - HTTP method (state-changing):   +0-10
#     - Content type (JSON/XML/API):    +0-10  (capped into 25 total with endpoint)
#
#   INTEREST LEVEL (0-50): likelihood of sensitive data / behavior change
#     - Auth/session indicators:        +0-15
#     - Data sensitivity (PII/fin/admin): +0-15
#     - Injection likelihood (param names): +0-15
#     - Reflection hints (search/etc):  +0-10
#     - gf-class match bonus (--class): +0-15
#
# Priority bands:
#   P1: score >= 70  (test first)
#   P2: score 45-69  (test if budget remains)
#   P3: score < 45   (skip unless nothing else)
# =============================================================================

set -euo pipefail

P1_ONLY=false
LIMIT=0
JSON_OUT=false
GF_CLASS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --p1-only) P1_ONLY=true; shift ;;
    --limit) LIMIT="$2"; shift 2 ;;
    --json) JSON_OUT=true; shift ;;
    --class) GF_CLASS="$2"; shift 2 ;;
    *) break ;;
  esac
done

# ── Attack Surface Exposure (0-50) ─────────────────────────────────────

# Endpoint depth & category: deeper / more specific = higher exposure
score_exposure_endpoint() {
  local path="$1"   # already lowercased by caller
  local score=0

  # Path depth (each level adds exposure)
  local depth
  depth=$(echo "$path" | tr -cd '/' | wc -c)
  [ "$depth" -gt 4 ] && depth=4
  score=$((score + depth * 2))

  # Endpoint categories by exposure
  case "$path" in
    */api/v[0-9]*/*|*/api/*|*/rest/*|*/graphql*|*/soap*|*/wsdl*) score=$((score + 15)) ;;
    */admin*|*/manage*|*/dashboard*|*/backend*|*/internal*|*/debug*) score=$((score + 15)) ;;
    */auth*|*/login*|*/oauth*|*/sso*|*/token*|*/session*) score=$((score + 13)) ;;
    */upload*|*/import*|*/export*|*/download*|*/file*|*/attachment*) score=$((score + 13)) ;;
    */user*|*/account*|*/profile*|*/member*|*/customer*) score=$((score + 12)) ;;
    */edit*|*/update*|*/delete*|*/create*|*/save*|*/remove*|*/add*) score=$((score + 12)) ;;
    */search*|*/query*|*/find*|*/lookup*|*/filter*|*/comment*|*/review*|*/feedback*|*/message*|*/post*) score=$((score + 10)) ;;
    */config*|*/settings*|*/preferences*|*/option*) score=$((score + 8)) ;;
    *.aspx|*.jsp|*.php|*.do|*.action|*.cfm|*.cgi) score=$((score + 8)) ;;
    */static*|*/assets*|*/public*|*/media*|*/images*|*/css*|*/js*|*/fonts*) score=$((score + 0)) ;;
    */favicon*|*/robots*|*/sitemap*|*/manifest*|*/health*|*/status*|*/logout*|*/signout*) score=$((score + 0)) ;;
    *) score=$((score + 5)) ;;
  esac

  [ "$score" -gt 25 ] && score=25
  echo "$score"
}

# Parameter count & injectability
score_exposure_params() {
  local params="$1"   # lowercased by caller
  local score=0

  [ -z "$params" ] && echo 0 && return

  local count
  count=$(echo "$params" | tr '&' '\n' | wc -l)

  if [ "$count" -ge 5 ]; then score=$((score + 8))
  elif [ "$count" -ge 3 ]; then score=$((score + 6))
  elif [ "$count" -ge 1 ]; then score=$((score + 3))
  fi

  # Param names that indicate injectability
  local injectable=0
  IFS='&' read -ra pairs <<< "$params"
  for pair in "${pairs[@]}"; do
    local name="${pair%%=*}"
    case "$name" in
      q|query|search|s|keyword|term|input|data|value|text|content|comment|message|name|email|url|redirect|next|return|callback|path|file|cmd|exec|template|include|page|id|user|user_id|uid|newsad)
        injectable=$((injectable + 1)) ;;
    esac
  done

  if [ "$injectable" -ge 3 ]; then score=$((score + 7))
  elif [ "$injectable" -ge 1 ]; then score=$((score + 5))
  fi

  [ "$score" -gt 15 ] && score=15
  echo "$score"
}

# HTTP method: state-changing = higher exposure
score_exposure_method() {
  local method="$1"
  case "$method" in
    POST|PUT|PATCH|DELETE) echo 10 ;;
    OPTIONS|HEAD) echo 0 ;;
    *) echo 5 ;;
  esac
}

# Content type hints: JSON/XML/API = structured attack surface
score_exposure_content() {
  local path="$1"   # lowercased
  local score=0
  echo "$path" | grep -qE '\.json|\.xml|\.graphql|\.asmx|\.wsdl|/json/|/xml/|/api/' && score=10
  echo "$path" | grep -qE '\.aspx|\.jsp|\.php|\.do|\.action|\.cfm' && score=$((score + 5))
  [ "$score" -gt 10 ] && score=10
  echo "$score"
}

# ── Interest Level (0-50) ──────────────────────────────────────────────

# Auth/session indicators: authenticated endpoints = more interesting
score_interest_auth() {
  local lowurl="$1"  # lowercased full url
  local params="$2"  # lowercased
  local score=0

  echo "$lowurl" | grep -qE 'session|token|auth|jwt|bearer|cookie|sid=|account|profile' && score=$((score + 8))
  echo "$params" | grep -qE 'session|token|auth|jwt|api_key|apikey|access_token|refresh_token|sid' && score=$((score + 7))
  # Admin/privileged paths are auth-relevant even without explicit token params
  echo "$lowurl" | grep -qE '/admin|/manage|/dashboard|/backend|/internal|/login|/account|/user/' && score=$((score + 5))

  [ "$score" -gt 15 ] && score=15
  echo "$score"
}

# Data sensitivity: PII, financial, admin = high interest
score_interest_data() {
  local path="$1"    # lowercased
  local params="$2"  # lowercased
  local score=0

  echo "$params" | grep -qE 'email|phone|name|address|ssn|password|pass|pwd|dob|birth|credit|card|cvv|bank|account|routing|salary|income|tax' && score=$((score + 8))
  echo "$path" | grep -qE 'payment|billing|invoice|checkout|order|purchase|subscribe|plan|price|admin|root|superuser|manage' && score=$((score + 7))

  IFS='&' read -ra pairs <<< "$params"
  for pair in "${pairs[@]}"; do
    local name="${pair%%=*}"
    case "$name" in
      password|pass|pwd|secret|key|token|ssn|credit|card|cvv|admin|role|privilege|permission|is_admin|debug)
        score=$((score + 3)) ;;
    esac
  done

  [ "$score" -gt 15 ] && score=15
  echo "$score"
}

# Injection likelihood: param names that suggest input is processed
score_interest_injection() {
  local params="$1"  # lowercased
  local score=0

  [ -z "$params" ] && echo 0 && return

  IFS='&' read -ra pairs <<< "$params"
  for pair in "${pairs[@]}"; do
    local name="${pair%%=*}"
    case "$name" in
      # SQLi indicators
      id|user_id|uid|item_id|order_id|product_id|cat|category|sort|order|by|where|filter)
        score=$((score + 3)) ;;
      # XSS/HTML indicators
      q|query|search|s|keyword|term|name|comment|message|text|content|desc|description|bio)
        score=$((score + 3)) ;;
      # Command injection / SSRF
      cmd|exec|command|run|system|shell|ping|host|ip|domain|url|uri|path|file|dir|folder|page|template|include|require|redirect|next|return|callback|webhook|fetch|proxy|target|dest|destination)
        score=$((score + 4)) ;;
      # SSTI
      template|tpl|view|layout|theme|format|render)
        score=$((score + 3)) ;;
    esac
  done

  [ "$score" -gt 15 ] && score=15
  echo "$score"
}

# Reflection hints: endpoints likely to reflect input back
score_interest_reflection() {
  local path="$1"   # lowercased
  local score=0

  echo "$path" | grep -qE 'search|query|find|lookup|comment|review|feedback|message|profile|display|show|view|preview|render' && score=10
  echo "$path" | grep -qE 'error|404|notfound|exception|debug|trace' && score=7

  [ "$score" -gt 10 ] && score=10
  echo "$score"
}

# gf-class match bonus: URL came from a class-specific gf file
score_class_bonus() {
  local class="$1"
  local path="$2"    # lowercased
  local params="$3"  # lowercased
  local combined="$path?$params"
  local score=0

  [ -z "$class" ] && echo 0 && return

  case "$class" in
    sqli)
      echo "$params" | grep -qE '(^|&)(id|user_id|cat|item|order|newsad|sort|search|q)=' && score=12
      echo "$path" | grep -qE 'detail|read|view|show|list|comments|news' && score=$((score + 3)) ;;
    xss)
      echo "$params" | grep -qE '(^|&)(q|s|search|keyword|name|comment|message|text|content|url|redirect|callback)=' && score=12
      echo "$path" | grep -qE 'search|comment|profile|error|preview|render' && score=$((score + 3)) ;;
    ssrf)
      echo "$params" | grep -qE '(^|&)(url|uri|link|redirect|next|return|callback|webhook|fetch|proxy|target|dest)=' && score=15 ;;
    cmdi|command-injection)
      echo "$params" | grep -qE '(^|&)(cmd|exec|command|run|ping|host|ip|domain|file|path|dir|page)=' && score=15 ;;
    lfi|rfi|traversal)
      echo "$params" | grep -qE '(^|&)(file|path|dir|folder|page|include|require|doc|template)=' && score=15 ;;
    idor)
      echo "$params" | grep -qE '(^|&)(id|uid|user_id|account|order|invoice|doc|file|ref)=' && score=12 ;;
    ssti|template)
      echo "$params" | grep -qE '(^|&)(template|tpl|view|layout|theme|format|render)=' && score=15 ;;
    crlf|crlfi)
      echo "$params" | grep -qE '(^|&)(url|redirect|next|return|callback|q)=' && score=12 ;;
    redirect|open-redirect)
      echo "$params" | grep -qE '(^|&)(url|redirect|next|return|callback|dest|destination|target)=' && score=15 ;;
    xxe|xxe-injection)
      echo "$params" | grep -qE '(^|&)(xml|data|input|file|doc|svg)=' && score=15 ;;
    sqli-blind|nosqli|graphql|jwt|cors|csp|debug|exposure|upload|webcache)
      score=10 ;;
    *) score=8 ;;
  esac

  [ "$score" -gt 15 ] && score=15
  echo "$score"
}

# ── Parse URL ──────────────────────────────────────────────────────────

parse_url() {
  local url="$1"
  local method="GET"
  local path=""
  local params=""

  if [[ "$url" =~ ^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[[:space:]]+(.*)$ ]]; then
    method="${BASH_REMATCH[1]}"
    url="${BASH_REMATCH[2]}"
  fi

  path="${url%%\?*}"
  if [[ "$url" == *\?* ]]; then
    params="${url#*\?}"
  fi

  echo "$method|$path|$params"
}

# ── Score a URL ────────────────────────────────────────────────────────

score_url() {
  local url="$1"
  local parsed method path params
  parsed=$(parse_url "$url")
  IFS='|' read -r method path params <<< "$parsed"

  # Lowercase copies for case-insensitive matching
  local lowpath lowparams lowurl
  lowpath=$(echo "$path" | tr '[:upper:]' '[:lower:]')
  lowparams=$(echo "$params" | tr '[:upper:]' '[:lower:]')
  lowurl=$(echo "$url" | tr '[:upper:]' '[:lower:]')

  # Attack Surface Exposure (0-50)
  local exposure=0
  exposure=$((exposure + $(score_exposure_endpoint "$lowpath")))
  exposure=$((exposure + $(score_exposure_params "$lowparams")))
  exposure=$((exposure + $(score_exposure_method "$method")))
  exposure=$((exposure + $(score_exposure_content "$lowpath")))
  [ "$exposure" -gt 50 ] && exposure=50

  # Interest Level (0-50)
  local interest=0
  interest=$((interest + $(score_interest_auth "$lowurl" "$lowparams")))
  interest=$((interest + $(score_interest_data "$lowpath" "$lowparams")))
  interest=$((interest + $(score_interest_injection "$lowparams")))
  interest=$((interest + $(score_interest_reflection "$lowpath")))
  interest=$((interest + $(score_class_bonus "$GF_CLASS" "$lowpath" "$lowparams")))
  [ "$interest" -gt 50 ] && interest=50

  # Total: exposure + interest (0-100)
  local total=$((exposure + interest))
  [ "$total" -gt 100 ] && total=100

  echo "$total|$exposure|$interest"
}

# ── Priority band ──────────────────────────────────────────────────────

priority_band() {
  local score="$1"
  if [ "$score" -ge 70 ]; then
    echo "P1"
  elif [ "$score" -ge 45 ]; then
    echo "P2"
  else
    echo "P3"
  fi
}

# ── Main ───────────────────────────────────────────────────────────────

URLS=()
if [ -n "${1:-}" ] && [ -f "${1:-}" ]; then
  mapfile -t URLS < "$1"
else
  mapfile -t URLS
fi

RESULTS=()
for url in "${URLS[@]}"; do
  [ -z "$url" ] && continue
  [[ "$url" =~ ^# ]] && continue

  score_data=$(score_url "$url")
  IFS='|' read -r total exposure interest <<< "$score_data"
  band=$(priority_band "$total")

  if $P1_ONLY && [ "$band" != "P1" ]; then
    continue
  fi

  parsed=$(parse_url "$url")
  IFS='|' read -r method path params <<< "$parsed"

  RESULTS+=("$total|$band|$method|$url|$exposure|$interest")
done

# Sort by score (descending)
IFS=$'\n' sorted=($(sort -t'|' -k1 -rn <<< "${RESULTS[*]:-}")); unset IFS

# Output
COUNT=0
JSON_ITEMS=()

for line in "${sorted[@]:-}"; do
  [ -z "$line" ] && continue
  IFS='|' read -r score band method url exposure interest <<< "$line"
  display_url=$(echo "$url" | sed 's/^\(GET\|POST\|PUT\|PATCH\|DELETE\|HEAD\|OPTIONS\)[[:space:]]\+//')

  if $JSON_OUT; then
    JSON_ITEMS+=("$(printf '{"score":%s,"priority":"%s","method":"%s","url":"%s","exposure":%s,"interest":%s}' \
      "$score" "$band" "$method" "$display_url" "$exposure" "$interest")")
  else
    printf '%s %s %s %s\n' "$score" "$band" "$method" "$display_url"
  fi

  COUNT=$((COUNT + 1))
  if [ "$LIMIT" -gt 0 ] && [ "$COUNT" -ge "$LIMIT" ]; then
    break
  fi
done

# JSON output
if $JSON_OUT && [ ${#JSON_ITEMS[@]} -gt 0 ]; then
  printf '['
  printf '%s,' "${JSON_ITEMS[@]}" | sed 's/,$//'
  printf ']\n'
fi

# Summary to stderr
P1=$(printf '%s\n' "${sorted[@]:-}" | grep -c '|P1|' || true)
P2=$(printf '%s\n' "${sorted[@]:-}" | grep -c '|P2|' || true)
P3=$(printf '%s\n' "${sorted[@]:-}" | grep -c '|P3|' || true)
echo "[rank] Total: ${#sorted[@]} | P1: $P1 | P2: $P2 | P3: $P3" >&2
