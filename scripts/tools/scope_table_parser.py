"""
Parse arbitrary scope tables from bug bounty programs into structured scope entries.

Handles:
- Any column layout (dynamic header detection)
- Multi-line entries (descriptions under asset names)
- Mixed asset types: domain, wildcard (*. / *-), Android, iOS, API, URL, third_party
- Eligibility mapping from severity/bounty columns
- Notes/restrictions from description blocks
"""

import json
import re
import sys
from urllib.parse import urlparse


# ── Asset type detection ──────────────────────────────────────────────────────

ANDROID_PACKAGE_RE = re.compile(
    r'^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'
)
IOS_ID_RE = re.compile(r'^\d{6,}$')
WILDCARD_DOT_RE = re.compile(r'^\*\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
WILDCARD_PREFIX_RE = re.compile(r'^\*-[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
DOMAIN_RE = re.compile(
    r'^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)
URL_RE = re.compile(r'^https?://', re.IGNORECASE)


KNOWN_TLDS = {
    'com', 'org', 'net', 'io', 'gov', 'edu', 'mil', 'co', 'uk', 'us', 'ca',
    'au', 'de', 'fr', 'jp', 'cn', 'in', 'ru', 'br', 'nl', 'it', 'es', 'ch',
    'se', 'no', 'dk', 'fi', 'pl', 'be', 'at', 'ie', 'nz', 'sg', 'hk', 'kr',
    'tw', 'za', 'mx', 'ar', 'cl', 'co', 'id', 'my', 'ph', 'th', 'vn', 'eg',
    'ng', 'ke', 'ma', 'tz', 'ug',
}

# TLD allowlist for domains recovered from ARBITRARY text (tag rows,
# concatenated framework names such as "BootstrapMoment.jsAngular" — the
# naive structural regex accepts "jsAngular" because it is 2+ letters).
# URLs and explicit asset columns are unaffected by this list; it only
# guards the structural fallbacks. Missing an exotic TLD costs a rare
# fallback drop (fail-closed) instead of minting a fake asset.
_CC_TLDS = ("ac ad ae af ag ai al am ao as aw ax az ba bb bd bf bg bh bi bj bm "
            "bn bo bs bt bw by bz cc cd cf cg ci ck cm cr cu cv cw cx cy cz dj "
            "dm do dz ec ee er et eu fj fk fm fo ga gd ge gf gg gh gi gl gm gn "
            "gp gq gr gs gt gu gw gy hm hn hr ht hu il im iq ir is je jm jo kg "
            "kh ki km kn kw ky kz la lb lc li lk lr ls lt lu lv ly mc md me mg "
            "mh mk ml mm mn mo mp mq mr ms mt mu mv mw mz na nc ne nf ni np nr "
            "nu om pa pe pf pg pk pm pn pr ps pt pw py qa re ro rs rw sa sb sc "
            "sd sh si sk sl sm sn so sr ss st sv sx sy sz tc td tf tg tj tk tl "
            "tm tn to tr tt tv ua uy uz va vc ve vg vi vu wf ws ye yt zm zw")
_GTLDS = ("app apps dev tech xyz info biz mobi name pro site online store shop "
          "blog live link email group world life today space website fun icu "
          "top vip cloud media news one page digital agency solutions services "
          "systems network software studio design codes tools works zone city "
          "team chat social")
TLD_HINTS = frozenset(list(KNOWN_TLDS) + _CC_TLDS.split() + _GTLDS.split())


def plausible_tld(token: str) -> bool:
    """TLD sanity check for domains recovered from non-URL text."""
    tld = token.rsplit('.', 1)[-1].split('/', 1)[0].strip().lower()
    return tld in TLD_HINTS

# Row-label prefixes seen in pasted briefs ("Name/Location: foo.com | URL: ...").
# Stripped before asset extraction so the asset token is at string start.
LABEL_PREFIXES = [
    'name/location:', 'name / location:', 'name:', 'location:', 'asset:',
    'target:', 'hostname:', 'host:', 'domain:', 'scope:', 'site:', 'endpoint:',
]

# Line prefixes that mark METADATA, never an asset (checked AFTER label-strip
# fails to yield an asset token).
METADATA_KEYS = {
    'focus', 'focus areas', 'note', 'notes', 'tags', 'description',
    'instructions', 'constraint', 'constraints', 'rewards', 'reward',
    'out of scope', 'example', 'examples', 'caution', 'important',
}

# Exact row-label cells that are table headers, never assets. Without this a
# stray/second "Name / Location" header row gets swallowed as a bogus entry.
HEADER_LABEL_CELLS = {
    'name / location', 'name/location', 'name', 'location', 'asset',
    'asset name', 'target', 'application', 'domain', 'hostname', 'url',
    'type', 'scope', 'details', 'notes', 'tags',
}

GROUP_PREFIX_RE = re.compile(r'^(group|target group|category)\s*[:\-]\s*', re.IGNORECASE)
REWARD_TIER_RE = re.compile(r'\(([^()]*P[1-5][^()]*)\)')


def strip_label_prefix(token: str) -> str:
    """Remove a leading row label like 'Name/Location:' from a cell value."""
    low = token.strip().lower()
    for pref in LABEL_PREFIXES:
        if low.startswith(pref):
            return token.strip()[len(pref):].strip()
    return token.strip()


def sentence_like(token: str) -> bool:
    """Heuristic: prose paragraph vs. short asset label."""
    if len(token) > 120:
        return True
    words = token.split()
    if len(words) > 12:
        return True
    if re.search(r'[.;]\s+[a-z]', token):  # multiple sentences
        return True
    return False


def detect_domain_type(raw: str, type_hint: str = "", notes: str = "") -> str:
    """Detect the domain_type for a scope entry.

    Args:
        raw: The asset name string (domain, package name, app store ID, etc.)
        type_hint: Optional hint from a "Type" column in the table
        notes: Additional context (e.g., "Android: Play Store")

    Returns:
        One of: app, api, android_app, ios_app, wildcard_domain, third_party, url
    """
    raw = raw.strip()
    type_hint = type_hint.strip().lower()
    notes = notes.strip().lower()

    # Explicit type hints (from Type column)
    if type_hint in ('api',):
        return 'api'
    if type_hint in ('url',):
        return 'url'
    if 'android' in type_hint or 'apk' in type_hint:
        return 'android_app'
    if 'ios' in type_hint or 'ipa' in type_hint:
        return 'ios_app'
    if type_hint == 'wildcard':
        return 'wildcard_domain'

    # Notes-based hints
    if 'android' in notes and 'app' in notes:
        return 'android_app'
    if 'ios' in notes and 'app' in notes:
        return 'ios_app'

    # URL detection
    if URL_RE.match(raw):
        return 'url'

    # Wildcard detection
    if raw.startswith('*.') or raw.startswith('*-'):
        return 'wildcard_domain'

    # Check for known domain patterns first
    is_domain = bool(DOMAIN_RE.match(raw))
    is_android = bool(ANDROID_PACKAGE_RE.match(raw))
    is_ios_id = bool(IOS_ID_RE.match(raw))

    # Entry contains a path after domain → likely API endpoint
    if '/' in raw and DOMAIN_RE.match(raw.split('/')[0]):
        return 'api'

    if is_domain and is_android:
        # Ambiguous — could be "com.example.app" (Android) or "sub.example.com" (domain)
        last_segment = raw.rsplit('.', 1)[-1]
        is_known_tld = last_segment in KNOWN_TLDS
        if is_known_tld and raw.split('.')[0] not in ('com', 'org', 'io', 'net', 'co', 'app'):
            # "www.example.com" → domain
            return 'app'
        elif not is_known_tld or raw.split('.')[0] in ('com', 'org', 'io', 'net', 'co', 'app'):
            # "com.example.app" where "app" is not a known TLD → android
            return 'android_app'
        # Default to app
        return 'app'

    if is_domain:
        return 'app'

    # Android package name detection
    if is_android:
        return 'android_app'

    # iOS App Store ID detection
    if is_ios_id:
        return 'ios_app'

    # Parenthetical platform hints from named assets: "Canva (iOS)",
    # "Canva (Android)"
    low_raw = raw.lower()
    if re.search(r'\(ios\)|\(ipad\)|\(iphone\)', low_raw):
        return 'ios_app'
    if re.search(r'\(android\)', low_raw):
        return 'android_app'

    # Fallback
    return 'app'


def detect_wildcard_suffix(pattern: str) -> str:
    """Extract the matching suffix from a wildcard pattern.

    Returns the suffix that a hostname must end with.
    E.g., "*-eu.example.com" → "-eu.example.com"
           "*.example.com" → ".example.com"
    """
    if pattern.startswith('*-'):
        return pattern[1:]  # "-eu.example.com"
    elif pattern.startswith('*.'):
        return pattern[1:]  # ".example.com"
    return pattern


# ── Eligibility mapping from severity column ──────────────────────────────────

SEVERITY_ELIGIBILITY = {
    'critical': 'critical',
    'high': 'high',
    'medium': 'medium',
    'low': 'low',
    'none': 'ineligible',
    'ineligible': 'ineligible',
}


def map_eligibility(severity_str: str) -> str:
    """Map a severity/eligibility value to a structured eligibility level."""
    val = severity_str.strip().lower()
    return SEVERITY_ELIGIBILITY.get(val, 'eligible')


# ── Column detection ──────────────────────────────────────────────────────────

# Known column headers (variations)
ASSET_COL_NAMES = {'asset name', 'asset', 'name', 'domain', 'subdomain', 'host',
                   'application', 'target', 'endpoint', 'url'}
TYPE_COL_NAMES = {'type', 'asset type', 'kind', 'category'}
COVERAGE_COL_NAMES = {'coverage', 'coverage type', 'scope'}
SEVERITY_COL_NAMES = {'max. severity', 'max severity', 'severity', 'maximum severity',
                      'criticality', 'priority', 'severity level', 'severity max'}
BOUNTY_COL_NAMES = {'bounty', 'reward', 'bounty range', 'avg. bounty', 'payout', 'min bounty', 'max bounty'}
ELIGIBILITY_COL_NAMES = {'eligible', 'bounty eligible', 'eligibility', 'bounty'}
NOTES_COL_NAMES = {'notes', 'description', 'details', 'info', 'additional info',
                   'instructions', 'policy', 'tags', 'tag', 'known issues',
                   'known issue'}


def detect_columns(header_tokens: list[str]) -> dict:
    """Detect which column index corresponds to which role.

    Returns dict like: {asset: 0, type: 1, severity: 3, eligibility: 4}
    """
    cols = {}
    for i, tok in enumerate(header_tokens):
        t = tok.lower().strip()
        if not cols.get('asset') and any(n in t for n in ASSET_COL_NAMES):
            cols['asset'] = i
        elif not cols.get('type') and any(n in t for n in TYPE_COL_NAMES):
            cols['type'] = i
        elif not cols.get('coverage') and any(n in t for n in COVERAGE_COL_NAMES):
            cols['coverage'] = i
        elif not cols.get('severity') and any(n in t for n in SEVERITY_COL_NAMES):
            cols['severity'] = i
        elif not cols.get('bounty') and any(n in t for n in BOUNTY_COL_NAMES):
            cols['bounty'] = i
        elif not cols.get('eligible') and any(n in t for n in ELIGIBILITY_COL_NAMES):
            cols['eligible'] = i
        elif not cols.get('notes') and any(n in t for n in NOTES_COL_NAMES):
            cols['notes'] = i
    return cols


# ── Table splitting ───────────────────────────────────────────────────────────

def looks_like_asset(token: str) -> bool:
    """Check if a token looks like a new scope entry (domain, URL, package name, etc.)."""
    token = token.strip()
    if not token:
        return False
    # Named asset with parenthesized URL: "www.foo.com (https://www.foo.com)"
    # — Bugcrowd briefs render "Name (URL)" pairs in a single cell.
    if re.match(r'^[^(]+?\((https?://[^)\s]+)\)\s*$', token):
        return True
    # URL
    if URL_RE.match(token):
        return True
    # Wildcard
    if token.startswith('*.') or token.startswith('*-'):
        return True
    # Domain — structural shape AND a plausible TLD. Structural-only
    # matching minted garbage from tag text ("BootstrapMoment.jsAngular").
    if DOMAIN_RE.match(token) and plausible_tld(token):
        return True
    # Domain with path (API endpoint)
    if '/' in token:
        domain_part = token.split('/')[0]
        if DOMAIN_RE.match(domain_part) and plausible_tld(domain_part):
            return True
    # Android package (com.example.app)
    if ANDROID_PACKAGE_RE.match(token) and token.count('.') >= 2:
        return True
    # iOS app store ID
    if IOS_ID_RE.match(token):
        return True
    return False


def split_rows(text: str) -> list[list[str]]:
    """Split pasted table text into rows of token lists.

    Handles tab-separated and space-aligned columns.
    Returns raw rows — multi-line entries are NOT merged here.
    """
    lines = text.strip().split('\n')

    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if '\t' in line:
            parts = line.split('\t')
        elif re.search(r'  {3,}', line):
            parts = [p.strip() for p in re.split(r'  {3,}', line) if p.strip()]
        else:
            parts = [line]
        rows.append(parts)

    return rows


def merge_multi_line_entries(rows):
    """Merge continuation lines into their parent entry.
    
    A row is a continuation if it has FEWER columns than the dominant
    column count. Rows matching the dominant column count are independent
    entries even if their first column doesn't match a known asset pattern.
    """
    if not rows:
        return []
    
    # Find dominant column count
    col_counts = {}
    for row in rows:
        cc = len([c for c in row if c.strip()])
        col_counts[cc] = col_counts.get(cc, 0) + 1
    
    dominant_cc = max(col_counts, key=col_counts.get) if col_counts else 1
    
    merged = []
    for row in rows:
        first = row[0].strip() if row else ''
        n_cols = len([c for c in row if c.strip()])
        
        if not merged:
            merged.append(row)
            continue
        
        # An asset-shaped token ALWAYS starts a new entry — even in a short
        # row. (Continuation check used to run first, welding single-cell
        # assets like "*.y.org" onto the previous row.)
        if looks_like_asset(first):
            merged.append(row)
        elif n_cols < dominant_cc:
            # Continuation — append to last entry's first column
            prev = merged[-1]
            prev[0] = prev[0] + ' ‖ ' + first if prev else first
        elif n_cols >= dominant_cc:
            merged.append(row)
        else:
            # Continuation — merge into previous
            prev = merged[-1]
            prev[0] = prev[0] + ' ‖ ' + first
    
    return merged

def parse_bounty_range(val: str) -> tuple[float | None, float | None]:
    """Parse a bounty range like '$100 – $250' or '$300'."""
    val = val.strip()
    if not val or val == 'n/a':
        return None, None
    nums = re.findall(r'\$?([\d,]+)', val.replace(',', ''))
    amounts = [float(n) for n in nums]
    if len(amounts) >= 2:
        return amounts[0], amounts[1]
    elif len(amounts) == 1:
        return amounts[0], amounts[0]
    return None, None


def extract_app_id(raw: str, domain_type: str) -> str:
    """Extract the app store ID for mobile apps."""
    if domain_type == 'ios_app' and IOS_ID_RE.match(raw):
        return raw
    if domain_type == 'android_app' and ANDROID_PACKAGE_RE.match(raw):
        return raw
    return ''


def normalize_domain(raw: str) -> str:
    """Normalize an asset name to a clean domain/identifier."""
    raw = raw.strip().rstrip('/')
    # Remove URL scheme if present
    if URL_RE.match(raw):
        parsed = urlparse(raw)
        hostname = parsed.hostname or ''
        path = parsed.path or ''
        if path and path != '/':
            return hostname + path.rstrip('/')
        return hostname
    return raw


def extract_asset_name(raw: str) -> tuple[str, str]:
    """Separate a clean asset name from trailing description text.

    Uses ' ‖ ' separator set by merge_multi_line_entries().
    Falls back to regex-based extraction if no separator found.

    Returns: (asset_name, description)
    """
    raw = raw.strip()
    if not raw:
        return '', ''

    # Check for structured separator from merge
    if ' ‖ ' in raw:
        parts = raw.split(' ‖ ', 1)
        return parts[0].strip(), parts[1].strip()

    # Named asset with parenthesized URL: "Label (https://host/path)".
    # App-store URLs carry the identifier (App Store /idNNN..., Play ?id=pkg).
    paren_match = re.match(r'^([^(]+?)\s*\((https?://[^)\s]+)\)\s*$', raw)
    if paren_match:
        label = paren_match.group(1).strip()
        purl = paren_match.group(2)
        ios_m = re.search(r'/id(\d{6,})(?:[/?#]|$)', purl)
        if 'apps.apple.com' in purl and ios_m:
            return ios_m.group(1), label
        if 'play.google.com' in purl:
            play_m = re.search(
                r'[?&]id=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)', purl)
            if play_m:
                return play_m.group(1), label
        host = (urlparse(purl).hostname or '').lower()
        if host:
            desc = '' if label.lower() == host else label
            return host, desc

    # Try to extract URL at start
    url_match = re.match(r'(https?://\S+)', raw)
    if url_match:
        url = url_match.group(1)
        rest = raw[url_match.end():].strip()
        # App-store URLs: the store identifier IS the asset.
        ios_m = re.search(r'/id(\d{6,})(?:[/?#]|$)', url)
        if 'apps.apple.com' in url and ios_m:
            return ios_m.group(1), rest
        if 'play.google.com' in url:
            play_m = re.search(
                r'[?&]id=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)', url)
            if play_m:
                return play_m.group(1), rest
        return normalize_domain(url), rest

    # Try to extract wildcard at start
    wildcard_match = re.match(r'(\*[.-][a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', raw)
    if wildcard_match:
        domain = wildcard_match.group(1)
        rest = raw[wildcard_match.end():].strip()
        return domain, rest

    # Try to extract domain at start
    domain_match = re.match(
        r'([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}(/[^\s]*)?)',
        raw
    )
    if domain_match:
        domain = domain_match.group(1)
        if plausible_tld(domain.split('/', 1)[0]):
            rest = raw[domain_match.end():].strip()
            return domain, rest
        # Implausible TLD (concatenated tag text like "BootstrapMoment.jsAngular"
        # yields TLD "jsAngular") — fall through; the caller fail-closes on ''.
        # NOTE: bare 2-segment package names ("fr.example") are also not
        # recovered here; in real briefs they arrive via their store URL.

    # Try to extract Android package at start
    pkg_match = re.match(r'([a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,})', raw)
    if pkg_match:
        pkg = pkg_match.group(1)
        rest = raw[pkg_match.end():].strip()
        return pkg, rest

    # Try to extract iOS numeric ID at start
    id_match = re.match(r'(\d{6,})', raw)
    if id_match:
        return id_match.group(1), raw[id_match.end():].strip()

    # Fallback: search for Android package or iOS ID ANYWHERE in the string
    # Handles "Name: App - com.example.app" or "iOS App 1234567"
    pkg_search = re.search(r'([a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,})', raw)
    if pkg_search:
        pkg = pkg_search.group(1)
        rest = (raw[:pkg_search.start()] + raw[pkg_search.end():]).strip()
        return pkg, rest
    id_search = re.search(r'(\d{6,})', raw)
    if id_search:
        # Avoid matching years, timestamps, etc. - require context or isolation
        # Heuristic: if the 6+ digit number is preceded by non-digit or is isolated
        prefix = raw[:id_search.start()]
        if not prefix or not prefix[-1].isdigit():
            return id_search.group(1), (raw[:id_search.start()] + raw[id_search.end():]).strip()

    # FAIL CLOSED: unrecognized text is NOT an asset. Callers decide whether
    # it is metadata or garbage — it must never become a scope entry.
    return '', raw


# ── Main parser ───────────────────────────────────────────────────────────────

def _normalize_table_text(text: str) -> str:
    """Normalize common scope-brief formats into tab-separated rows.

    Handles: pipe-delimited, bullet lists, key-value blocks,
    markdown table separators, group headers.
    """
    lines = text.strip().split("\n")
    out = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if re.match(r"^[|\s\-=]+$", stripped) and "|" in stripped:
            continue
        if "|" in stripped:
            # Preserve EMPTY cells: dropping them shifted columns left and
            # mangled notes/merge alignment for sparse tables.
            parts = [p.strip() for p in stripped.strip("|").split("|")]
            out.append("\t".join(parts))
            continue
        if stripped.startswith(("- ", "* ")):
            out.append(stripped.lstrip("- * ").strip())
            continue
        if stripped.startswith("#"):
            cleaned = stripped.lstrip("# ").strip()
            if cleaned and not cleaned.startswith("--"):
                out.append("GROUP: " + cleaned)
            continue
        out.append(stripped)
    return "\n".join(out)


def parse_scope_table(text: str) -> list[dict]:
    """Parse a pasted scope table into structured scope entries.

    Args:
        text: The full pasted text (e.g., from HackerOne scope page)

    Returns:
        List of dicts with keys: domain, domain_type, eligibility, notes, app_id
    """
    normalized_text = _normalize_table_text(text)
    rows = split_rows(normalized_text)
    if not rows:
        return []

    # Detect header row
    # A row is the header if it contains an asset-column keyword (e.g.
    # "Name", "Asset", "Target") in the first few rows. Bugcrowd-style tables
    # often have ONLY that column plus tags/notes — requiring 2+ keyword
    # matches missed them entirely and parsed the header as data.
    header_idx = None
    for i, row in enumerate(rows):
        joined = ' '.join(row).lower()
        has_asset_col = any(n in joined for n in ASSET_COL_NAMES)
        # Require a SECOND distinct column keyword (type/severity/bounty/
        # eligibility/notes) — otherwise a data row like
        # "Name/Location: foo.com | URL: ... | Tags: ..." reads as a header
        # and its asset is silently swallowed.
        other_cols = sum(1 for n in (SEVERITY_COL_NAMES | TYPE_COL_NAMES
                                     | BOUNTY_COL_NAMES | ELIGIBILITY_COL_NAMES
                                     | NOTES_COL_NAMES) if n in joined)
        # A real header row lists column LABELS only — it never contains an
        # asset token ANYWHERE in the row (unanchored search: the token may
        # sit behind a label like "URL: https://foo.com"). Labeled DATA rows
        # like "Name/Location: foo.com | URL: ... | Tags: ..." hit both
        # keyword sets, so this is the decisive discriminator.
        def _row_has_asset_token(cells) -> bool:
            for c in cells:
                s = str(c or '')
                if not s.strip():
                    continue
                if URL_RE.search(s):
                    return True
                if re.search(r'\*[.\-][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', s):
                    return True
                if re.search(r'(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\s*\|', s):
                    return True
                m = re.match(r'^\s*(?:[\w/ ()]+:\s*)?((?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|gov|edu|co|uk|au|de|cn|tech|apps|app|dev|me|tv|fm|gg|so|to|ai))\b', s, re.IGNORECASE)
                if m:
                    return True
            return False

        if has_asset_col and other_cols >= 1 and not _row_has_asset_token(row) and i <= 3:
            header_idx = i
            break

    if header_idx is None:
        # No header found — assume first row is data
        # Try to auto-detect columns from data patterns
        col_count = max(len(r) for r in rows)
        header_tokens = [f"col_{i}" for i in range(col_count)]
        data_start = 0
        cols = {}
    else:
        header_tokens = rows[header_idx]
        data_start = header_idx + 1
        cols = detect_columns(header_tokens)

    data_rows = rows[data_start:]
    data_rows = merge_multi_line_entries(data_rows)

    # ── PASS 1: segment rows into ordered groups, collecting per-group ────
    # metadata (Focus/NOTE lines may precede OR follow a group's assets).
    ignored_lines = 0
    pending_metadata: list[str] = []      # seen before any GROUP header
    groups: list[dict] = []               # [{'name','tier','meta','asset_rows'}]
    cur = None

    def _current_group() -> dict:
        return cur if cur is not None else None

    def _target_meta_list() -> tuple[list[str], object]:
        """Metadata goes to current group if one is open, else the prelude."""
        if cur is not None:
            return cur['meta'], None
        return pending_metadata, None

    for row in data_rows:
        if not row:
            continue
        raw_cell0 = str(row[0]).strip() if row[0] else ''
        if not raw_cell0:
            continue
        low_raw = raw_cell0.lower()
        if any(kw in low_raw for kw in (
                'rewards summary', 'total', 'subtotal', 'page',
                'showing', 'last updated')):
            continue

        group_m = GROUP_PREFIX_RE.match(raw_cell0)
        if group_m:
            gname = raw_cell0[group_m.end():].strip()
            tier_m = REWARD_TIER_RE.search(gname)
            gtier = ''
            if tier_m:
                gtier = tier_m.group(1)
                gname = (gname[:tier_m.start()] + gname[tier_m.end():]).replace('()', '').strip()
            cur = {'name': gname, 'tier': gtier, 'meta': [], 'asset_rows': []}
            groups.append(cur)
            pending_metadata = []
            continue

        cell0 = strip_label_prefix(raw_cell0)
        had_label = cell0 != raw_cell0.strip()

        low0 = cell0.lower()
        if any(kw in low0 for kw in ('out of scope', 'scope exclusions')):
            continue

        # Stray header-label rows are never assets.
        if low0 in HEADER_LABEL_CELLS and not any(
                looks_like_asset(str(c)) for c in row):
            continue

        is_entry = False
        if cell0 and looks_like_asset(cell0):
            is_entry = True
        elif had_label:
            candidate = extract_asset_name(cell0)[0] or cell0
            if not sentence_like(candidate):
                is_entry = True
        elif len([c for c in row if c.strip()]) >= 2 and not sentence_like(cell0):
            is_entry = True
        elif extract_asset_name(cell0)[0] and not sentence_like(cell0):
            # Single-cell row starting with a recognizable asset
            # ("www.foo.com — https://foo.com — tags"). Separator-joined
            # cells fail the strict anchors of looks_like_asset(), but the
            # leading token is a real asset.
            is_entry = True
        else:
            label_word = low0.split(':', 1)[0].strip()
            if ':' in low0 and label_word.replace(' ', '_') in {m.replace(' ', '_') for m in METADATA_KEYS}:
                meta_list, _ = _target_meta_list()
                meta_list.append(cell0)
            else:
                ignored_lines += 1
            continue

        if is_entry:
            if cur is not None:
                cur['asset_rows'].append((row, had_label))
            else:
                # Assets before any group header — synthesize a prelude group
                cur = {'name': '', 'tier': '', 'meta': list(pending_metadata), 'asset_rows': []}
                groups.append(cur)
                cur['asset_rows'].append((row, had_label))
                pending_metadata = []

    # ── PASS 2: emit entries with their group's FULL metadata set ─────────
    entries = []
    for grp in groups:
        for row, had_label in grp['asset_rows']:
            raw_cell0 = str(row[0]).strip()
            cell0 = strip_label_prefix(raw_cell0)

            asset, extracted_desc = extract_asset_name(cell0)
            if not asset:
                # FAIL CLOSED — unrecognized text must never become a scope
                # entry (the old fallback used the raw cell, minting garbage
                # "assets" out of header/tag rows).
                ignored_lines += 1
                continue

            type_hint = ''
            if 'type' in cols and cols['type'] < len(row):
                type_hint = row[cols['type']]

            severity = ''
            if 'severity' in cols and cols['severity'] < len(row):
                severity = row[cols['severity']]
            elif 'eligible' in cols and cols['eligible'] < len(row):
                severity = row[cols['eligible']]
            elif 'bounty' in cols and cols['bounty'] < len(row):
                bounty_raw = row[cols['bounty']]
                if bounty_raw.strip().lower() in ('ineligible', 'none', 'n/a'):
                    severity = 'None'
                else:
                    severity = 'Eligible'

            eligibility = map_eligibility(severity)

            notes_parts = []
            if grp['name']:
                notes_parts.append(f"[{grp['name']}]")
            if grp['tier']:
                notes_parts.append(f"Rewards: {grp['tier']}")
            notes_parts.extend(grp['meta'])
            if extracted_desc:
                notes_parts.append(extracted_desc)
            if type_hint and type_hint not in ('Domain', 'Wildcard', 'API', 'URL',
                                                'Android: .apk', 'iOS: .ipa'):
                notes_parts.append(type_hint)
            if 'notes' in cols and cols['notes'] < len(row):
                notes_parts.append(row[cols['notes']])
            if 'severity' in cols and len(row) > max(cols.values()) + 1:
                extra = ' '.join(str(row[i]) for i in range(max(cols.values()) + 1, len(row)) if str(row[i]).strip())
                if extra:
                    notes_parts.append(extra)

            notes = '. '.join(str(x) for x in notes_parts if str(x).strip())

            bounty_min, bounty_max = None, None
            if 'bounty' in cols and cols['bounty'] < len(row):
                bounty_min, bounty_max = parse_bounty_range(row[cols['bounty']])

            domain_type = detect_domain_type(asset, type_hint, notes)
            app_id = extract_app_id(asset, domain_type)

            entry = {
                'domain': asset,
                'domain_type': domain_type,
                'eligibility': eligibility,
                'notes': notes,
            }
            if app_id:
                entry['app_id'] = app_id
            if bounty_min is not None:
                entry['bounty_min'] = bounty_min
                entry['bounty_max'] = bounty_max

            entries.append(entry)

    # Deduplicate — multi-line merge can surface both "www.foo.com" and
    # "https://www.foo.com" lines; they must yield ONE scope entry.
    deduped: list[dict] = []
    seen_keys: set = set()
    for e in entries:
        key = (str(e.get('domain', '')).lower(), str(e.get('domain_type', '')))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(e)
    entries = deduped

    if not entries:
        raise ValueError(
            f"No valid scope assets found "
            f"({ignored_lines} non-asset line(s) skipped). "
            "Every scope entry must contain a recognizable asset: a domain "
            "(foo.com), wildcard (*.foo.com), URL (https://foo.com/x), "
            "Android package (com.foo.app), iOS numeric ID, or a labeled/"
            "multi-column row naming an asset."
        )

    return entries


# ── CLI entry point ───────────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description='Parse a bug bounty scope table into structured JSON scope entries.'
    )
    parser.add_argument('--input', '-i', help='Input file with scope table text')
    parser.add_argument('--output', '-o', help='Output JSON file (default: stdout)')
    parser.add_argument('--pretty', action='store_true', default=True,
                        help='Pretty-print JSON output (default: true)')

    args = parser.parse_args()

    if args.input:
        with open(args.input, 'r', encoding='utf-8') as f:
            text = f.read()
    else:
        text = sys.stdin.read()

    entries = parse_scope_table(text)

    indent = 2 if args.pretty else None
    output = json.dumps(entries, indent=indent, ensure_ascii=False)

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        print(f"Wrote {len(entries)} scope entries to {args.output}", file=sys.stderr)
    else:
        print(output)


if __name__ == '__main__':
    main()
