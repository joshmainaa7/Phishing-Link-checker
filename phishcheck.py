#!/usr/bin/env python3
"""
phishcheck.py - Phishing URL detector

Scores URLs for phishing risk using a layered approach:
  1. Exact allowlist match (known-good -> trusted)
  2. Typosquatting detection (Levenshtein distance vs. known brands)
  3. Homoglyph / confusable-character detection (y0utube, fаcebook)
  4. Structural heuristics (IP-literal hosts, excessive subdomains,
     suspicious TLDs, @ tricks, punycode, sensitive keywords, etc.)
  5. Optional threat-intel lookup (Google Safe Browsing / VirusTotal)

Outputs a 0-100 risk score with a verdict and the reasons behind it.

Author: Joshua Maina (blitzfyre)
"""

import argparse
import json
import os
import re
import sys
from urllib.parse import urlparse, unquote

try:
    import tldextract
except ImportError:
    sys.exit("Missing dependency: pip install tldextract")

# Use the bundled Public Suffix List snapshot — never phone home at runtime.
# A security tool shouldn't make a network call just to parse a hostname.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

try:
    import Levenshtein as lv
    _HAVE_LEV = True
except ImportError:
    _HAVE_LEV = False


# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

# Default brand list (registrable name only). Override with --brands file.
DEFAULT_BRANDS = [
    "google", "facebook", "youtube", "amazon", "apple", "microsoft",
    "paypal", "netflix", "instagram", "whatsapp", "linkedin", "twitter",
    "wikipedia", "yahoo", "outlook", "office365", "gmail", "dropbox",
    "coinbase", "binance", "chase", "wellsfargo", "bankofamerica",
    "safaricom", "mpesa", "kcb", "equitybank", "coop", "absa",
]

# TLDs disproportionately abused for phishing / free hosting.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work",
    "click", "link", "country", "kim", "loan", "men", "download", "stream",
    "racing", "review", "date", "faith", "science", "party", "gdn", "rest",
}

# Words that commonly appear in credential-harvest URLs.
SENSITIVE_KEYWORDS = {
    "login", "signin", "secure", "account", "update", "verify", "verification",
    "confirm", "banking", "webscr", "password", "credential", "wallet",
    "unlock", "suspended", "billing", "invoice", "payment", "support",
}

# Homoglyph / confusable map -> ASCII canonical form.
CONFUSABLES = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    # Cyrillic look-alikes
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0501": "d", "\u04bb": "h",
    # Greek look-alikes
    "\u03bf": "o", "\u03b1": "a", "\u03b9": "i", "\u03c1": "p",
    # Fullwidth
    "\uff41": "a", "\uff4f": "o",
}

IP_LITERAL_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
PUNYCODE_RE = re.compile(r"(^|\.)xn--", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def normalize_confusables(text):
    """Fold homoglyphs/leetspeak to a canonical ASCII form for comparison."""
    return "".join(CONFUSABLES.get(ch, ch) for ch in text.lower())


def _ratio(a, b):
    """Levenshtein similarity ratio with a pure-python fallback."""
    if _HAVE_LEV:
        return lv.ratio(a, b)
    # Fallback: normalized edit distance (no external dep)
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 or lb == 0:
        return 0.0
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost))
        prev = cur
    dist = prev[-1]
    return 1 - dist / max(la, lb)


def typo_match(domain, brands):
    """
    Return (brand, similarity) for the closest brand that is a likely
    typosquat: similar but NOT identical. Exact matches are handled
    by the allowlist, so here we want the suspicious middle band.
    """
    best = (None, 0.0)
    for brand in brands:
        sim = _ratio(domain, brand)
        if sim > best[1]:
            best = (brand, sim)
    return best


def homoglyph_match(domain, brands):
    """
    Detect when a domain is NOT an exact brand, but collapses to one once
    homoglyphs/leetspeak are folded. e.g. 'y0utube' -> 'youtube'.
    """
    folded = normalize_confusables(domain)
    if folded != domain and folded in brands:
        return folded
    return None


def analyze(url, brands, typo_low=0.75, typo_high=0.99):
    """Return a dict with score, verdict, and reasons for a single URL."""
    reasons = []
    score = 0

    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    raw = url.lower()

    ext = _EXTRACT(url)
    domain = ext.domain.lower()
    suffix = ext.suffix.lower()
    subdomain = ext.subdomain.lower()
    registrable = f"{domain}.{suffix}" if suffix else domain

    # 1. Exact allowlist -> trusted, short-circuit
    if domain in brands and suffix:
        return {
            "url": url,
            "score": 0,
            "verdict": "LIKELY SAFE",
            "registrable": registrable,
            "reasons": [f"Exact brand match: {domain}.{suffix}"],
        }

    # 2. IP-literal host
    if IP_LITERAL_RE.match(host):
        score += 35
        reasons.append("Host is a raw IP address (no domain name)")

    # 3. Punycode / IDN
    if PUNYCODE_RE.search(host):
        score += 30
        reasons.append("Punycode (xn--) host — possible IDN homograph")

    # 4. '@' in URL (credentials-in-URL / host spoof trick)
    if "@" in raw.split("://", 1)[-1].split("/", 1)[0]:
        score += 30
        reasons.append("'@' in authority — real host may be hidden after it")

    # 5. Homoglyph / leetspeak collapse to a brand
    hg = homoglyph_match(domain, brands)
    if hg:
        score += 45
        reasons.append(f"Homoglyph/leetspeak of '{hg}' (domain: '{domain}')")

    # 6. Typosquat band (similar but not identical)
    brand, sim = typo_match(normalize_confusables(domain), brands)
    if brand and typo_low <= sim < typo_high and not hg:
        score += int(40 * sim)
        reasons.append(f"Looks like '{brand}' (similarity {sim:.2f})")

    # 7. Brand name buried in subdomain (e.g. paypal.secure-login.tk)
    sub_folded = normalize_confusables(subdomain)
    for b in brands:
        if b in sub_folded.split(".") or b == sub_folded:
            if domain != b:
                score += 30
                reasons.append(f"Brand '{b}' in subdomain but not the real domain")
                break

    # 8. Excessive subdomain depth
    depth = subdomain.count(".") + 1 if subdomain else 0
    if depth >= 3:
        score += 15
        reasons.append(f"Deep subdomain nesting ({depth} levels)")

    # 9. Suspicious TLD
    last_tld = suffix.split(".")[-1] if suffix else ""
    if last_tld in SUSPICIOUS_TLDS:
        score += 20
        reasons.append(f"High-abuse TLD: .{last_tld}")

    # 10. Sensitive keywords in host or path
    hay = normalize_confusables(unquote(raw))
    hits = sorted({kw for kw in SENSITIVE_KEYWORDS if kw in hay})
    if hits:
        score += min(20, 5 * len(hits))
        reasons.append(f"Credential-harvest keywords: {', '.join(hits)}")

    # 11. Hyphen-heavy domain (brand-secure-login style)
    if domain.count("-") >= 2:
        score += 10
        reasons.append(f"Many hyphens in domain ({domain.count('-')})")

    # 12. No HTTPS
    if parsed.scheme == "http":
        score += 5
        reasons.append("Plain HTTP (no TLS)")

    score = max(0, min(100, score))
    if score >= 60:
        verdict = "PHISHING / HIGH RISK"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY SAFE"

    if not reasons:
        reasons.append("No phishing indicators found")

    return {
        "url": url,
        "score": score,
        "verdict": verdict,
        "registrable": registrable,
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# Optional threat-intel (Google Safe Browsing)
# ---------------------------------------------------------------------------

def safe_browsing_lookup(urls, api_key):
    """Query Google Safe Browsing v4. Returns {url: [threatTypes]}."""
    import urllib.request

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find?key="
        + api_key
    )
    body = {
        "client": {"clientId": "phishcheck", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        endpoint, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read())
    except Exception as e:  # noqa: BLE001
        print(f"[!] Safe Browsing lookup failed: {e}", file=sys.stderr)
        return {}

    flagged = {}
    for match in result.get("matches", []):
        u = match.get("threat", {}).get("url")
        flagged.setdefault(u, []).append(match.get("threatType"))
    return flagged


# ---------------------------------------------------------------------------
# I/O
# ---------------------------------------------------------------------------

def load_brands(path):
    with open(path, encoding="utf-8") as f:
        return [line.strip().lower() for line in f if line.strip()
                and not line.startswith("#")]


def load_urls(path):
    with open(path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()
                and not line.startswith("#")]


def color(text, code):
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def print_report(result):
    v = result["verdict"]
    if "PHISHING" in v:
        tag = color(v, "1;31")   # bold red
    elif "SUSPICIOUS" in v:
        tag = color(v, "1;33")   # bold yellow
    else:
        tag = color(v, "1;32")   # bold green

    print(f"\n{result['url']}")
    print(f"  Score   : {result['score']}/100")
    print(f"  Verdict : {tag}")
    if result.get("intel"):
        print(f"  Intel   : {color('FLAGGED ' + ', '.join(result['intel']), '1;31')}")
    print("  Reasons :")
    for r in result["reasons"]:
        print(f"    - {r}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(
        description="Score URLs for phishing risk.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("-u", "--url", help="single URL to check")
    src.add_argument("-f", "--file", help="file of URLs (one per line)")

    p.add_argument("-b", "--brands", help="file of known brand names "
                   "(registrable name only, one per line)")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.add_argument("--min-score", type=int, default=0,
                   help="only show results at/above this score")
    p.add_argument("--gsb-key", default=os.getenv("GSB_API_KEY"),
                   help="Google Safe Browsing API key "
                        "(or set GSB_API_KEY env var)")
    args = p.parse_args()

    brands = load_brands(args.brands) if args.brands else DEFAULT_BRANDS
    urls = [args.url] if args.url else load_urls(args.file)

    if not _HAVE_LEV:
        print("[i] python-Levenshtein not installed; using built-in "
              "fallback (slower).", file=sys.stderr)

    results = [analyze(u, brands) for u in urls]

    # Optional threat-intel enrichment
    if args.gsb_key:
        flagged = safe_browsing_lookup(urls, args.gsb_key)
        for r in results:
            if r["url"] in flagged:
                r["intel"] = flagged[r["url"]]
                r["score"] = 100
                r["verdict"] = "PHISHING / HIGH RISK"

    results = [r for r in results if r["score"] >= args.min_score]
    results.sort(key=lambda r: r["score"], reverse=True)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_report(r)
        high = sum(1 for r in results if r["score"] >= 60)
        print(f"\n{'-' * 48}")
        print(f"Checked {len(urls)} URL(s): "
              f"{high} high-risk, {len(results)} shown.")

    # Non-zero exit if anything high-risk (useful in pipelines/CI)
    sys.exit(1 if any(r["score"] >= 60 for r in results) else 0)


if __name__ == "__main__":
    main()
