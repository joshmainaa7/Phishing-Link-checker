# Phishing Link Checker

A command-line tool that scores URLs for phishing risk (0–100) and explains
*why*. It layers several detection techniques instead of relying on a single
check, so it catches typosquats, homoglyph tricks, and structural red flags
that simple string matching misses.

## How it works

Each URL is run through a stack of checks, and the matched ones add to a
cumulative risk score:

| Check | What it catches |
|-------|-----------------|
| **Exact allowlist** | Known-good brands short-circuit to "safe" |
| **Typosquatting** | `g00gle`, `paypa1` — similar but not identical to a brand (Levenshtein) |
| **Homoglyph / leetspeak** | `y0utube`, `fаcebook` (Cyrillic *а*) folded to ASCII and matched |
| **IP-literal host** | `http://192.168.1.50/login.php` |
| **`@` authority trick** | `https://google.com@evil.xyz` (real host is after the `@`) |
| **Punycode / IDN** | `xn--` hosts used for homograph attacks |
| **Brand in subdomain** | `paypal.secure-login.tk` — brand name is in the subdomain, not the real domain |
| **Suspicious TLDs** | `.tk`, `.xyz`, `.zip`, `.click`, … |
| **Credential keywords** | `login`, `verify`, `secure`, `account`, … in host/path |
| **Hyphen-heavy domains** | `brand-secure-login.com` |
| **No HTTPS** | plain `http://` |

Scores map to verdicts: **0–29 Likely Safe**, **30–59 Suspicious**,
**60–100 Phishing / High Risk**.

## Install

```bash
pip install -r requirements.txt
```

`python-Levenshtein` is optional — without it the tool falls back to a built-in
(slower) edit-distance function.

## Usage

```bash
# Single URL
python3 phishcheck.py -u "https://paypal.secure-login.tk/account/verify"

# Batch from a file (one URL per line)
python3 phishcheck.py -f urls.txt

# Use your own brand list
python3 phishcheck.py -f urls.txt -b brands.txt

# JSON output (for piping into other tools)
python3 phishcheck.py -f urls.txt --json

# Only show suspicious-and-above
python3 phishcheck.py -f urls.txt --min-score 30
```

### Optional: Google Safe Browsing

Supply an API key to cross-check against Google's live threat feed. Any URL
Google flags is forced to score 100.

```bash
export GSB_API_KEY="your-key"
python3 phishcheck.py -f urls.txt
# or: python3 phishcheck.py -f urls.txt --gsb-key "your-key"
```

## Exit codes

- `0` — nothing high-risk found
- `1` — at least one URL scored ≥ 60

This makes it usable in CI pipelines or shell scripts (`phishcheck.py -f ... && echo clean`).

## Notes

- The Public Suffix List is loaded from `tldextract`'s bundled snapshot, so the
  tool never makes a network call just to parse a hostname (unless you enable
  the Safe Browsing lookup).
- The default brand list is small. For real coverage, extend `brands.txt` with
  the [Tranco top-sites list](https://tranco-list.eu) reduced to registrable
  names.

## Author

Joshua Maina ([blitzfyre](https://github.com/joshmainaa7))
