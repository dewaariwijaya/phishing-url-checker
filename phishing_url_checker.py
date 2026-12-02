#!/usr/bin/env python3
"""phishing-url-checker — offline heuristic URL risk scorer.

Scores a URL (or a list of URLs) for phishing risk using only local,
offline heuristics — no network requests are ever made, so no URL is
sent to any third party.

Heuristics include: IP-literal hosts, punycode / non-ASCII domains,
URL shorteners, lookalike (typosquat) domains of well-known brands,
suspicious TLDs, userinfo tricks (user@host), plain http, excessive
subdomains, suspicious keywords, heavy percent-encoding, non-standard
ports, and executable file extensions in the path.

Usage:
    python3 phishing_url_checker.py https://example.com
    python3 phishing_url_checker.py --file urls.txt
    python3 phishing_url_checker.py --sample
    python3 phishing_url_checker.py --sample --json

Exit codes: 0 = no High/Critical URL found, 1 = at least one
High/Critical URL found, 2 = usage error.
"""

import argparse
import ipaddress
import json
import re
import sys
from urllib.parse import urlparse

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Heuristic data
# ---------------------------------------------------------------------------

# Well-known brands phishers imitate. A domain that is one or two edits
# away from one of these, or that embeds the brand name while belonging
# to a different registrable domain, is treated as a lookalike.
KNOWN_BRANDS = [
    "paypal.com", "google.com", "apple.com", "amazon.com",
    "microsoft.com", "facebook.com", "instagram.com", "netflix.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com", "citibank.com",
    "binance.com", "coinbase.com", "steamcommunity.com", "discord.com",
    "linkedin.com", "twitter.com", "x.com", "whatsapp.com",
    "outlook.com", "office.com", "adobe.com", "dropbox.com",
    "dhl.com", "fedex.com", "ups.com", "visa.com", "mastercard.com",
]

# TLDs that appear disproportionately in phishing campaigns (APWG / common
# blocklists). A legitimate site can use any of these — it is one signal
# among many, never a verdict on its own.
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "club", "online", "site", "fun",
    "buzz", "live", "click", "link", "cam", "rest", "quest", "bar",
    "party", "review", "country", "kim", "men", "bid", "win", "loan",
    "work", "gq", "ml", "cf", "tk", "ga",
}

# Shortener domains hide the real destination.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "su.pr", "shorturl.at",
    "rb.gy", "cutt.ly", "shorte.st", "bc.vc", "rebrand.ly", "bl.ink",
    "t2m.io", "tiny.cc", "s.id", "q.r", "v.gd",
}

# Words phishers put in URLs to manufacture urgency or trust.
SUSPICIOUS_KEYWORDS = [
    "verify", "login", "secure", "account", "update", "confirm",
    "suspended", "urgent", "free", "prize", "winner", "password",
    "banking", "wallet", "unlock", "limited", "expire", "support",
    "signin", "sign-in", "security", "alert", "validate",
]

EXECUTABLE_EXTENSIONS = {".exe", ".scr", ".bat", ".msi", ".apk", ".dmg",
                          ".js", ".vbs", ".ps1", ".jar", ".com", ".pif"}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def levenshtein(a, b):
    """Classic edit distance (small strings only)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# Characters from other alphabets that look identical to Latin letters.
# Used to unmask punycode homoglyph domains such as xn--pple-43d.com
# ("аpple" with a Cyrillic а) before comparing them to known brands.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ɡ": "g", "ʋ": "v", "ᴡ": "w", "ᴜ": "u", "ᴢ": "z", "ɑ": "a",
    "ο": "o", "ρ": "p", "τ": "t", "ν": "v", "ι": "i", "κ": "k",
    "μ": "u", "η": "n", "ᴍ": "m", "ʟ": "l", "ʙ": "b", "ᴋ": "k",
    "0": "o", "1": "l", "5": "s",
}


def normalize_homoglyphs(host):
    """Decode punycode labels and map lookalike characters to ASCII so a
    homoglyph domain can be compared with real brand names."""
    out_labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        out_labels.append("".join(CONFUSABLES.get(ch, ch) for ch in label))
    return ".".join(out_labels)


def registrable_domain(host):
    """Naive registrable domain: last two labels (good enough for a
    heuristic scorer; public-suffix edge cases do not change the verdict)."""
    labels = host.rstrip(".").split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return host


def is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def check_url(raw_url):
    """Return (score, verdict, findings) for one URL string."""
    findings = []

    def add(points, text):
        findings.append({"points": points, "reason": text})

    url = raw_url.strip()
    if not url:
        return None
    if "://" not in url:
        url = "http://" + url  # assume a scheme so urlparse works

    try:
        parsed = urlparse(url)
    except ValueError as exc:
        return {"url": raw_url, "score": 100, "verdict": "Critical",
                "findings": [{"points": 100, "reason": f"Unparseable URL: {exc}"}]}

    host = (parsed.hostname or "").lower()
    if not host:
        return {"url": raw_url, "score": 100, "verdict": "Critical",
                "findings": [{"points": 100, "reason": "No host in URL"}]}

    labels = host.rstrip(".").split(".")
    reg_domain = registrable_domain(host)
    tld = labels[-1] if labels else ""
    path_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    lowered = url.lower()

    # 1. IP literal host — real sites use names; phishers use raw IPs.
    if is_ip_literal(host):
        add(30, "Host is a raw IP address, not a domain name")

    # 2. Punycode / non-ASCII domain — classic homoglyph trick.
    if "xn--" in host:
        add(25, "Domain uses punycode (xn--) — possible lookalike characters")
    if any(ord(ch) > 127 for ch in host):
        add(20, "Domain contains non-ASCII characters (possible homoglyph)")

    # 3. URL shortener hides the destination.
    if reg_domain in SHORTENERS or host in SHORTENERS:
        add(15, f"URL shortener ({reg_domain}) hides the real destination")

    # 4. Plain http (no TLS) on a page that asks for trust.
    if parsed.scheme == "http":
        add(10, "Plain http — no TLS encryption")

    # 5. Userinfo trick: https://trusted.com@evil.com/
    if parsed.username:
        add(25, "URL contains userinfo (user@host) — the real host is after the @")

    # 6. Excessive subdomains bury the real domain.
    if len(labels) >= 5:
        add(10, f"{len(labels)} domain labels — unusually deep subdomain chain")

    # 7. Very long URL.
    if len(url) > 200:
        add(10, f"URL is {len(url)} characters — unusually long")
    elif len(url) > 100:
        add(5, f"URL is {len(url)} characters — long")

    # 8. Suspicious TLD.
    if tld in SUSPICIOUS_TLDS:
        add(15, f".{tld} is a TLD seen disproportionately in phishing")

    # 9. Brand lookalike: typosquat or brand name on another domain.
    # The check runs on both the raw domain and the homoglyph-normalised
    # one (punycode decoded, lookalike characters mapped to ASCII), and a
    # brand name only counts when it appears as a whole token of the host
    # (e.g. "paypal" in paypal-secure-login.xyz), not as a substring.
    brand_hits = []
    tokens = set(re.split(r"[.\-]", host))
    norm_host = normalize_homoglyphs(host)
    norm_tokens = set(re.split(r"[.\-]", norm_host))
    norm_reg = registrable_domain(norm_host)
    for brand in KNOWN_BRANDS:
        brand_name = brand.split(".")[0]
        if reg_domain == brand:
            continue  # genuinely the brand itself — not a lookalike
        if levenshtein(reg_domain, brand) <= 2:
            brand_hits.append(f"looks like {brand} (edit distance "
                              f"{levenshtein(reg_domain, brand)})")
        elif levenshtein(norm_reg, brand) <= 1:
            brand_hits.append(f"looks like {brand} after decoding lookalike "
                              f"characters (punycode/homoglyph)")
        elif len(brand_name) >= 4 and (brand_name in tokens
                                       or brand_name in norm_tokens):
            brand_hits.append(f"contains brand name '{brand_name}' but "
                              f"belongs to {reg_domain}")
    if brand_hits:
        add(30, "Lookalike domain: " + "; ".join(sorted(set(brand_hits))[:2]))

    # 10. Suspicious keywords in the URL.
    hits = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered})
    if hits:
        add(min(15, 5 * len(hits)),
            "Suspicious wording in URL: " + ", ".join(hits[:5]))

    # 11. Hyphen-heavy domain (legit brands rarely hyphenate this much).
    if host.count("-") >= 3:
        add(10, f"Domain contains {host.count('-')} hyphens — unusual for a real brand")

    # 12. Heavy percent-encoding / obfuscation.
    if lowered.count("%") >= 4:
        add(10, f"URL contains {lowered.count('%')} percent-encoded sequences")

    # 13. Non-standard port.
    try:
        port = parsed.port
    except ValueError:
        port = None
        add(10, "URL contains an invalid port number")
    if port and port not in (80, 443):
        add(10, f"Non-standard port {port}")

    # 14. Executable file in the path.
    for ext in EXECUTABLE_EXTENSIONS:
        if path_query.lower().endswith(ext) or (ext + "?") in path_query.lower():
            add(10, f"URL points at an executable file ({ext})")
            break

    # 15. Digits mixed into a brand-like domain (paypa1, g00gle).
    if re.search(r"[a-z][0-9]|[0-9][a-z]", reg_domain.split(".")[0]):
        add(5, "Domain mixes letters and digits — common in lookalikes")

    score = min(100, sum(f["points"] for f in findings))
    if score >= 70:
        verdict = "Critical"
    elif score >= 40:
        verdict = "High"
    elif score >= 20:
        verdict = "Medium"
    else:
        verdict = "Low"
    return {"url": raw_url, "score": score, "verdict": verdict,
            "findings": findings}


def verdict_advice(verdict):
    return {
        "Low": "No strong phishing signals. Still check the sender before entering credentials.",
        "Medium": "Some suspicious signals. Be cautious; verify the sender and the domain before clicking or logging in.",
        "High": "Several phishing signals. Do not enter credentials; verify through an official channel instead.",
        "Critical": "Strong phishing indicators. Do not open, download, or enter any information.",
    }[verdict]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

SAMPLE_URLS = [
    ("https://www.google.com", "legitimate — should score Low"),
    ("https://github.com/dewaariwijaya", "legitimate — should score Low"),
    ("http://192.168.1.10/login.php", "IP host + http — suspicious"),
    ("https://paypal-secure-login.xyz/verify/account", "lookalike + bad TLD + keywords"),
    ("https://xn--pple-43d.com/signin", "punycode lookalike of apple.com"),
    ("https://bit.ly/3abcXYZ", "URL shortener hides destination"),
    ("https://www.paypal.com@evil-login.top/update", "userinfo trick + bad TLD"),
    ("https://amaz0n-support-verify-now.club/free-prize.exe", "digit lookalike + keywords + .exe"),
]


def format_text(result):
    lines = [f"{result['url']}",
             f"  Score: {result['score']}/100 — {result['verdict']}",
             f"  Advice: {verdict_advice(result['verdict'])}"]
    if result["findings"]:
        lines.append("  Findings:")
        for f in result["findings"]:
            lines.append(f"    +{f['points']:>2}  {f['reason']}")
    else:
        lines.append("  Findings: none — no phishing signals detected")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline heuristic phishing-URL risk scorer. "
                    "No network requests are made.",
        epilog="Authorised use only: use it to check links you received, "
               "or to audit your own site's URLs — never to build or "
               "improve phishing pages.")
    parser.add_argument("urls", nargs="*", help="URL(s) to score")
    parser.add_argument("--file", metavar="FILE",
                        help="read one URL per line from FILE")
    parser.add_argument("--sample", action="store_true",
                        help="score the bundled sample URLs")
    parser.add_argument("--json", action="store_true",
                        help="output results as JSON")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    targets = list(args.urls)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                targets += [line.strip() for line in fh
                            if line.strip() and not line.startswith("#")]
        except OSError as exc:
            print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 2
    if args.sample:
        targets += [u for u, _ in SAMPLE_URLS]

    if not targets:
        parser.error("no URLs given — pass URLs, --file, or --sample")

    results = []
    for raw in targets:
        result = check_url(raw)
        if result is None:
            continue
        results.append(result)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print(format_text(result))
            print()

    worst = max((r["score"] for r in results), default=0)
    return 1 if worst >= 40 else 0


if __name__ == "__main__":
    sys.exit(main())
