# phishing-url-checker

An **offline heuristic phishing-URL risk scorer**. Paste a suspicious link
and get a 0–100 risk score with a plain-English explanation of every
signal it found — no network requests are ever made, so the URLs you
check are never sent to any third party.

## What it checks

| Signal | Points |
| --- | --- |
| Host is a raw IP address, not a domain | +30 |
| Lookalike (typosquat) domain of a known brand | +30 |
| Punycode / non-ASCII domain (homoglyph trick) | +25 |
| `user@host` trick — the real host is after the `@` | +25 |
| URL shortener hiding the destination | +15 |
| TLD seen disproportionately in phishing (`.xyz`, `.top`, `.club`, …) | +15 |
| Suspicious wording (`verify`, `login`, `secure`, `free`, `prize`, …) | up to +15 |
| Plain `http` (no TLS) | +10 |
| Deep subdomain chain, 3+ hyphens, heavy `%`-encoding, odd port, `.exe` in path | +5–10 each |

Lookalike detection compares the domain against 29 well-known brands
(PayPal, Google, Apple, Amazon, Microsoft, …) by edit distance and by
whole-token brand names — and it first **decodes punycode and maps
Cyrillic/Greek lookalike letters to ASCII**, so `xn--pple-43d.com`
(Cyrillic-а "apple") is caught as an Apple lookalike.

## Verdicts

- **0–19 Low** — no strong signals (still check the sender)
- **20–39 Medium** — some suspicious signals, be cautious
- **40–69 High** — several signals, do not enter credentials
- **70–100 Critical** — strong phishing indicators, do not open or download

## Usage

No installation, no dependencies — Python 3 only, standard library.

```bash
# Score one URL
python3 phishing_url_checker.py "https://paypal-secure-login.xyz/verify/account"

# Score a list from a file (one URL per line)
python3 phishing_url_checker.py --file sample_urls.txt

# Score the bundled samples
python3 phishing_url_checker.py --sample

# Machine-readable output
python3 phishing_url_checker.py --sample --json
```

Exit codes: `0` = no High/Critical URL found, `1` = at least one
High/Critical URL found, `2` = usage error.

## Example run

```text
$ python3 phishing_url_checker.py --sample

https://www.google.com
  Score: 0/100 — Low
  Findings: none — no phishing signals detected

https://xn--pple-43d.com/signin
  Score: 75/100 — Critical
  Findings:
    +25  Domain uses punycode (xn--) — possible lookalike characters
    +30  Lookalike domain: looks like apple.com after decoding lookalike
         characters (punycode/homoglyph)
    + 5  Suspicious wording in URL: signin
    +10  Domain contains 3 hyphens — unusual for a real brand
    + 5  Domain mixes letters and digits — common in lookalikes

https://amaz0n-support-verify-now.club/free-prize.exe
  Score: 85/100 — Critical
  Findings:
    +15  .club is a TLD seen disproportionately in phishing
    +30  Lookalike domain: contains brand name 'amazon' but belongs to
         amaz0n-support-verify-now.club
    +15  Suspicious wording in URL: free, prize, support, verify
    +10  Domain contains 3 hyphens — unusual for a real brand
    +10  URL points at an executable file (.exe)
    + 5  Domain mixes letters and digits — common in lookalikes
```

`sample_urls.txt` contains the same examples plus a few more, for
`--file` runs.

## Limitations

Heuristics are signals, not proof. A legitimate site on a `.xyz`
domain, a long URL, or a URL shortener can score Medium; a
well-crafted phishing page on a compromised legitimate domain can
score Low. Use the score as a triage aid alongside the sender,
the message context, and — for anything asking for credentials — the
official site or app you already trust.

## Authorised use only

This tool is for checking links **you** received and for auditing
URLs on systems you own or are authorised to test. It is a defensive,
educational tool: never use it to build, test, or improve phishing
pages, and never use its output to harass or mislead anyone.

## License

MIT — see [LICENSE](LICENSE).
