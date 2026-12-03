# Week 2 Planning Report — Point-Based URL Risk Scoring

**Project:** PhishGuard India (B.Tech CSE Capstone)  
**Module Focus:** Week 2 — Detection Rules, NLP & Risk Scoring  
**Review Date:** Friday, Dec 4  
**Student 2:** Ajeet Kumar (`12317275`)

---

## 1. Objective & Role in PhishGuard India

Before running Machine Learning (Random Forest / GBDT), PhishGuard India evaluates every pasted URL using **static heuristic rules**. "Static" means the system inspects only the text of the URL string—**without opening, crawling, or executing the webpage**—so even dangerous links can be scored safely in milliseconds.

This Week 2 report defines the **point-based URL scoring table** that converts Student 1's static URL clues into numeric risk points, maps them to Student 6's `0–100` decision ranges, and outputs plain-English reasons for the user.

### Decision Ranges (0–100 Scale)
| Risk Score Range | Verdict | Meaning for User |
|---|---|---|
| `0 – 30` | **Safe** | No significant phishing clues found |
| `31 – 60` | **Suspicious** | Unusual patterns detected; verify independently |
| `61 – 100` | **Potentially Phishing** | High-confidence scam/phishing indicators; do not open or share OTP/PIN |

> **Score Clamping Rule:** The total heuristic score is clamped between `0` and `100` using `max(0, min(100, total_points))`.

---

## 2. Point-Based URL Scoring Table

| Rule ID | URL Clue / Check | Static Condition | Points | Severity | Plain-English Reason Shown to User | Example |
|---|---|---|---|---|---|---|
| `URL_RAW_IP` | **Raw IP Address** | Hostname is an IPv4/IPv6 address instead of a domain name | **+25** | High | This link uses a raw IP address instead of a registered company domain. | `http://103.45.22.19/sbi-login` |
| `URL_BRAND_SUBDOMAIN` | **Brand Name in Subdomain** | Known Indian brand (`sbi`, `hdfc`, `icici`, `paytm`, `indiapost`, `phonepe`) appears in a subdomain on an unauthorized root domain | **+25** | Critical | An official brand name appears in the subdomain, which is a common impersonation trick. | `https://sbi-kyc.verify-desk.xyz` |
| `URL_PUNYCODE` | **Punycode / Homograph** | Domain starts with `xn--` (lookalike international characters) | **+25** | Critical | This domain uses special encoded characters that mimic legitimate letters. | `https://xn--sbi-9ta.com` |
| `URL_AT_SYMBOL` | **Deceptive `@` Symbol** | URL contains `@` before the host (`trusted.com@evil.com`) | **+20** | High | The `@` symbol in a URL can hide the real destination website. | `https://sbi.co.in@evil-site.com` |
| `URL_RISKY_TLD` | **High-Risk TLD** | Domain ends in `.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.buzz`, `.click`, `.work` | **+20** | High | This link uses a top-level domain frequently abused in temporary scam campaigns. | `http://kyc-update.top/login` |
| `URL_SHORTENER` | **URL Shortener** | Host matches `bit.ly`, `tinyurl.com`, `t.co`, `cutt.ly`, `rb.gy`, `is.gd` | **+20** | Medium | This shortened link hides the final destination website. | `https://bit.ly/3xFakeKyc` |
| `URL_SENSITIVE_KW` | **Phishing / KYC Keywords** | Domain or path contains `kyc`, `login`, `verify`, `update`, `pan`, `upi`, `refund`, `blocked`, `secure`, `signin` | **+15** | Medium | The web address contains urgent account-verification words commonly used in scams. | `https://portal.in/kyc-pan-verify` |
| `URL_NO_HTTPS` | **Missing HTTPS** | URL uses unencrypted `http://` instead of `https://` | **+15** | Medium | This link is not encrypted (uses HTTP instead of HTTPS). | `http://paypay-login.com` |
| `URL_MANY_DOTS` | **Excessive Subdomain Dots** | Hostname contains `4` or more dots (`.`) | **+15** | Medium | This web address has an unusually deep chain of subdomains. | `http://login.secure.sbi.portal.co.xyz` |
| `URL_LONG_LENGTH` | **Long URL** | Total URL length is greater than `75` characters | **+10** | Low | The link is unusually long, which can be used to hide suspicious parameters. | `https://example.com/a/b/...(95 chars)` |
| `URL_MANY_HYPHENS` | **Excessive Hyphens** | Domain contains `3` or more hyphens (`-`) | **+10** | Low | The domain name uses multiple hyphens to mimic a legitimate website. | `https://india-post-parcel-track.in` |
| `URL_OFFICIAL_TRUST` | **Verified Institutional Domain** | Root domain is an official `.gov.in`, `.bank.in`, `.sbi`, or verified Indian bank domain | **-40** | Trust | Verified official Indian banking or government domain. | `https://onlinesbi.sbi.bank.in/` |

---

## 3. Step-by-Step Python Scoring Logic (Planning Blueprint)

During implementation, Python's `urllib.parse.urlparse()` extracts the scheme (`http`/`https`), hostname, and path without making any network request:

```python
score = 0
reasons = []

if is_raw_ip(host):
    score += 25
    reasons.append("Uses a raw IP address instead of a domain name.")

if has_brand_in_subdomain(host) and not is_official_domain(host):
    score += 25
    reasons.append("Official brand name appears in an unauthorized subdomain.")

if "@" in url:
    score += 20
    reasons.append("Contains '@' symbol that can mask the real destination.")

if has_risky_tld(host):
    score += 20
    reasons.append("Uses a domain ending frequently abused in scam campaigns.")

if has_sensitive_keywords(url):
    score += 15
    reasons.append("Contains urgent KYC/login verification keywords.")

if scheme == "http":
    score += 15
    reasons.append("Connection is not encrypted (HTTP instead of HTTPS).")

if is_official_indian_institution(host):
    score -= 40
    reasons.append("Verified official Indian banking or government domain.")

final_heuristic_score = max(0, min(100, score))
```

---

## 4. Worked Scoring Walkthroughs

### Case A: `http://192.168.45.12/sbi-kyc-login/verify`
- `URL_RAW_IP` (`192.168.45.12`): **+25**
- `URL_BRAND_SUBDOMAIN` / brand keyword (`sbi`) on raw IP: **+25**
- `URL_SENSITIVE_KW` (`kyc`, `login`, `verify`): **+15**
- `URL_NO_HTTPS` (`http://`): **+15**
- **Final Score:** `25 + 25 + 15 + 15 = 80 / 100` → **Verdict: Potentially Phishing** (`61–100`)

### Case B: `https://indiapost-parcel-tracking.xyz/status`
- `URL_BRAND_SUBDOMAIN` (`indiapost` on `.xyz`): **+25**
- `URL_RISKY_TLD` (`.xyz`): **+20**
- `URL_MANY_HYPHENS` (2 hyphens — below 3 threshold): **+0**
- **Final Score:** `25 + 20 = 45 / 100` → **Verdict: Suspicious** (`31–60`)

### Case C: `https://onlinesbi.sbi.bank.in/`
- `URL_OFFICIAL_TRUST` (`.bank.in` / official SBI asset): **-40**
- No phishing clues triggered: **+0**
- **Final Score:** `max(0, -40) = 0 / 100` → **Verdict: Safe** (`0–30`)

---

## 5. Team Integration Summary (Week 2)

- **Input from Student 1:** Uses the 8 static URL clues (length, dot count, `@` symbol, raw IP, hyphens, HTTPS, risky TLDs, keywords).
- **Hand-off to Student 5 & Student 6:** This heuristic score (`0–100`) acts as the deterministic rule layer combined with Student 5's Random Forest URL classifier in Student 6's final hybrid risk formula.
- **Hand-off to Week 3 (UI):** Each triggered rule outputs both its point weight and plain-English reason for Student 2's Results Screen wireframe.
