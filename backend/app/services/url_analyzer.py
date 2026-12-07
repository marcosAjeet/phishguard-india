"""
Static URL Analyzer (Student 1's 8 Clues + Student 2's Point-Based Scoring Table)
"""
from typing import Dict, List
from urllib.parse import urlparse

from app.schemas.analysis import FiredRule, Severity, XAIAttributionItem
from app.services.brand_protection import (
    check_brand_in_subdomain_or_host,
    check_threat_intel,
    detect_idn_homograph,
    detect_typosquat_brand,
    extract_domain_parts,
    extract_host,
    is_official_domain,
    is_raw_ip_host,
    is_ugc_shared_host,
    load_trusted_registry,
    resolve_safe_redirect,
)
from app.services.ml_models import SENSITIVE_KEYWORDS, get_ml_models


def analyze_url_heuristics(url: str, check_intel: bool = True, resolve_redirects: bool = True) -> Dict:
    """
    Evaluate a URL statically without fetching it (except optional shortener redirect checks).
    Returns rules, score, ML probability, brand status, and XAI attribution.
    """
    raw = url.strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = extract_host(raw)
    registry = load_trusted_registry()

    rules: List[FiredRule] = []
    xai: List[XAIAttributionItem] = []
    points = 0.0
    brands_detected: List[str] = []

    explicit_http = raw.lower().startswith("http://")
    has_userinfo = bool(parsed.username is not None or parsed.password is not None or "@" in parsed.netloc)
    official, verified_brand = is_official_domain(host)
    official_trusted = official and not has_userinfo

    if official_trusted and verified_brand:
        brands_detected.append(verified_brand)
        rules.append(
            FiredRule(
                rule_id="OFFICIAL_BRAND_VERIFIED",
                name="Official Regulatory / Brand Domain Verified",
                severity=Severity.INFO,
                weight=-40.0,
                description=f"Authenticated official institutional domain for {verified_brand}.",
                matched_value=host,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Official Institutional Registry",
                category="trust",
                impact=-0.40,
                description=f"Verified legitimate domain for {verified_brand}.",
                evidence=host,
            )
        )
        points -= 40.0

    # Threat intel lookup
    intel_match = check_threat_intel(raw, host) if (check_intel and not official_trusted) else None
    if intel_match:
        rules.append(
            FiredRule(
                rule_id="THREAT_INTEL_HIT",
                name="Known Malicious Threat Feed Match",
                severity=Severity.CRITICAL,
                weight=45.0,
                description=f"Matched indicator in {intel_match['feed']}.",
                matched_value=intel_match["indicator"],
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Threat Feed Hit",
                category="threat",
                impact=0.45,
                description=f"Indicator listed in {intel_match['feed']}.",
                evidence=intel_match["indicator"],
            )
        )
        points += 45.0

    # 1. Raw IP address (+25)
    if is_raw_ip_host(host):
        rules.append(
            FiredRule(
                rule_id="URL_RAW_IP",
                name="Raw IP Address Host",
                severity=Severity.HIGH,
                weight=25.0,
                description="This link uses a raw IP address instead of a registered domain name.",
                matched_value=host,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Raw IP Address",
                category="threat",
                impact=0.25,
                description="URL uses a numeric IP address instead of a domain name.",
                evidence=host,
            )
        )
        points += 25.0

    # 1b. Shared / User-Generated Content hosting risk (+25)
    if is_ugc_shared_host(host):
        rules.append(
            FiredRule(
                rule_id="URL_UGC_HOSTED_CONTENT",
                name="User-Generated / Shared Hosting Abuse Risk",
                severity=Severity.HIGH,
                weight=25.0,
                description="Hosted on a public user-generated content or cloud storage domain frequently abused in phishing campaigns.",
                matched_value=host,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Shared / UGC Hosting",
                category="threat",
                impact=0.25,
                description="Content is hosted on a shared third-party publishing or storage platform.",
                evidence=host,
            )
        )
        points += 25.0

    # 2. Brand impersonation in unauthorized domain/subdomain (+25)
    spoofed_kw = check_brand_in_subdomain_or_host(host, raw)
    favicon_mismatch = False
    if spoofed_kw:
        favicon_mismatch = True
        brands_detected.append(spoofed_kw.upper())
        rules.append(
            FiredRule(
                rule_id="URL_BRAND_IMPERSONATION",
                name="Brand Impersonation in Unauthorized Domain",
                severity=Severity.CRITICAL,
                weight=25.0,
                description=f"Brand keyword '{spoofed_kw}' appears on an unauthorized domain.",
                matched_value=f"{spoofed_kw} -> {host}",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Brand Impersonation",
                category="threat",
                impact=0.25,
                description=f"Mimics '{spoofed_kw}' on unauthorized host '{host}'.",
                evidence=host,
            )
        )
        points += 25.0

    # 3. Punycode / IDN homograph (+25)
    is_idn, decoded_idn = detect_idn_homograph(host)
    if is_idn:
        rules.append(
            FiredRule(
                rule_id="URL_PUNYCODE",
                name="Punycode / IDN Homograph Domain",
                severity=Severity.CRITICAL,
                weight=25.0,
                description="Domain uses xn-- Punycode or non-ASCII homoglyph characters to impersonate trusted text.",
                matched_value=f"{host} ({decoded_idn})" if decoded_idn and decoded_idn != host else host,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="IDN / Homograph Spoofing",
                category="threat",
                impact=0.25,
                description="Uses Punycode / visually confusable Unicode characters in hostname.",
                evidence=host,
            )
        )
        points += 25.0

    # 3b. Damerau-Levenshtein Typosquat Lookalike (+25)
    typosquat = detect_typosquat_brand(host) if not spoofed_kw else None
    if typosquat:
        brand_stem, dist = typosquat
        favicon_mismatch = True
        brands_detected.append(brand_stem.upper())
        rules.append(
            FiredRule(
                rule_id="URL_TYPOSQUAT_LOOKALIKE",
                name="Typosquatting Brand Lookalike",
                severity=Severity.CRITICAL,
                weight=25.0,
                description=f"Domain stem is only {dist} character edit(s) away from official brand '{brand_stem}'.",
                matched_value=f"{host} (~{brand_stem})",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Typosquatting Lookalike",
                category="threat",
                impact=0.25,
                description=f"Closely mimics '{brand_stem}' (edit distance {dist}).",
                evidence=host,
            )
        )
        points += 25.0

    # 4. Deceptive @ userinfo (+30)
    if has_userinfo:
        rules.append(
            FiredRule(
                rule_id="URL_AT_SYMBOL",
                name="Deceptive '@' Userinfo in URL",
                severity=Severity.HIGH,
                weight=30.0,
                description="Uses '@' userinfo syntax to obscure the real destination host.",
                matched_value=parsed.netloc,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Deceptive '@' Userinfo",
                category="threat",
                impact=0.30,
                description="Uses '@' userinfo syntax to obscure the real destination host.",
                evidence=parsed.netloc,
            )
        )
        points += 30.0

    # 5. Risky TLD (+20) via offline Public Suffix List
    _, _, suffix, reg_domain = extract_domain_parts(host)
    tld = suffix.split(".")[-1] if suffix else (host.rsplit(".", 1)[-1] if "." in host else "")
    if tld in set(registry.get("risky_tlds", [])) and not official_trusted:
        rules.append(
            FiredRule(
                rule_id="URL_RISKY_TLD",
                name="High-Risk Top-Level Domain",
                severity=Severity.HIGH,
                weight=20.0,
                description=f"Uses '.{tld}', a domain ending frequently abused in scam campaigns.",
                matched_value=f".{tld}",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="High-Risk TLD",
                category="threat",
                impact=0.20,
                description=f"Domain ending '.{tld}' is commonly used in disposable phishing sites.",
                evidence=f".{tld}",
            )
        )
        points += 20.0

    # 6. URL Shortener (+20) + SSRF-safe destination inspection & re-scoring
    shortener_set = set(registry.get("url_shorteners", []))
    dest_ml_prob = 0.0
    if (host in shortener_set or reg_domain in shortener_set) and not official_trusted:
        expanded = resolve_safe_redirect(raw) if resolve_redirects else None
        rules.append(
            FiredRule(
                rule_id="URL_SHORTENER",
                name="Shortened URL Obfuscation",
                severity=Severity.MEDIUM,
                weight=20.0,
                description=(
                    f"Shortened URL redirects to '{expanded}'."
                    if expanded
                    else "Shortened URL hides the final destination website."
                ),
                matched_value=expanded or host,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="URL Shortener",
                category="threat",
                impact=0.20,
                description=(
                    f"Shortened link redirects to '{expanded}'."
                    if expanded
                    else "Shortened link conceals the true destination domain."
                ),
                evidence=expanded or host,
            )
        )
        points += 20.0

        if expanded:
            dest_res = analyze_url_heuristics(expanded, check_intel=check_intel, resolve_redirects=False)
            existing_rule_ids = {r.rule_id for r in rules}
            for dr in dest_res["rules"]:
                if dr.weight > 0 and dr.rule_id not in existing_rule_ids:
                    rules.append(dr)
                    existing_rule_ids.add(dr.rule_id)
                    points += dr.weight
            for dx in dest_res["xai"]:
                if dx.category == "threat":
                    xai.append(dx)
            for db_brand in dest_res["brands"]:
                if db_brand not in brands_detected:
                    brands_detected.append(db_brand)
            if dest_res["intel_match"] and not intel_match:
                intel_match = dest_res["intel_match"]
            favicon_mismatch = favicon_mismatch or dest_res["favicon_mismatch"]
            dest_ml_prob = dest_res["ml_prob"]

    # 7. Sensitive KYC/login keywords (+15) — skipped if verified official domain
    matched_kws = [kw for kw in SENSITIVE_KEYWORDS if kw in raw.lower()]
    if matched_kws and not official_trusted:
        rules.append(
            FiredRule(
                rule_id="URL_SENSITIVE_KEYWORDS",
                name="Sensitive Verification Keywords",
                severity=Severity.MEDIUM,
                weight=15.0,
                description="URL contains sensitive verification or credential keywords.",
                matched_value=", ".join(matched_kws[:4]),
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Verification Keywords",
                category="threat",
                impact=0.15,
                description="Contains sensitive words commonly used in phishing URLs.",
                evidence=", ".join(matched_kws[:4]),
            )
        )
        points += 15.0

    # 8. Missing HTTPS (+15)
    if explicit_http or (parsed.scheme.lower() == "http" and not official_trusted):
        rules.append(
            FiredRule(
                rule_id="URL_NO_HTTPS",
                name="Unencrypted HTTP Link",
                severity=Severity.MEDIUM,
                weight=15.0,
                description="This link uses unencrypted HTTP instead of HTTPS.",
                matched_value="http://",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Missing HTTPS",
                category="threat",
                impact=0.15,
                description="Connection is not encrypted with TLS/HTTPS.",
                evidence="http://",
            )
        )
        points += 15.0
    elif parsed.scheme.lower() == "https":
        xai.append(
            XAIAttributionItem(
                name="HTTPS Transport",
                category="trust",
                impact=-0.10,
                description="URL specifies encrypted HTTPS transport.",
                evidence="https://",
            )
        )

    # 9. Excessive dots (+15)
    if host.count(".") >= 4 and not official_trusted:
        dots = host.count(".")
        rules.append(
            FiredRule(
                rule_id="URL_MANY_DOTS",
                name="Excessive Subdomain Depth",
                severity=Severity.MEDIUM,
                weight=15.0,
                description="Hostname has 4 or more dots, indicating deep subdomain nesting.",
                matched_value=f"{dots} dots",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Deep Subdomain Nesting",
                category="threat",
                impact=0.15,
                description="Hostname has 4 or more dots, indicating deep subdomain nesting.",
                evidence=f"{dots} dots",
            )
        )
        points += 15.0

    # 10. Long URL (+10)
    if len(raw) > 75 and not official_trusted:
        rules.append(
            FiredRule(
                rule_id="URL_LONG_LENGTH",
                name="Unusually Long URL",
                severity=Severity.LOW,
                weight=10.0,
                description="URL exceeds 75 characters, which can obscure deceptive parameters.",
                matched_value=f"{len(raw)} chars",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Unusually Long URL",
                category="threat",
                impact=0.10,
                description="URL exceeds 75 characters, which can obscure deceptive parameters.",
                evidence=f"{len(raw)} chars",
            )
        )
        points += 10.0

    # 11. Excessive hyphens (+10)
    if host.count("-") >= 3 and not official_trusted:
        hyphens = host.count("-")
        rules.append(
            FiredRule(
                rule_id="URL_MANY_HYPHENS",
                name="Multiple Hyphens in Domain",
                severity=Severity.LOW,
                weight=10.0,
                description="Domain uses 3 or more hyphens to mimic an official brand.",
                matched_value=f"{hyphens} hyphens",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Multiple Domain Hyphens",
                category="threat",
                impact=0.10,
                description="Domain uses 3 or more hyphens to mimic an official brand.",
                evidence=f"{hyphens} hyphens",
            )
        )
        points += 10.0

    models = get_ml_models()
    ml_prob, top_features = models.predict_url_prob(raw)
    ml_prob = max(ml_prob, dest_ml_prob)

    if official_trusted and not explicit_http:
        final_score = 0
    else:
        final_score = models.predict_fused_score(
            heuristic_points=max(0.0, points) if official_trusted else points,
            ml_prob=ml_prob,
            rule_count=len([r for r in rules if r.rule_id != "OFFICIAL_BRAND_VERIFIED"]),
            has_external_url=bool(points > 0),
        )
        if explicit_http or has_userinfo:
            final_score = max(final_score, 1)
        if has_userinfo:
            final_score = max(final_score, 45)
        if intel_match:
            final_score = max(final_score, 90)

    return {
        "score": final_score,
        "ml_prob": ml_prob,
        "rules": rules,
        "top_features": top_features,
        "xai": xai,
        "intel_match": intel_match,
        "official_verified": official_trusted,
        "verified_brand_name": verified_brand if official_trusted else None,
        "favicon_mismatch": favicon_mismatch,
        "brands": list(dict.fromkeys(brands_detected)),
        "host": host,
    }
