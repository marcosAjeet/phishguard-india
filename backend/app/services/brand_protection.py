"""
Brand Protection & Official Indian Institutional Domain Verification
Protects .bank.in, .gov.in, .nic.in, .sbi, and official brand registries from false positives.
"""
import json
from functools import lru_cache
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse
from app.core.config import settings


@lru_cache(maxsize=1)
def load_trusted_registry() -> Dict:
    path = settings.DATA_DIR / "trusted_domains.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {
        "regulatory_suffixes": [".bank.in", ".gov.in", ".nic.in", ".sbi"],
        "official_brands": {},
        "brand_keywords": [],
        "risky_tlds": ["xyz", "top", "tk", "ml", "ga", "cf", "buzz", "click"],
        "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "cutt.ly"],
        "known_malicious_indicators": [],
    }


def extract_host(url: str) -> str:
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    return (parsed.hostname or "").lower().rstrip(".")


def is_official_domain(host: str) -> Tuple[bool, Optional[str]]:
    if not host:
        return False, None
    registry = load_trusted_registry()

    for brand_name, domains in registry.get("official_brands", {}).items():
        for domain in domains:
            d = domain.lower()
            if host == d or host.endswith("." + d):
                return True, brand_name

    for suffix in registry.get("regulatory_suffixes", []):
        s = suffix.lower()
        if host.endswith(s) and len(host) > len(s):
            prefix = host[: -len(s)].split(".")[-1]
            label = f"{prefix.upper()} (Official {s})" if prefix else f"Official ({s})"
            return True, label

    return False, None


def check_brand_in_subdomain_or_host(host: str, full_url: str) -> Optional[str]:
    official, _ = is_official_domain(host)
    if official:
        return None

    registry = load_trusted_registry()
    haystack = f"{host} {urlparse(full_url if '://' in full_url else 'http://' + full_url).path}".lower()
    for kw in registry.get("brand_keywords", []):
        if kw in haystack:
            return kw
    return None


def check_threat_intel(url: str, host: str) -> Optional[Dict]:
    registry = load_trusted_registry()
    url_lower = url.lower()
    for indicator in registry.get("known_malicious_indicators", []):
        ind = indicator.lower()
        if host == ind or host.endswith("." + ind) or ind in url_lower:
            return {
                "match_type": "domain",
                "feed": "JPCERT/CC + URLhaus Cache",
                "confidence": 0.99,
                "indicator": indicator,
            }
    return None
