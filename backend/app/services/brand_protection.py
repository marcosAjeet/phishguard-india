"""
Brand Protection, eTLD+1 Extraction, Punycode/IDN Homograph,
Typosquat Similarity, O(1) Threat Intel Index & SSRF-Safe Redirect Resolution.
"""
import ipaddress
import json
import re
import socket
from functools import lru_cache
from typing import Dict, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import httpx
import idna
import tldextract

from app.core.config import settings

# Offline PSL snapshot avoids outbound network calls during test or runtime extraction
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)

# Canonical Indian institutional domain stems protected from 1-2 char typosquatting
PROTECTED_BRAND_STEMS = (
    "onlinesbi",
    "hdfcbank",
    "icicibank",
    "axisbank",
    "pnbindia",
    "bankofbaroda",
    "canarabank",
    "indiapost",
    "incometax",
    "uidai",
    "epfindia",
    "parivahan",
    "irctc",
    "paytm",
    "phonepe",
    "zerodha",
)


@lru_cache(maxsize=1)
def load_trusted_registry() -> Dict:
    path = settings.DATA_DIR / "trusted_domains.json"
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    else:
        data = {
            "regulatory_suffixes": [".bank.in", ".gov.in", ".nic.in", ".sbi"],
            "official_brands": {},
            "brand_keywords": [],
            "risky_tlds": ["xyz", "top", "tk", "ml", "ga", "cf", "buzz", "click"],
            "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "cutt.ly"],
            "known_malicious_indicators": [],
        }

    # Build O(1) indexed structures alongside raw config
    malicious_raw = data.get("known_malicious_indicators", [])
    data["_intel_host_set"] = frozenset(ind.lower().strip() for ind in malicious_raw if "." in ind and "/" not in ind)
    data["_intel_substrs"] = tuple(ind.lower().strip() for ind in malicious_raw)
    data["_official_host_map"] = {
        dom.lower(): brand
        for brand, doms in data.get("official_brands", {}).items()
        for dom in doms
    }
    data["_exact_official_map"] = {
        k.lower().strip(): v for k, v in data.get("exact_official_domains", {}).items()
    }
    data["_ugc_hosts"] = tuple(h.lower().strip() for h in data.get("ugc_shared_hosts", []))
    return data


def is_ugc_shared_host(host: str) -> bool:
    if not host:
        return False
    ugc_hosts = load_trusted_registry().get("_ugc_hosts", ())
    return any(host == u or host.endswith("." + u) for u in ugc_hosts)


def extract_host(url: str) -> str:
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    return (parsed.hostname or "").lower().rstrip(".")


def extract_domain_parts(host: str) -> Tuple[str, str, str, str]:
    """Return (subdomain, domain_stem, suffix, registered_domain) via offline PSL."""
    if not host:
        return "", "", "", ""
    ext = _EXTRACTOR(host)
    reg = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host
    return ext.subdomain.lower(), ext.domain.lower(), ext.suffix.lower(), reg.lower()


def is_official_domain(host: str) -> Tuple[bool, Optional[str]]:
    if not host or is_ugc_shared_host(host):
        return False, None
    registry = load_trusted_registry()

    exact_map: Dict[str, str] = registry.get("_exact_official_map", {})
    if host in exact_map:
        return True, exact_map[host]

    official_map: Dict[str, str] = registry.get("_official_host_map", {})
    if host in official_map:
        return True, official_map[host]
    for dom, brand in official_map.items():
        if host.endswith("." + dom):
            return True, brand

    for suffix in registry.get("regulatory_suffixes", []):
        s = suffix.lower()
        if host.endswith(s) and len(host) > len(s):
            prefix = host[: -len(s)].split(".")[-1]
            label = f"{prefix.upper()} (Official {s})" if prefix else f"Official ({s})"
            return True, label

    return False, None


def _match_brand_keyword(haystack: str, keywords) -> Optional[str]:
    for kw in keywords:
        if len(kw) <= 3:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", haystack):
                return kw
        elif kw in haystack:
            return kw
    return None


def check_brand_in_subdomain_or_host(host: str, full_url: str) -> Optional[str]:
    registry = load_trusted_registry()
    keywords = registry.get("brand_keywords", [])
    parsed = urlparse(full_url if "://" in full_url else "http://" + full_url)

    userinfo = " ".join(p for p in (parsed.username, parsed.password) if p).lower()
    if userinfo:
        matched_ui = _match_brand_keyword(userinfo, keywords)
        if matched_ui:
            return matched_ui

    official, _ = is_official_domain(host)
    if official:
        return None

    subdomain, stem, _, _ = extract_domain_parts(host)
    host_haystack = f"{subdomain} {stem}".lower()
    matched_host = _match_brand_keyword(host_haystack, keywords)
    if matched_host:
        return matched_host

    if is_ugc_shared_host(host) or is_raw_ip_host(host):
        path_tokens = re.findall(r"[a-z0-9]+", parsed.path.lower())
        path_token_set = set(path_tokens)
        for kw in keywords:
            if kw == "upi":
                continue
            if kw in path_token_set:
                return kw
            if len(kw) >= 5 and any(kw in tok for tok in path_tokens):
                return kw
            if len(kw) in (3, 4) and any(
                tok.startswith(kw)
                and any(
                    s in tok[len(kw) :]
                    for s in (
                        "kyc", "bank", "bnk", "yono", "card", "online", "login",
                        "verify", "update", "pay", "reward", "alert", "portal",
                        "bill", "care", "support", "app", "account", "net",
                        "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "upi",
                        "help", "desk", "info", "auth", "claim", "bonus", "refund",
                    )
                )
                for tok in path_tokens
            ):
                return kw
    return None


_SINGLE_INT_RE = re.compile(r"^\d+$")
_SINGLE_HEX_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_MULTIPART_IP_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){1,3}$",
    re.IGNORECASE,
)


def is_raw_ip_host(host: str) -> bool:
    """Detect dotted-quad IPv4, IPv6, integer, hex, or octal raw IP URL hosts."""
    clean = (host or "").strip().strip("[]").split("%")[0].lower()
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    if _SINGLE_INT_RE.fullmatch(clean):
        return 0 <= int(clean) <= 0xFFFFFFFF
    if _SINGLE_HEX_RE.fullmatch(clean):
        return 0 <= int(clean, 16) <= 0xFFFFFFFF
    if _MULTIPART_IP_RE.fullmatch(clean):
        try:
            socket.inet_aton(clean)
            return True
        except OSError:
            return False
    return False


def detect_idn_homograph(host: str) -> Tuple[bool, Optional[str]]:
    """Detect Punycode (xn--) or non-ASCII homograph spoofing inside host labels."""
    if not host:
        return False, None
    has_punycode = any(label.startswith("xn--") for label in host.split("."))
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    if not has_punycode and not has_non_ascii:
        return False, None

    try:
        decoded = idna.decode(host) if has_punycode else host
    except idna.IDNAError:
        decoded = host
    return True, decoded


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance for adjacent transpositions & typos."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def detect_typosquat_brand(host: str) -> Optional[Tuple[str, int]]:
    """Check if the registered domain stem is 1-2 edits away from a protected Indian brand."""
    official, _ = is_official_domain(host)
    if official:
        return None
    _, stem, _, _ = extract_domain_parts(host)
    if not stem or len(stem) < 4:
        return None

    # Ignore hyphens when comparing against canonical brand stems (e.g., hdfc-bnk vs hdfcbank)
    compact_stem = stem.replace("-", "")
    best: Optional[Tuple[str, int]] = None
    for protected in PROTECTED_BRAND_STEMS:
        if compact_stem == protected:
            continue
        dist = _damerau_levenshtein(compact_stem, protected)
        max_allowed = 1 if len(protected) <= 5 else 2
        if 1 <= dist <= max_allowed:
            if best is None or dist < best[1]:
                best = (protected, dist)
    return best


def _is_public_routable_host(host: str) -> bool:
    """SSRF guard: reject private, loopback, link-local, multicast, or unresolved hosts."""
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False
    return True


def resolve_safe_redirect(url: str, max_hops: int = 3, timeout: float = 1.0) -> Optional[str]:
    """
    Resolve HTTP redirect location for URL shorteners with strict SSRF CIDR protections.
    Returns final expanded URL if at least one redirect was followed, otherwise None.
    """
    current = url if "://" in url else f"https://{url}"
    redirected = False
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout) as client:
            for _ in range(max_hops):
                parsed = urlparse(current)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    return None
                if not _is_public_routable_host(parsed.hostname):
                    return None
                resp = client.head(current)
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        break
                    redirected = True
                    current = urljoin(current, loc)
                else:
                    break
    except Exception:
        return None
    if not redirected:
        return None
    final_parsed = urlparse(current)
    if final_parsed.scheme not in ("http", "https") or not final_parsed.hostname:
        return None
    if not _is_public_routable_host(final_parsed.hostname):
        return None
    return current


def check_threat_intel(url: str, host: str) -> Optional[Dict]:
    registry = load_trusted_registry()
    host_set: Set[str] = registry.get("_intel_host_set", frozenset())

    # O(1) exact & parent domain lookup
    if host in host_set:
        return {
            "match_type": "domain",
            "feed": "JPCERT/CC + URLhaus Cache",
            "confidence": 0.99,
            "indicator": host,
        }
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in host_set:
            return {
                "match_type": "domain",
                "feed": "JPCERT/CC + URLhaus Cache",
                "confidence": 0.99,
                "indicator": parent,
            }

    url_lower = url.lower()
    for indicator in registry.get("_intel_substrs", ()):
        if indicator in url_lower:
            return {
                "match_type": "url_indicator",
                "feed": "JPCERT/CC + URLhaus Cache",
                "confidence": 0.98,
                "indicator": indicator,
            }
    return None
