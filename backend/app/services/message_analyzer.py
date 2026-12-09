"""
Scam Message & Hinglish NLP Analyzer
- Student 3: Urgency, Threat, and Lure trigger word lists
- Student 4: Text cleaning pipeline + TF-IDF classification
"""
import re
from typing import Dict, List, Optional
from urllib.parse import urlparse
from app.schemas.analysis import ExtractedEntities, FiredRule, Severity, XAIAttributionItem
from app.services.brand_protection import _EXTRACTOR, _damerau_levenshtein, extract_host, is_official_domain, load_trusted_registry
from app.services.masking import EMAIL_RE, UPI_RE
from app.services.ml_models import get_ml_models

URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
_SCHEMELESS_URL_RE = re.compile(
    r"(?<![/@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{1,5})?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)")
MONEY_RE = re.compile(r"(?:rs\.?|inr|₹|\$)\s*[\d,]+(?:\.\d{1,2})?", re.IGNORECASE)
OTP_RE = re.compile(r"(?i)(?:otp|pin|code)\s*(?:is|:|-)?\s*(\d{4,8})")

BENIGN_TODAY_RE = re.compile(
    r"\b(?:delivered|arriving|arrive|out for delivery|dispatched|cleared|credited|debited|generated|processed|scheduled|succeeded)\b[^.!?]{0,25}\btoday\b"
    r"|\btoday\b[^.!?]{0,15}\b(?:delivery|receipt|summary)\b",
    re.IGNORECASE,
)
_TODAY_COERCION_RE = re.compile(
    r"\b(?:unless|otherwise|else|kyc|rekyc|re-kyc|block\w*|suspend\w*|disconnect\w*|disconected|lapse\w*|penalty|fine|warrant|legal\s+action)\b"
    r"|\bwill\s+be\s+(?:debited|charged|deducted|closed|frozen)\b",
    re.IGNORECASE,
)
_CRED_SOLICIT_RE = re.compile(
    r"\b(?:share|send|reply\s+with|forward|provide|give|confirm|verify|enter|submit|tell|disclose|sms|text)\s+"
    r"(?:(?:your|the)\s+)?(?:[a-z0-9-]+\s+){0,3}?(?:otp|mpin|upi\s*pin|upipin|pin|cvv|password|passcode)\b",
    re.IGNORECASE,
)
_CLAUSE_NEGATION_RE = re.compile(
    r"(?:"
    r"\b(?:not|never|dont|don't|do\s+not|not\s+to|avoid|never\s+ever|"
    r"never\s+need\s+to|do\s+not\s+need\s+to|don't\s+need\s+to|no\s+need\s+to|"
    r"never\s+ask\s+(?:you\s+)?to|without)\b"
    r"(?:\s+(?:[a-z0-9-]+,?\s+){0,5}?(?:or|nor)\b(?:\s+[a-z0-9-]+){0,2})?"
    r"|\b(?:claiming|asking(?:\s+you)?|telling(?:\s+you)?)\s+to\b"
    r")\s*$",
    re.IGNORECASE,
)
_KYC_ACTION_RE = re.compile(
    r"\b(?:complete|update|verify|submit|finish|renew)\s+(?:[a-z]+\s+){0,3}?(?:kyc|re\s*kyc|rekyc)\b"
    r"|\b(?:re-?kyc|rekyc|kyc\s+(?:update|pending|expired|suspend\w*))\b",
    re.IGNORECASE,
)
_KYC_COMPLETED_AFTER_RE = re.compile(
    r"^\s*(?:is|has\s+been|was|are)?\s*(?:completed?|done|verified|approved|processed|updated|successful(?:ly)?)\b",
    re.IGNORECASE,
)
_BRANCH_VISIT_RE = re.compile(
    r"\b(?:visit|go\s+to|at|in)\s+(?:your\s+)?(?:nearest|nearby|local|home|bank|[a-z]+)?\s*(?:[a-z]+\s+){0,2}?branch\b",
    re.IGNORECASE,
)
_DELIVERY_DOORSTEP_AFTER_RE = re.compile(
    r"^\s*(?:only\s+)?(?:at\s+(?:your\s+)?doorstep|(?:with|to)\s+(?:the\s+)?delivery\s+(?:partner|executive|agent|person|boy))\b",
    re.IGNORECASE,
)
_CONCRETE_CONTACT_TARGET_RE = re.compile(
    r"\b(?:to|on|via|at)\s+(?:(?:our|the|this|my)\s+)?(?:telegram|whatsapp)\b"
    r"|(?<!\w)@[a-z0-9_-]{2,}"
    rf"|{UPI_RE.pattern}"
    r"|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}"
    r"|(?<!\d)(?:\+?91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)",
    re.IGNORECASE,
)

ADVISORY_PHRASES = (
    "do not share otp",
    "do not share your otp",
    "never share otp",
    "never share your otp",
    "never share mpin",
    "never share upi pin",
    "never share your upi pin",
    "never need to enter upi pin",
    "do not share upi pin",
    "do not share with anyone",
    "pls do not share",
    "please do not share",
    "if not done by you",
    "if not initiated by you",
)

# Student 3: 3 Trigger Word Lists
URGENCY_WORDS = [
    "immediately", "urgent", "tonight", "tonite", "within 1 hour", "within 2 hours",
    "within 3 hours", "within 24 hours", "in 30 mins", "before 5 pm",
    "turant", "fauran", "aaj raat", "aaj hi", "abhi", "2 ghante", "ghante me",
    "expire", "last chance", "right away", "right now",
    "payment baki", "payment baaki", "bill baki", "bill baaki", "baki hai", "baaki hai",
    "bill pending", "payment pending",
]

THREAT_WORDS = [
    "blocked", "suspended", "suspension", "disconnected", "disconected", "disconnect",
    "cut off", "freeze", "legal action", "court notice", "band ho jayega", "band ho jayga",
    "band hoga", "bnd ho jayega", "bnd ho jayga", "bnd hoga", "kat jayega", "kat jayga",
    "lock ho raha hai", "penalty", "deactivated", "digital arrest", "digital arest",
    "arrest warrant", "arest warrant", "warrant issued", "cyber police", "stay on camera",
    "video call", "skype", "seized", "illegal items", "illegal calls", "pay fine",
    "policy lapse", "policy lapsed", "policy expired", "lapse", "lapsed",
    "band ho gaya", "bnd ho gaya", "band hogaya", "bnd hogaya", "band kar diya",
    "kat gaya", "lock ho gaya", "block ho gaya",
]

LURE_WORDS = [
    "cashback", "lottery", "refund", "reward", "prize", "congratulations",
    "winner", "earn rs", "part-time", "wfh", "jeeta hai", "double your money",
    "double your capital", "guaranteed", "daalkar",
    "upi pin", "upipin", "approve refund", "security deposit",
]

_FUZZY_URGENCY_STEMS = ("immediately", "urgent", "tonight", "turant")
_FUZZY_THREAT_STEMS = ("blocked", "suspended", "disconnected", "deactivated", "arrest", "warrant", "penalty", "seized", "expired")
_FUZZY_SKIP_TOKENS = frozenset({"policy", "policies", "parent", "parents", "current"})

SUBTYPE_PATTERNS = {
    "digital_arrest": [
        "digital arrest", "digital arest", "arrest warrant", "arest warrant",
        "cyber police", "stay on camera", "cbi", "ncb", "trai",
        "illegal calls", "warrant issued",
    ],
    "kyc_bank_block": [
        "kyc", "re-kyc", "rekyc", "kycupdate", "pan card", "yono", "netbanking",
        "account will be blocked", "khata", "band ho jay", "bnd ho jay", "band ho gay", "bnd ho gay", "biometrics",
    ],
    "policy_scam": [
        "policy lapse", "policy lapsed", "policy expired", "lic policy",
        "lic bonus", "lic premium", "insurance lapse", "policy maturity",
    ],
    "upi_refund_collect": ["upi pin", "upipin", "cashback", "approve refund", "phonepe", "reward points"],
    "fake_courier_post": ["india post", "parcel", "courier", "incomplete address", "bluedart", "delhivery"],
    "electricity_bill": [
        "electricity", "electrcity", "bijli", "power will be disconnected", "power officer",
        "disconected", "disconnect", "piped gas", "igl", "bescom",
        "mahavitaran", "mseb", "tata power", "bses",
    ],
    "job_wfh": ["part-time", "wfh", "liking youtube", "telegram", "software trainee", "security deposit"],
    "lottery_kbc": ["kbc", "lottery", "jeeta hai", "prize"],
    "loan_app_threats": ["instant loan", "cibil", "recovery notice"],
    "investment_crypto": ["double your money", "double your capital", "crypto", "nifty insider"],
    "parcel_echallan": ["e-challan", "echallan", "traffic", "parivahan"],
    "otp_theft": ["share otp", "verify otp", "enter pin", "sim card", "esim", "forward"],
}

INDIAN_BRANDS = [
    "SBI", "HDFC", "ICICI", "Axis", "Kotak", "PNB", "Paytm", "PhonePe", "GPay",
    "India Post", "BlueDart", "Delhivery", "BESCOM", "IGL", "TCS", "KBC", "UIDAI", "IRCTC", "Parivahan",
]

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_OBFUSCATED_CHAR_RUN_RE = re.compile(
    r"(?<![a-z0-9])[a-z0-9](?: [a-z0-9]){2,}(?![a-z0-9])"
    r"|\b[a-z0-9](?:[.\-_][a-z0-9]){2,}\b",
    re.IGNORECASE,
)


def _find_obfuscated_tokens(text: str) -> List[str]:
    """Detect deliberate spaced or punctuated single-letter obfuscations containing letters."""
    return [m.group(0) for m in _OBFUSCATED_CHAR_RUN_RE.finditer(text) if any(c.isalpha() for c in m.group(0))]


def clean_message_text(text: str) -> str:
    """Normalize lowercase, collapse spaced/dotted single-letter obfuscations, and normalize mixed-alnum leetspeak."""
    s = text.lower()
    # Collapse dot/hyphen/underscore-separated single letters (K.Y.C -> kyc, k-y-c -> kyc)
    s = re.sub(r"\b([a-z0-9])(?:[.\-_]([a-z0-9])){2,}\b", lambda m: re.sub(r"[.\-_]", "", m.group(0)), s)
    # Collapse single-space runs of >=3 single alphanumeric chars (k y c -> kyc, p 4 n -> p4n), preserving multi-space breaks
    s = re.sub(r"(?<![a-z0-9])([a-z0-9])(?: ([a-z0-9])){2,}(?![a-z0-9])", lambda m: m.group(0).replace(" ", ""), s)
    # Collapse 2-letter single-space runs of letters (h o -> ho, t o -> to), preserving multi-space breaks
    s = re.sub(r"(?<![a-z0-9])([a-z]) ([a-z])(?![a-z0-9])", r"\1\2", s)
    # Normalize leetspeak ONLY on mixed letter+digit/symbol tokens (e.g., p4n -> pan), preserving pure digits
    tokens = [
        tok.translate(_LEET_MAP) if (any("a" <= c <= "z" for c in tok) and any(c.isdigit() or c in "@$" for c in tok)) else tok
        for tok in s.split()
    ]
    s = " ".join(tokens)
    s = re.sub(r"[^\w\s:/.\-]", " ", s)
    return " ".join(s.split())


def _clean_preserve_breaks(text: str) -> str:
    """Normalize obfuscated text like clean_message_text while preserving sentence/clause boundaries."""
    s = re.sub(r"(?<=[a-z])\.(?=[A-Z])", " . ", text)
    s = s.lower()
    s = re.sub(r"\b([a-z0-9])(?:[.\-_]([a-z0-9])){2,}\b", lambda m: re.sub(r"[.\-_]", "", m.group(0)), s)
    s = re.sub(r"(?<![a-z0-9])([a-z0-9])(?: ([a-z0-9])){2,}(?![a-z0-9])", lambda m: m.group(0).replace(" ", ""), s)
    s = re.sub(r"(?<![a-z0-9])([a-z]) ([a-z])(?![a-z0-9])", r"\1\2", s)
    tokens = []
    for tok in s.split():
        bare = tok.strip(".,;:!?()[]\"'")
        if EMAIL_RE.fullmatch(bare) or UPI_RE.fullmatch(bare) or re.fullmatch(r"@[a-z0-9_-]{2,}", bare):
            tokens.append(tok)
        elif any("a" <= c <= "z" for c in tok) and any(c.isdigit() or c in "@$" for c in tok):
            tokens.append(tok.translate(_LEET_MAP))
        else:
            tokens.append(tok)
    s = " ".join(tokens)
    s = re.sub(r",\s+(?:or|nor)\b", " . ", s)
    s = re.sub(r"[!?\n;]+", " . ", s)
    s = re.sub(r"\.(?=\s|$)", " . ", s)
    s = re.sub(r"[^\w\s:/.\-@]", " ", s)
    return " ".join(s.split())


def _is_clause_negated_for_target(prefix: str, after: str) -> bool:
    neg_match = _CLAUSE_NEGATION_RE.search(prefix)
    if not neg_match:
        return False
    if re.search(r"\b(?:or|nor)\b", neg_match.group(0)) and _CONCRETE_CONTACT_TARGET_RE.search(after):
        return False
    return True


def _detect_credential_or_kyc_solicitation(
    clause_text: str,
    has_external_url: bool = False,
    has_phone: bool = False,
) -> Optional[str]:
    clauses = [c.strip() for c in clause_text.split(" . ") if c.strip()]
    for clause in clauses:
        for m in _CRED_SOLICIT_RE.finditer(clause):
            prefix = clause[: m.start()].rstrip()
            after = clause[m.end() :]
            if _is_clause_negated_for_target(prefix, after):
                continue
            if "delivery" in m.group(0) and _DELIVERY_DOORSTEP_AFTER_RE.match(after) and not has_external_url and not has_phone:
                continue
            return m.group(0)
        for km in _KYC_ACTION_RE.finditer(clause):
            prefix = clause[: km.start()].rstrip()
            after = clause[km.end() :]
            if _is_clause_negated_for_target(prefix, after):
                continue
            if _KYC_COMPLETED_AFTER_RE.match(after):
                continue
            if (_BRANCH_VISIT_RE.search(prefix) or _BRANCH_VISIT_RE.search(after)) and not has_external_url and not has_phone:
                continue
            return km.group(0)
    return None


def _is_lure_negated(clause_text: str, lure: str) -> bool:
    if lure not in ("upi pin", "upipin"):
        return False
    clauses = [c.strip() for c in clause_text.split(" . ") if c.strip()]
    found_any = False
    for clause in clauses:
        for m in re.finditer(re.escape(lure), clause):
            found_any = True
            prefix = clause[: m.start()].rstrip()
            after = clause[m.end() :]
            neg_match = _CLAUSE_NEGATION_RE.search(prefix) or re.search(
                r"\b(?:never|do\s+not|don't|dont|no|without)\b[^.!?;]{0,40}$",
                prefix,
            )
            if not neg_match:
                return False
            if re.search(r"\b(?:or|nor)\b", neg_match.group(0)) and _CONCRETE_CONTACT_TARGET_RE.search(after):
                return False
    return found_any


def detect_scam_subtype(text_lower: str) -> Optional[str]:
    for subtype, kws in SUBTYPE_PATTERNS.items():
        if any(kw in text_lower for kw in kws):
            return subtype
    return None


_COMMON_FILE_EXTENSIONS = frozenset({
    "zip", "mov", "py", "sh", "md", "rs", "js", "ts", "css", "pl", "rb",
    "gz", "bz2", "tar", "rar", "7z", "exe", "apk", "pdf", "doc", "docx",
    "xls", "xlsx", "csv", "txt", "log", "json", "xml", "yaml", "yml",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "webp", "mp3", "mp4", "wav",
    "avi", "mkv", "iso", "dmg", "msi", "deb", "rpm", "dll", "so", "bin",
    "dat", "sql", "db", "bak", "tmp", "ini", "cfg", "conf", "env",
    "html", "htm", "php", "asp", "jsp", "java", "cpp", "c", "h", "hpp",
    "ps1", "bat", "cmd", "vbs",
})


def _extract_schemeless_urls(text: str, existing_spans: List[tuple], email_spans: List[tuple]) -> List[str]:
    registry = load_trusted_registry()
    risky_tlds = set(registry.get("risky_tlds", []))
    shorteners = set(registry.get("url_shorteners", []))
    found: List[str] = []

    for m in _SCHEMELESS_URL_RE.finditer(text):
        s_idx, e_idx = m.span()
        if any(s_idx < ue and e_idx > us for us, ue in existing_spans):
            continue
        if any(s_idx < ee and e_idx > es for es, ee in email_spans):
            continue
        if e_idx < len(text) and text[e_idx] == "@":
            continue

        candidate = m.group(0).rstrip(".,;:!?)'\"]")
        if not candidate:
            continue
        host = extract_host(candidate)
        if not host:
            continue
        ext = _EXTRACTOR(host)
        if not ext.domain or not ext.suffix:
            continue

        has_path_or_port = "/" in candidate or ":" in candidate
        if not has_path_or_port:
            # Guard against missing space after sentence period like "mins.Do", "anyone.Update", or "mins.DO NOT"
            raw_tld = candidate.rsplit(".", 1)[-1]
            tld = ext.suffix.split(".")[-1].lower()
            is_official = is_official_domain(host)[0]
            if raw_tld and raw_tld[0].isupper() and not raw_tld.isupper():
                continue
            if raw_tld and raw_tld.isupper():
                prev_label = candidate.rsplit(".", 2)[-2] if "." in candidate else ""
                has_lower_before = any(c.islower() for c in prev_label)
                if not is_official and tld not in risky_tlds and host not in shorteners:
                    if has_lower_before or tld not in {"com", "org", "net", "edu", "gov", "in"}:
                        continue
            if (
                ext.suffix.lower() in _COMMON_FILE_EXTENSIONS
                and tld not in risky_tlds
                and host not in shorteners
                and not is_official
            ):
                continue
            if (
                tld not in risky_tlds
                and host not in shorteners
                and not is_official
                and len(ext.domain) < 3
            ):
                continue

        found.append(candidate)
    return found


def extract_entities(text: str) -> ExtractedEntities:
    url_matches = list(URL_RE.finditer(text))
    urls = [m.group(0) for m in url_matches]
    email_matches = list(EMAIL_RE.finditer(text))
    schemeless_urls = _extract_schemeless_urls(
        text,
        [m.span() for m in url_matches],
        [m.span() for m in email_matches],
    )
    urls.extend(schemeless_urls)
    phones = PHONE_RE.findall(text)
    emails = [m.group(0) for m in email_matches]
    money = MONEY_RE.findall(text)
    otps = OTP_RE.findall(text)
    text_lower = text.lower()
    brands = [b for b in INDIAN_BRANDS if b.lower() in text_lower]
    return ExtractedEntities(
        urls=list(dict.fromkeys(urls)),
        phone_numbers=list(dict.fromkeys(phones)),
        email_addresses=list(dict.fromkeys(emails)),
        money_amounts=list(dict.fromkeys(money)),
        brands=brands,
        otps=list(dict.fromkeys(otps)),
    )


def analyze_message_heuristics(text: str) -> Dict:
    cleaned = clean_message_text(text)
    clause_cleaned = _clean_preserve_breaks(text)
    entities = extract_entities(text)
    has_external_url = any(
        not is_official_domain(extract_host(u))[0]
        or u.strip().lower().startswith("http://")
        or "@" in urlparse(u.strip() if "://" in u else "http://" + u.strip()).netloc
        for u in entities.urls
    )

    rules: List[FiredRule] = []
    xai: List[XAIAttributionItem] = []
    points = 0.0

    matched_urgency = [w for w in URGENCY_WORDS if w in cleaned]
    alpha_tokens = re.findall(r"[a-z]+", cleaned)
    if "today" in alpha_tokens:
        sentences = [seg.strip() for seg in clause_cleaned.split(" . ") if seg.strip()]
        today_suspicious = False
        for sent in sentences:
            if "today" not in re.findall(r"[a-z]+", sent):
                continue
            has_benign = bool(BENIGN_TODAY_RE.search(sent))
            has_coercion = bool(_TODAY_COERCION_RE.search(sent)) or (
                bool(entities.phone_numbers) and bool(re.search(r"\b(?:call|dial|contact|whatsapp)\b", sent))
            )
            if not has_benign or has_coercion:
                today_suspicious = True
                break
        if today_suspicious:
            matched_urgency.append("today")
    matched_threats = [w for w in THREAT_WORDS if w in cleaned]
    matched_lures = [w for w in LURE_WORDS if w in cleaned and not _is_lure_negated(clause_cleaned, w)]
    matched_solicitation = _detect_credential_or_kyc_solicitation(
        clause_cleaned,
        has_external_url=has_external_url,
        has_phone=bool(entities.phone_numbers),
    )
    policy_combo = bool(
        re.search(r"\blic\b", cleaned)
        and re.search(r"\b(?:lapse\w*|policy\s+(?:lapse\w*|expired|bonus|maturity|premium)|bonus|maturity)\b", cleaned)
    )

    # Typo-tolerant Damerau-Levenshtein fallback for obfuscated/misspelled urgency & threat stems
    if not matched_urgency:
        for tok in alpha_tokens:
            if len(tok) < 5 or tok in _FUZZY_SKIP_TOKENS:
                continue
            for stem in _FUZZY_URGENCY_STEMS:
                max_d = 2 if len(stem) >= 10 else 1
                if 1 <= _damerau_levenshtein(tok, stem) <= max_d:
                    matched_urgency.append(tok)
                    break
            if matched_urgency:
                break

    if not matched_threats:
        for tok in alpha_tokens:
            if len(tok) < 5 or tok in _FUZZY_SKIP_TOKENS:
                continue
            for stem in _FUZZY_THREAT_STEMS:
                max_d = 2 if len(stem) >= 10 else 1
                if 1 <= _damerau_levenshtein(tok, stem) <= max_d:
                    matched_threats.append(tok)
                    break
            if matched_threats:
                break

    # Genuine OTP/transaction advisory only applies when zero phishing/scam triggers exist
    matched_advisory = next((p for p in ADVISORY_PHRASES if p in cleaned), None)
    has_advisory_phrase = matched_advisory is not None
    has_messaging_handle = bool(
        re.search(r"\b(?:telegram|whatsapp)\b", cleaned)
        or re.search(r"(?<!\w)@[a-z0-9_-]{2,}", text, re.IGNORECASE)
    )
    has_upi_vpa = bool(UPI_RE.search(text))
    is_genuine_warning = (
        has_advisory_phrase
        and not entities.urls
        and not entities.email_addresses
        and not has_messaging_handle
        and not has_upi_vpa
        and not matched_threats
        and not matched_urgency
        and not matched_lures
        and not matched_solicitation
        and not policy_combo
        and not entities.phone_numbers
    )
    if is_genuine_warning:
        rules.append(
            FiredRule(
                rule_id="MSG_GENUINE_ADVISORY",
                name="Genuine Security Advisory Pattern",
                severity=Severity.INFO,
                weight=-25.0,
                description="Message explicitly warns user not to share OTP and contains no urgent scam triggers or phishing links.",
                matched_value=matched_advisory,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Anti-Fraud Warning",
                category="trust",
                impact=-0.25,
                description="Contains official 'do not share OTP' safety language with no urgency/lure triggers.",
            )
        )
        points -= 25.0

    if matched_urgency:
        rules.append(
            FiredRule(
                rule_id="MSG_URGENCY_TRIGGER",
                name="Artificial Urgency Trigger",
                severity=Severity.MEDIUM,
                weight=20.0,
                description="Message pressures immediate action to prevent panic-based verification.",
                matched_value=matched_urgency[0],
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Urgency Pressure",
                category="threat",
                impact=0.20,
                description="Uses time-pressure wording to rush victim.",
                evidence=matched_urgency[0],
            )
        )
        points += 20.0

    if matched_threats:
        rules.append(
            FiredRule(
                rule_id="MSG_THREAT_TRIGGER",
                name="Account Block / Disconnection Threat",
                severity=Severity.HIGH,
                weight=25.0,
                description="Threatens account suspension, power cutoff, or legal action.",
                matched_value=matched_threats[0],
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Fear / Threat Appeal",
                category="threat",
                impact=0.25,
                description="Threatens service disconnection or account freeze.",
                evidence=matched_threats[0],
            )
        )
        points += 25.0

    if matched_lures:
        rules.append(
            FiredRule(
                rule_id="MSG_LURE_TRIGGER",
                name="Financial Reward / Cashback / Job Lure",
                severity=Severity.HIGH,
                weight=25.0,
                description="Offers unsolicited money, lottery prizes, or high-paying easy tasks.",
                matched_value=matched_lures[0],
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Financial / Prize Lure",
                category="threat",
                impact=0.25,
                description="Uses reward, cashback, or easy-income bait.",
                evidence=matched_lures[0],
            )
        )
        points += 25.0

    scam_subtype = detect_scam_subtype(cleaned)

    if matched_solicitation:
        rules.append(
            FiredRule(
                rule_id="MSG_CREDENTIAL_SOLICITATION",
                name="Credential / KYC Action Solicitation",
                severity=Severity.CRITICAL,
                weight=35.0,
                description="Message asks user to share/reply with OTP/PIN or perform urgent KYC verification.",
                matched_value=matched_solicitation,
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Credential / KYC Solicitation",
                category="threat",
                impact=0.35,
                description="Requests OTP/PIN sharing or unverified KYC update/completion.",
                evidence=matched_solicitation,
            )
        )
        points += 35.0

    if policy_combo:
        rules.append(
            FiredRule(
                rule_id="MSG_POLICY_SCAM_TRIGGER",
                name="Insurance / Policy Lapse Bait",
                severity=Severity.HIGH,
                weight=20.0,
                description="Invokes insurance policy lapse, maturity, or bonus threat to induce panic.",
                matched_value="lic policy",
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Policy Lapse Bait",
                category="threat",
                impact=0.20,
                description="Uses LIC/insurance policy lapse or bonus bait.",
                evidence="lic policy",
            )
        )
        points += 20.0

    # Personal mobile number combined with urgency/threat/lure/coercion or scam subtype
    has_call_or_contact = bool(
        re.search(r"\b(?:call|unless|contact|dial|reach|whatsapp|msg|message|send|forward|reply|share|sms|text)\b", cleaned)
    )
    has_financial_or_coercion = bool(
        re.search(
            r"\b(?:debited|credited|blocked|kyc|rekyc|warrant|lapse\w*|discon+ected|suspend\w*|freeze|penalty|fine|account|khata|bijli|power|parcel|courier|aadhaar|pan|upi|refund|policy|otp|pin|mpin|cvv)\b",
            cleaned,
        )
    )
    if entities.phone_numbers and (
        matched_urgency
        or matched_threats
        or matched_lures
        or matched_solicitation
        or scam_subtype is not None
        or (has_call_or_contact and has_financial_or_coercion)
    ):
        rules.append(
            FiredRule(
                rule_id="MSG_PERSONAL_HELPLINE",
                name="Personal Mobile Number Used as Support Helpline",
                severity=Severity.HIGH,
                weight=20.0,
                description="Asks victim to call a 10-digit personal mobile number instead of an official helpline.",
                matched_value=entities.phone_numbers[0],
            )
        )
        points += 20.0

    obfuscated_tokens = _find_obfuscated_tokens(text)
    if obfuscated_tokens and not is_genuine_warning and (
        matched_urgency
        or matched_threats
        or matched_lures
        or matched_solicitation
        or policy_combo
        or has_external_url
        or bool(entities.phone_numbers)
    ):
        rules.append(
            FiredRule(
                rule_id="MSG_TEXT_OBFUSCATION",
                name="Character Spacing / Symbol Obfuscation",
                severity=Severity.MEDIUM,
                weight=20.0,
                description="Uses spaced-out or punctuated characters to evade keyword scam filters.",
                matched_value=obfuscated_tokens[0],
            )
        )
        xai.append(
            XAIAttributionItem(
                name="Filter-Evasion Obfuscation",
                category="threat",
                impact=0.20,
                description="Deliberately spaces or separates letters in scam triggers.",
                evidence=obfuscated_tokens[0],
            )
        )
        points += 20.0

    models = get_ml_models()
    ml_prob, top_features = models.predict_text_prob(cleaned)

    final_score = models.predict_fused_score(
        heuristic_points=points,
        ml_prob=ml_prob,
        rule_count=len(rules),
        has_external_url=has_external_url,
    )
    if is_genuine_warning:
        final_score = min(final_score, 15)

    return {
        "score": final_score,
        "ml_prob": ml_prob,
        "rules": rules,
        "top_features": top_features,
        "xai": xai,
        "entities": entities,
        "scam_subtype": scam_subtype,
    }
