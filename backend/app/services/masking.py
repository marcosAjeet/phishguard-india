"""
PII Masking & Cryptographic Hashing (Student 6 — Sagar)
Ensures no raw phone numbers, emails, OTPs, Aadhaar, PAN, or UPI IDs are persisted to SQLite.
"""
import hashlib
import re

UPI_RE = re.compile(
    r"(?<![/\w])[A-Za-z0-9][A-Za-z0-9._-]*@(?:"
    r"okicici|oksbi|okhdfcbank|okaxis|okbizaxis|ybl|ibl|axl|upi|"
    r"paytm|ptyes|ptaxis|pthdfc|ptsbi|sbi|icici|hdfcbank|axisbank|kotak|apl|"
    r"airtel|jio|jiopay|pnb|barodampay|cnrb|unionbank|indus|idbi|federal|"
    r"yesbank|yesbankltd|rbl|postbank|ippb|waicici|wahdfcbank|waaxis|wasbi|"
    r"jupiteraxis|cred|slice|fam|fampay|freecharge|mobikwik|ikwik|bharatpe|navi"
    r"|[A-Za-z][A-Za-z0-9]{1,19})(?!(?:\.[A-Za-z0-9_-])|[\w-])",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
AADHAAR_RE = re.compile(r"\b\d{4}[\-\s]\d{4}[\-\s]\d{4}\b")
AADHAAR_LABELED_RE = re.compile(
    r"(?i)\b(?:aadhaar|aadhar)\s*(?:(?:no\.?|number)\s*)?(?::|-)?\s*(\d{12})\b"
)
PAN_RE = re.compile(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)")
_OTP_NOUN = (
    r"(?:otp|mpin|one[\s-]+time\s+password|verification\s+code|passcode|"
    r"(?:security|login|auth(?:entication)?|sms|confirmation|access|secret|[468]-digit)\s+code)"
)
_PIN_WORD = r"(?<!postal\s)(?<!area\s)(?<!zip\s)pin(?!\s*code\b)"
_QUALIFIED_PIN = (
    rf"(?:your|my|upi|atm|card|debit|credit|login|bank|secret|netbanking)\s+"
    rf"(?:[a-z0-9'’/-]+\s+){{0,2}}?{_PIN_WORD}"
)
_CLAUSE_TOK = r"(?:rs\.?|[a-z0-9'’/-]+|[\d,]+(?:\.\d+)?)"

OTP_REV_RE = re.compile(
    rf"(?i)\b(\d{{4,8}})\s+(?:"
    rf"is\s+(?:(?:your|the)\s+(?:[a-z0-9'’/-]+\s+){{0,6}}?(?:{_OTP_NOUN}|{_PIN_WORD})|{_OTP_NOUN})"
    rf"|as\s+(?:your\s+)?(?:[a-z0-9'’/-]+\s+){{0,4}}?(?:{_OTP_NOUN}|{_PIN_WORD})"
    rf")\b"
)
OTP_FWD_RE = re.compile(
    rf"(?i)\b(?:"
    rf"(?:{_OTP_NOUN}|{_QUALIFIED_PIN})\s+(?:for|to|of|on|regarding|against)\s+(?:{_CLAUSE_TOK}\s+){{0,10}}?{_CLAUSE_TOK}(?:\s+is\b|\s*[:=]\s*|\s+-\s+)\s*(\d{{4,8}})"
    rf"|(?:{_OTP_NOUN}|{_QUALIFIED_PIN})(?:\s+is\b\s*|\s*[:=-]\s*|\s+)(\d{{4,8}})"
    rf"|{_PIN_WORD}\s+(?:for|to|of|on)\s+(?:{_CLAUSE_TOK}\s+){{0,10}}?{_CLAUSE_TOK}(?:\s+is\b|\s*[:=]\s*|\s+-\s+)\s*(\d{{4}})"
    rf"|{_PIN_WORD}(?:\s+is\b\s*|\s*[:=]\s*)(\d{{4}})"
    rf")\b"
)


def _sub_group1(pattern: re.Pattern, repl: str, text: str) -> str:
    def _replace(m: re.Match) -> str:
        for idx in range(1, pattern.groups + 1):
            if m.group(idx) is not None:
                start, end = m.span(idx)
                full_start = m.start(0)
                s = m.group(0)
                return s[: start - full_start] + repl + s[end - full_start :]
        return m.group(0)

    return pattern.sub(_replace, text)


def hash_input(text: str) -> str:
    """Return SHA-256 hex digest of normalized input."""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def mask_pii(text: str, max_len: int = 200) -> str:
    """Mask PII in text in strict order before storing or returning previews."""
    masked = UPI_RE.sub("[UPI_ID]", text)
    masked = EMAIL_RE.sub("[EMAIL]", masked)
    masked = AADHAAR_RE.sub("[AADHAAR]", masked)
    masked = _sub_group1(AADHAAR_LABELED_RE, "[AADHAAR]", masked)
    masked = PAN_RE.sub("[PAN]", masked)
    masked = PHONE_RE.sub("[PHONE]", masked)
    masked = _sub_group1(OTP_REV_RE, "[OTP]", masked)
    masked = _sub_group1(OTP_FWD_RE, "[OTP]", masked)
    masked = " ".join(masked.split())
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked
