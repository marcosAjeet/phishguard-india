"""
PII Masking & Cryptographic Hashing (Student 6 — Sagar)
Ensures no raw phone numbers, emails, OTPs, or UPI IDs are persisted to SQLite.
"""
import hashlib
import re

PHONE_RE = re.compile(r"(?:\+91[\-\s]?)?[6-9]\d{9}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
UPI_RE = re.compile(r"\b[A-Za-z0-9._-]{2,}@(?:okicici|oksbi|okhdfcbank|okaxis|ybl|paytm|ibl|axl|upi)\b", re.IGNORECASE)
OTP_RE = re.compile(r"(?i)(?:otp|pin|code)\s*(?:is|:|-)?\s*(\d{4,8})")


def hash_input(text: str) -> str:
    """Return SHA-256 hex digest of normalized input."""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def mask_pii(text: str, max_len: int = 200) -> str:
    """Mask PII in text before storing a preview in scan_history."""
    masked = UPI_RE.sub("[UPI_ID]", text)
    masked = EMAIL_RE.sub("[EMAIL]", masked)
    masked = PHONE_RE.sub("[PHONE]", masked)
    masked = OTP_RE.sub(lambda m: m.group(0).replace(m.group(1), "[OTP]"), masked)
    masked = " ".join(masked.split())
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked
