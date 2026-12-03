"""
Scam Message & Hinglish NLP Analyzer
- Student 3: Urgency, Threat, and Lure trigger word lists
- Student 4: Text cleaning pipeline + TF-IDF classification
"""
import re
from typing import Dict, List, Optional
from app.schemas.analysis import ExtractedEntities, FiredRule, Severity, XAIAttributionItem
from app.services.ml_models import get_ml_models

URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
PHONE_RE = re.compile(r"(?:\+91[\-\s]?)?[6-9]\d{9}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
MONEY_RE = re.compile(r"(?:rs\.?|inr|₹|\$)\s*[\d,]+(?:\.\d{1,2})?", re.IGNORECASE)
OTP_RE = re.compile(r"(?i)(?:otp|pin|code)\s*(?:is|:|-)?\s*(\d{4,8})")

# Student 3: 3 Trigger Word Lists
URGENCY_WORDS = [
    "today", "immediately", "urgent", "tonight", "within 2 hours", "within 24 hours",
    "in 30 mins", "before 5 pm", "turant", "aaj raat", "abhi", "expire", "last chance",
]

THREAT_WORDS = [
    "blocked", "suspended", "suspension", "disconnected", "cut off", "freeze",
    "legal action", "court notice", "band ho jayega", "penalty", "deactivated",
]

LURE_WORDS = [
    "cashback", "lottery", "refund", "reward", "prize", "congratulations",
    "winner", "earn rs", "part-time", "wfh", "jeeta hai", "double your money",
    "upi pin", "approve refund", "security deposit",
]

SUBTYPE_PATTERNS = {
    "kyc_bank_block": ["kyc", "pan card", "yono", "netbanking", "account will be blocked", "band ho jayega"],
    "upi_refund_collect": ["upi pin", "cashback", "approve refund", "phonepe", "reward points"],
    "fake_courier_post": ["india post", "parcel", "courier", "incomplete address", "bluedart", "delhivery"],
    "electricity_bill": ["electricity", "power will be disconnected", "power officer", "piped gas", "igl", "bescom"],
    "job_wfh": ["part-time", "wfh", "liking youtube", "telegram", "software trainee", "security deposit"],
    "lottery_kbc": ["kbc", "lottery", "jeeta hai", "prize"],
    "loan_app_threats": ["instant loan", "cibil", "recovery notice"],
    "investment_crypto": ["double your money", "crypto", "nifty insider"],
    "parcel_echallan": ["e-challan", "echallan", "traffic", "parivahan"],
    "otp_theft": ["share otp", "verify otp", "enter pin"],
}

INDIAN_BRANDS = [
    "SBI", "HDFC", "ICICI", "Axis", "Kotak", "PNB", "Paytm", "PhonePe", "GPay",
    "India Post", "BESCOM", "IGL", "TCS", "KBC", "UIDAI", "IRCTC", "Parivahan",
]


def clean_message_text(text: str) -> str:
    """Student 4 pipeline: lowercase -> strip punctuation -> collapse whitespace."""
    cleaned = text.lower()
    cleaned = re.sub(r"[^\w\s:/.\-]", " ", cleaned)
    return " ".join(cleaned.split())


def detect_scam_subtype(text_lower: str) -> Optional[str]:
    for subtype, kws in SUBTYPE_PATTERNS.items():
        if any(kw in text_lower for kw in kws):
            return subtype
    return None


def extract_entities(text: str) -> ExtractedEntities:
    urls = URL_RE.findall(text)
    phones = PHONE_RE.findall(text)
    emails = EMAIL_RE.findall(text)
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
    text_lower = text.lower()
    entities = extract_entities(text)

    rules: List[FiredRule] = []
    xai: List[XAIAttributionItem] = []
    points = 0.0

    matched_urgency = [w for w in URGENCY_WORDS if w in text_lower]
    matched_threats = [w for w in THREAT_WORDS if w in text_lower]
    matched_lures = [w for w in LURE_WORDS if w in text_lower]

    # Genuine OTP/transaction advisory only applies when zero phishing/scam triggers exist
    has_advisory_phrase = "do not share otp" in text_lower or "if not done by you" in text_lower
    is_genuine_warning = (
        has_advisory_phrase
        and not entities.urls
        and not matched_threats
        and not matched_urgency
        and not matched_lures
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
                matched_value="do not share otp",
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

    # Personal mobile number combined with urgency/threat
    if entities.phone_numbers and (matched_urgency or matched_threats):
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

    scam_subtype = detect_scam_subtype(text_lower)
    models = get_ml_models()
    ml_prob, top_features = models.predict_text_prob(cleaned)

    final_score = models.predict_fused_score(
        heuristic_points=points,
        ml_prob=ml_prob,
        rule_count=len(rules),
        has_external_url=bool(entities.urls),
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
