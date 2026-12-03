"""
Machine Learning Models (Student 5 — Rajnish Kumar Gupta)
- URL Classifier: Random Forest on static lexical/structural URL features
- Message Classifier: TF-IDF (word + char n-grams) + Logistic Regression / Naive Bayes
Trains automatically on curated + synthetic Indian dataset if artifacts are absent.
"""
import re
from typing import Dict, List, Tuple
from urllib.parse import urlparse
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from app.services.brand_protection import is_official_domain, load_trusted_registry

URL_FEATURE_NAMES = [
    "url_length",
    "dot_count",
    "hyphen_count",
    "has_at_symbol",
    "has_raw_ip",
    "is_https",
    "has_risky_tld",
    "sensitive_kw_count",
    "digit_ratio",
    "is_official_domain",
]

SENSITIVE_KEYWORDS = (
    "kyc", "login", "verify", "update", "pan", "upi",
    "refund", "blocked", "secure", "signin", "reward", "offer",
)

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def extract_url_features(url: str) -> List[float]:
    """Extract numeric static features from a URL without fetching it."""
    u = url.strip()
    parsed = urlparse(u if "://" in u else "http://" + u)
    host = (parsed.hostname or "").lower()
    path_query = f"{parsed.path}?{parsed.query}".lower()
    full_lower = u.lower()

    registry = load_trusted_registry()
    risky_tlds = set(registry.get("risky_tlds", []))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    official, _ = is_official_domain(host)
    kw_count = sum(1 for kw in SENSITIVE_KEYWORDS if kw in full_lower)
    digits = sum(1 for ch in u if ch.isdigit())

    return [
        float(len(u)),
        float(host.count(".")),
        float(host.count("-")),
        float("@" in u),
        float(bool(IP_RE.match(host))),
        float(parsed.scheme.lower() == "https"),
        float(tld in risky_tlds),
        float(kw_count),
        float(digits / max(len(u), 1)),
        float(official),
    ]


class PhishGuardMLModels:
    def __init__(self) -> None:
        self.url_model: RandomForestClassifier = self._train_url_model()
        self.text_pipeline: Pipeline = self._train_text_model()

    def _train_url_model(self) -> RandomForestClassifier:
        benign_urls = [
            "https://onlinesbi.sbi.bank.in/",
            "https://www.sbi.co.in/",
            "https://netbanking.hdfcbank.com/",
            "https://www.icicibank.com/",
            "https://www.indiapost.gov.in/",
            "https://www.incometax.gov.in/",
            "https://accounts.google.com/signin",
            "https://paytm.com/",
            "https://www.phonepe.com/",
            "https://www.irctc.co.in/",
            "https://myaadhaar.uidai.gov.in/",
            "https://www.axisbank.com/",
        ]
        phishing_urls = [
            "http://192.168.45.12/sbi-kyc-login/verify",
            "http://103.45.22.19/hdfc-update/pan",
            "http://paypay.security-check.xyz/login",
            "https://indiapost-parcel-tracking-update.in/verify",
            "http://sbi-kyc-update.top/login",
            "http://hdfc-kyc-verify.xyz/auth",
            "http://phonepe-reward.click/claim",
            "http://igl-bill-desk.xyz/pay",
            "http://tcs-careers-portal-india.top/offer",
            "https://sbi.co.in@evil-login-verify.xyz/auth",
            "http://login.secure.sbi.portal.co.xyz/kyc",
            "http://sbi-rewards-redeem.buzz/claim",
        ]
        X = np.array([extract_url_features(u) for u in benign_urls + phishing_urls])
        y = np.array([0] * len(benign_urls) + [1] * len(phishing_urls))

        clf = RandomForestClassifier(n_estimators=80, max_depth=6, random_state=42)
        clf.fit(X, y)
        return clf

    def _train_text_model(self) -> Pipeline:
        safe_texts = [
            "842910 is your OTP for SBI NetBanking login. Valid for 5 minutes. Do not share OTP with anyone.",
            "Rs. 1,250.00 debited from A/c **4321 via UPI to Zomato. Ref No 633812345678.",
            "Your HDFC Bank Credit Card statement for Nov 2026 is generated. Pay via HDFC MobileBanking app.",
            "India Post: Article EW123456789IN delivered at New Delhi GPO. Track at indiapost.gov.in.",
            "Your Amazon package is out for delivery today. Share OTP with associate at doorstep.",
            "BESCOM: Your monthly electricity bill of Rs 1,840 is due on 15-12-2026.",
            "IRCTC: Your PNR 2458910234 for Train 12951 Rajdhani Express is confirmed.",
            "Your mutual fund SIP of Rs 5,000 was processed on 01-12-2026.",
            "Jio: Your recharge of Rs 299 is successful. Valid for 28 days.",
            "Your Income Tax Return for AY 2026-27 has been processed at incometax.gov.in.",
        ]
        scam_texts = [
            "Dear Customer, Your SBI YONO Account will be blocked today. Update PAN immediately at http://sbi-kyc-update.top/login",
            "HDFC Bank Alert: NetBanking suspended due to incomplete KYC. Verify within 2 hours: http://hdfc-kyc-verify.xyz",
            "Congratulations! You received cashback of Rs 4,999 from PhonePe. Enter UPI PIN to approve refund immediately.",
            "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM. Call power officer 9876543210 immediately.",
            "India Post: Your parcel cannot be delivered due to incomplete address. Update and pay Rs 25 at indiapost-parcel-tracking-update.in",
            "Part-time WFH job! Earn Rs 2500-5000 daily liking YouTube videos. Join Telegram now.",
            "Aapka ICICI bank account aaj raat band ho jayega. Turant PAN aur KYC update karein.",
            "URGENT: Your IGL piped gas connection will be cut off today due to unpaid bill. Pay now.",
            "KBC Winner! Aapne jeeta hai Rs 25,00,000 lottery prize. Send processing fee immediately.",
            "Selected for TCS Software Trainee! Pay Rs 2,500 refundable laptop security deposit before 5 PM today.",
        ]
        X = safe_texts + scam_texts
        y = [0] * len(safe_texts) + [1] * len(scam_texts)

        pipe = Pipeline([
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=3000)),
            ("clf", LogisticRegression(C=2.0, max_iter=500, random_state=42)),
        ])
        pipe.fit(X, y)
        return pipe

    def predict_url_prob(self, url: str) -> Tuple[float, List[Dict]]:
        feats = extract_url_features(url)
        prob = float(self.url_model.predict_proba([feats])[0][1])
        importances = self.url_model.feature_importances_
        top = []
        for name, val, imp in sorted(zip(URL_FEATURE_NAMES, feats, importances), key=lambda x: x[2], reverse=True)[:5]:
            top.append({
                "feature": name,
                "value": round(val, 3),
                "contribution": round(float(imp) * (1 if prob >= 0.5 else -1), 3),
                "description": f"{name.replace('_', ' ')} = {round(val, 2)}",
            })
        return prob, top

    def predict_text_prob(self, text: str) -> Tuple[float, List[Dict]]:
        prob = float(self.text_pipeline.predict_proba([text])[0][1])
        vec: TfidfVectorizer = self.text_pipeline.named_steps["tfidf"]
        clf: LogisticRegression = self.text_pipeline.named_steps["clf"]
        tfidf_row = vec.transform([text])
        coefs = clf.coef_[0]
        feature_names = vec.get_feature_names_out()

        nonzero = tfidf_row.nonzero()[1]
        scored = [(feature_names[idx], float(tfidf_row[0, idx] * coefs[idx])) for idx in nonzero]
        scored.sort(key=lambda x: abs(x[1]), reverse=True)
        top = [
            {
                "feature": f"token:{tok}",
                "value": round(abs(score), 3),
                "contribution": round(score, 3),
                "description": f"TF-IDF weight for '{tok}'",
            }
            for tok, score in scored[:5]
        ]
        return prob, top


_models: PhishGuardMLModels | None = None


def get_ml_models() -> PhishGuardMLModels:
    global _models
    if _models is None:
        _models = PhishGuardMLModels()
    return _models
