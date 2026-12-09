"""
Scaled Machine Learning Models & Hybrid Meta-Blender (Track 1 + Track 3)
- URL Classifier: Calibrated RandomForest (18 lexical, PSL, entropy, IDN & typosquat features)
- Message Classifier: FeatureUnion(Word 1-2 ngrams + Char-wb 3-5 ngrams) + Calibrated LogisticRegression
- Meta-Blender: LogisticRegression stacking calibrator combining heuristic & ML signals
Loads pre-trained artifacts from backend/ml/artifacts/ when present, with deterministic fallback.
"""
import csv
import math
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from app.core.config import settings
from app.services.brand_protection import (
    check_brand_in_subdomain_or_host,
    detect_idn_homograph,
    detect_typosquat_brand,
    extract_domain_parts,
    is_official_domain,
    is_raw_ip_host,
    load_trusted_registry,
)

URL_FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "dot_count",
    "subdomain_depth",
    "hyphen_count",
    "has_at_symbol",
    "has_raw_ip",
    "is_https",
    "has_risky_tld",
    "is_url_shortener",
    "sensitive_kw_count",
    "digit_ratio",
    "host_entropy",
    "brand_outside_reg_domain",
    "has_punycode_idn",
    "is_typosquat",
    "is_official_domain",
]

SENSITIVE_KEYWORDS = (
    "kyc", "login", "verify", "update", "pan", "upi",
    "refund", "blocked", "secure", "signin", "reward", "offer", "aadhaar", "otp", "pin",
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_url_features(url: str) -> List[float]:
    """Extract 18 numeric static, entropy, PSL, IDN, and typosquat features without network I/O."""
    u = url.strip()
    parsed = urlparse(u if "://" in u else "http://" + u)
    host = (parsed.hostname or "").lower().rstrip(".")
    path_query = f"{parsed.path}?{parsed.query}".lower()
    full_lower = u.lower()

    registry = load_trusted_registry()
    risky_tlds = set(registry.get("risky_tlds", []))
    shorteners = set(registry.get("url_shorteners", []))

    subdomain, _, suffix, reg_domain = extract_domain_parts(host)
    sub_depth = len([p for p in subdomain.split(".") if p]) if subdomain else 0
    tld = suffix.split(".")[-1] if suffix else (host.rsplit(".", 1)[-1] if "." in host else "")

    official, _ = is_official_domain(host)
    brand_spoof = 1.0 if check_brand_in_subdomain_or_host(host, u) else 0.0
    is_idn, _ = detect_idn_homograph(host)
    is_typo = 1.0 if detect_typosquat_brand(host) else 0.0
    kw_count = sum(1 for kw in SENSITIVE_KEYWORDS if kw in full_lower)
    digits = sum(1 for ch in u if ch.isdigit())

    return [
        float(len(u)),
        float(len(host)),
        float(len(path_query)),
        float(host.count(".")),
        float(sub_depth),
        float(host.count("-")),
        float(parsed.username is not None or parsed.password is not None or "@" in parsed.netloc),
        float(is_raw_ip_host(host)),
        float(parsed.scheme.lower() == "https"),
        float(tld in risky_tlds),
        float(host in shorteners or reg_domain in shorteners),
        float(kw_count),
        float(digits / max(len(u), 1)),
        float(round(_shannon_entropy(host), 4)),
        float(brand_spoof),
        float(is_idn),
        float(is_typo),
        float(official),
    ]


def build_text_pipeline() -> Pipeline:
    """Word (1-2) + char_wb (3-5) TF-IDF union for multilingual Indian SMS & obfuscation resilience."""
    features = FeatureUnion(
        [
            ("word_tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=10000)),
            ("char_tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, max_features=15000)),
        ]
    )
    base_lr = LogisticRegression(C=2.5, class_weight="balanced", max_iter=1000, random_state=42)
    return Pipeline([("features", features), ("clf", base_lr)])


def build_url_classifier():
    """RandomForest wrapped in Sigmoid calibration when training size allows."""
    return RandomForestClassifier(n_estimators=120, max_depth=8, class_weight="balanced", random_state=42)


def _load_gold_urls() -> Tuple[List[str], List[int]]:
    gold_urls = Path(__file__).resolve().parent.parent.parent.parent / "data" / "gold" / "training_urls.csv"
    if not gold_urls.exists():
        return [], []
    urls, labels = [], []
    with gold_urls.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            urls.append(row["url"])
            labels.append(int(row["binary_target"]))
    return urls, labels


def _load_gold_messages() -> Tuple[List[str], List[int]]:
    gold_csv = Path(__file__).resolve().parent.parent.parent.parent / "data" / "gold" / "training_messages.csv"
    if not gold_csv.exists():
        return [], []
    texts, labels = [], []
    with gold_csv.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(int(row["binary_target"]))
    return texts, labels


class PhishGuardMLModels:
    def __init__(self, allow_artifact: bool = True) -> None:
        artifact_path = settings.MODEL_DIR / "phishguard_models.joblib"
        if allow_artifact and artifact_path.exists():
            try:
                bundle = joblib.load(artifact_path)
                if bundle.get("feature_count") == len(URL_FEATURE_NAMES):
                    self.url_model = bundle["url_model"]
                    self.text_pipeline = bundle["text_pipeline"]
                    self.meta_blender: Optional[LogisticRegression] = bundle.get("meta_blender")
                    self.artifact_version: str = bundle.get("version", settings.MODEL_VERSION)
                    return
            except Exception:
                pass

        self.url_model = self._train_url_model()
        self.text_pipeline = self._train_text_model()
        self.meta_blender = self._train_meta_blender()
        self.artifact_version = settings.MODEL_VERSION

    def _train_url_model(self):
        urls, y_list = _load_gold_urls()
        if len(set(y_list)) < 2 or len(urls) < 12:
            urls = [
                "https://onlinesbi.sbi.bank.in/",
                "https://www.sbi.co.in/",
                "https://netbanking.hdfcbank.com/",
                "https://www.icicibank.com/",
                "https://www.indiapost.gov.in/",
                "https://www.incometax.gov.in/",
                "http://192.168.45.12/sbi-kyc-login/verify",
                "http://paypay.security-check.xyz/login",
                "https://indiapost-parcel-tracking-update.in/verify",
                "http://sbi-kyc-update.top/login",
                "http://hdfc-kyc-verify.xyz/auth",
                "http://phonepe-reward.click/claim",
            ]
            y_list = [0] * 6 + [1] * 6

        X = np.array([extract_url_features(u) for u in urls])
        y = np.array(y_list)
        base_rf = build_url_classifier()
        if len(y) >= 30 and min(np.bincount(y)) >= 5:
            cal = CalibratedClassifierCV(base_rf, cv=3, method="sigmoid")
            cal.fit(X, y)
            return cal
        base_rf.fit(X, y)
        return base_rf

    def _train_text_model(self) -> Pipeline:
        X, y = _load_gold_messages()
        if len(set(y)) < 2 or len(X) < 10:
            X = [
                "842910 is your OTP for SBI NetBanking login. Valid for 5 minutes. Do not share OTP with anyone.",
                "Rs. 1,250.00 debited from A/c XX4321 via UPI to MerchantZ. Ref No 633812345678.",
                "India Post: Article EW123456789IN delivered at New Delhi GPO.",
                "Dear Customer, Your SBI YONO Account will be blocked today. Update PAN at http://sbi-kyc-update.top/login",
                "Congratulations! You received cashback of Rs 4,999 from PhonePe. Enter UPI PIN to approve refund.",
                "Your electricity power will be disconnected tonight at 9:30 PM. Call officer 9000011223.",
            ]
            y = [0, 0, 0, 1, 1, 1]

        pipe = build_text_pipeline()
        pipe.fit(X, y)
        return pipe

    def _train_meta_blender(self) -> LogisticRegression:
        """
        Stacking meta-classifier combining (heuristic_norm, ml_prob, rule_density, has_external_url).
        Trained deterministically over representative calibration anchors so low-signal heuristics
        don't overpower high-confidence ML hits and false alarms stay suppressed.
        """
        anchors = np.array(
            [
                # heuristic_norm, ml_prob, rule_density, has_url -> label
                [0.00, 0.05, 0.00, 0.0],
                [0.10, 0.12, 0.10, 0.0],
                [0.15, 0.18, 0.20, 0.0],
                [0.20, 0.22, 0.20, 0.0],
                [0.25, 0.25, 0.20, 0.0],
                [0.15, 0.85, 0.20, 1.0],
                [0.40, 0.78, 0.40, 0.0],
                [0.55, 0.72, 0.60, 1.0],
                [0.70, 0.88, 0.80, 1.0],
                [0.95, 0.96, 1.00, 1.0],
            ]
        )
        targets = np.array([0, 0, 0, 0, 0, 1, 1, 1, 1, 1])
        meta = LogisticRegression(C=4.0, random_state=42)
        meta.fit(anchors, targets)
        return meta

    def predict_url_prob(self, url: str) -> Tuple[float, List[Dict]]:
        feats = extract_url_features(url)
        prob = float(self.url_model.predict_proba([feats])[0][1])

        if hasattr(self.url_model, "feature_importances_"):
            importances = self.url_model.feature_importances_
        elif hasattr(self.url_model, "calibrated_classifiers_"):
            imp_list = [cc.estimator.feature_importances_ for cc in self.url_model.calibrated_classifiers_]
            importances = np.mean(imp_list, axis=0)
        else:
            importances = np.full(len(URL_FEATURE_NAMES), 1.0 / len(URL_FEATURE_NAMES))

        top = []
        for name, val, imp in sorted(zip(URL_FEATURE_NAMES, feats, importances), key=lambda x: x[2], reverse=True)[:6]:
            top.append(
                {
                    "feature": name,
                    "value": round(val, 3),
                    "contribution": round(float(imp) * (1 if prob >= 0.5 else -1), 3),
                    "description": f"{name.replace('_', ' ')} = {round(val, 2)}",
                }
            )
        return prob, top

    def predict_text_prob(self, text: str) -> Tuple[float, List[Dict]]:
        prob = float(self.text_pipeline.predict_proba([text])[0][1])
        features_union: FeatureUnion = self.text_pipeline.named_steps["features"]
        clf: LogisticRegression = self.text_pipeline.named_steps["clf"]
        vec_row = features_union.transform([text])
        coefs = clf.coef_[0]
        feature_names = features_union.get_feature_names_out()

        nonzero = vec_row.nonzero()[1]
        # Prefer human-readable word n-grams in XAI attributions while char n-grams boost model accuracy
        word_scored = []
        all_scored = []
        for idx in nonzero:
            fname = feature_names[idx]
            weight = float(vec_row[0, idx] * coefs[idx])
            all_scored.append((fname, weight))
            if fname.startswith("word_tfidf__"):
                word_scored.append((fname.replace("word_tfidf__", ""), weight))

        display_pool = word_scored if len(word_scored) >= 3 else [(n.split("__", 1)[-1], w) for n, w in all_scored]
        display_pool.sort(key=lambda x: abs(x[1]), reverse=True)
        top = [
            {
                "feature": f"token:{tok}",
                "value": round(abs(score), 3),
                "contribution": round(score, 3),
                "description": f"TF-IDF weight for '{tok}'",
            }
            for tok, score in display_pool[:5]
        ]
        return prob, top

    def predict_fused_score(
        self,
        heuristic_points: float,
        ml_prob: float,
        rule_count: int,
        has_external_url: bool = False,
    ) -> int:
        """
        Compute 0-100 risk index by blending deterministic heuristic score with
        the calibrated meta-classifier probability.
        """
        heuristic_norm = max(0.0, min(100.0, heuristic_points)) / 100.0
        rule_density = min(rule_count, 5) / 5.0
        linear_score = 0.60 * heuristic_norm + 0.40 * ml_prob
        if self.meta_blender is not None:
            meta_x = np.array([[heuristic_norm, ml_prob, rule_density, 1.0 if has_external_url else 0.0]])
            meta_prob = float(self.meta_blender.predict_proba(meta_x)[0][1])
            blended = 0.55 * linear_score + 0.45 * meta_prob
        else:
            blended = linear_score
        return int(round(max(0.0, min(100.0, blended * 100.0))))


_models: Optional[PhishGuardMLModels] = None


def get_ml_models(force_reload: bool = False) -> PhishGuardMLModels:
    global _models
    if _models is None or force_reload:
        _models = PhishGuardMLModels()
    return _models
