"""
Hybrid Analysis Orchestrator (Student 6 — Sagar)
Combines URL heuristics, Message NLP, Quishing QR extraction, and 0-100 risk thresholds.
"""
import time
from typing import List, Optional
from app.core.config import settings
from app.schemas.analysis import (
    AdviceItem,
    AnalysisResult,
    ExtractedEntities,
    FeatureContribution,
    ThreatIntelMatch,
    Verdict,
)
from app.services.image_analyzer import decode_qr_from_bytes
from app.services.masking import hash_input
from app.services.message_analyzer import analyze_message_heuristics
from app.services.url_analyzer import analyze_url_heuristics


def score_to_verdict(score: int) -> Verdict:
    """Student 6 decision ranges: 0-30 Safe, 31-60 Suspicious, 61-100 Phishing."""
    if score <= settings.SAFE_MAX_SCORE:
        return Verdict.SAFE
    if score <= settings.SUSPICIOUS_MAX_SCORE:
        return Verdict.SUSPICIOUS
    return Verdict.PHISHING


def build_advice(verdict: Verdict, official_verified: bool = False) -> List[AdviceItem]:
    if verdict == Verdict.SAFE:
        msg = (
            "Verified official Indian institutional domain. Always confirm the browser padlock before logging in."
            if official_verified
            else "No significant phishing indicators detected. Still verify the sender independently before sharing sensitive data."
        )
        return [
            AdviceItem(action="Safe to proceed with standard caution", description=msg, priority=1),
            AdviceItem(action="Protect credentials", description="Never share your OTP, UPI PIN, or NetBanking password with anyone.", priority=2),
        ]
    if verdict == Verdict.SUSPICIOUS:
        return [
            AdviceItem(action="Do not click or pay yet", description="Unusual domain or wording patterns were detected.", priority=1),
            AdviceItem(action="Verify via official channel", description="Open your bank or service provider's official app or type its known .gov.in / .bank.in address directly.", priority=2),
            AdviceItem(action="Report fraud attempts", description="Dial 1930 or report suspicious messages on cybercrime.gov.in.", priority=3),
        ]
    return [
        AdviceItem(action="Do not open link or share OTP / UPI PIN", description="High-confidence phishing or scam indicators detected. Block and delete the message.", priority=1),
        AdviceItem(action="Secure compromised accounts", description="If you already entered credentials or approved a UPI request, contact your bank immediately.", priority=2),
        AdviceItem(action="Call Helpline 1930 (Golden Hour)", description="Report financial cyber fraud immediately at 1930 or https://cybercrime.gov.in to freeze beneficiary funds.", priority=3),
    ]


def analyze_url(url: str, check_threat_intel: bool = True) -> AnalysisResult:
    start = time.perf_counter()
    res = analyze_url_heuristics(url, check_intel=check_threat_intel)
    score = res["score"]
    verdict = score_to_verdict(score)
    elapsed_ms = max(1, int((time.perf_counter() - start) * 1000))

    intel = ThreatIntelMatch(**res["intel_match"]) if res["intel_match"] else None
    confidence = 0.98 if res["official_verified"] or intel else min(0.97, max(0.65, abs(score - 50) / 50.0 + 0.5))

    return AnalysisResult(
        verdict=verdict,
        risk_score=score,
        confidence=round(confidence, 2),
        analysis_type="url",
        input_hash=hash_input(url),
        fired_rules=res["rules"],
        top_features=[FeatureContribution(**f) for f in res["top_features"]],
        extracted_entities=ExtractedEntities(urls=[url.strip()], brands=res["brands"]),
        advice=build_advice(verdict, official_verified=res["official_verified"]),
        processing_time_ms=elapsed_ms,
        model_version=settings.MODEL_VERSION,
        threat_intel_match=intel,
        favicon_brand_mismatch=res["favicon_mismatch"],
        official_brand_verified=res["official_verified"],
        verified_brand_name=res["verified_brand_name"],
        xai_attribution=res["xai"],
    )


def analyze_message(text: str, extract_urls: bool = True) -> AnalysisResult:
    start = time.perf_counter()
    msg_res = analyze_message_heuristics(text)
    entities: ExtractedEntities = msg_res["entities"]
    score = msg_res["score"]
    rules = list(msg_res["rules"])
    xai = list(msg_res["xai"])
    top_features = [FeatureContribution(**f) for f in msg_res["top_features"]]
    intel = None
    official_verified = False
    verified_brand = None
    favicon_mismatch = False

    # Inspect embedded URLs if requested
    if extract_urls and entities.urls:
        for embedded_url in entities.urls[:3]:
            url_res = analyze_url_heuristics(embedded_url, check_intel=True)
            if url_res["score"] > score:
                score = max(score, url_res["score"])
            rules.extend(url_res["rules"])
            xai.extend(url_res["xai"])
            if url_res["intel_match"] and not intel:
                intel = ThreatIntelMatch(**url_res["intel_match"])
            if url_res["official_verified"]:
                official_verified = True
                verified_brand = url_res["verified_brand_name"]
            if url_res["favicon_mismatch"]:
                favicon_mismatch = True

    verdict = score_to_verdict(score)
    elapsed_ms = max(1, int((time.perf_counter() - start) * 1000))
    confidence = min(0.97, max(0.68, abs(score - 50) / 50.0 + 0.5))

    return AnalysisResult(
        verdict=verdict,
        risk_score=score,
        confidence=round(confidence, 2),
        analysis_type="message",
        input_hash=hash_input(text),
        fired_rules=rules,
        top_features=top_features,
        extracted_entities=entities,
        scam_subtype=msg_res["scam_subtype"],
        advice=build_advice(verdict, official_verified=official_verified),
        processing_time_ms=elapsed_ms,
        model_version=settings.MODEL_VERSION,
        threat_intel_match=intel,
        favicon_brand_mismatch=favicon_mismatch,
        official_brand_verified=official_verified,
        verified_brand_name=verified_brand,
        xai_attribution=xai,
    )


def analyze_image(image_bytes: bytes, filename: str = "upload.png") -> tuple[bool, Optional[str], AnalysisResult]:
    start = time.perf_counter()
    payload = decode_qr_from_bytes(image_bytes)
    if payload:
        if payload.lower().startswith(("http://", "https://", "www.")):
            res = analyze_url(payload, check_threat_intel=True)
        else:
            res = analyze_message(payload, extract_urls=True)
        res.analysis_type = "image"
        res.quishing_detected = True
        res.processing_time_ms = max(1, int((time.perf_counter() - start) * 1000))
        return True, payload, res

    elapsed_ms = max(1, int((time.perf_counter() - start) * 1000))
    res = AnalysisResult(
        verdict=Verdict.SAFE,
        risk_score=0,
        confidence=0.75,
        analysis_type="image",
        input_hash=hash_input(filename + str(len(image_bytes))),
        advice=build_advice(Verdict.SAFE),
        processing_time_ms=elapsed_ms,
        model_version=settings.MODEL_VERSION,
        quishing_detected=False,
    )
    return False, None, res
