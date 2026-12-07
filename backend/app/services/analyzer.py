"""
Hybrid Analysis Orchestrator (Student 6 — Sagar)
Combines URL heuristics, Message NLP, Quishing QR extraction, and 0-100 risk thresholds.
"""
import re
import time
from typing import Dict, List, Optional
from app.core.config import settings
from app.schemas.analysis import (
    AdviceItem,
    AnalysisResult,
    ExtractedEntities,
    FeatureContribution,
    FiredRule,
    Severity,
    ThreatIntelMatch,
    Verdict,
    XAIAttributionItem,
)
from app.services.image_analyzer import (
    decode_qr_from_image,
    extract_ocr_text_from_image,
    parse_upi_intent_uri,
    validate_and_decode_image,
)
from app.services.masking import hash_input
from app.services.message_analyzer import analyze_message_heuristics
from app.services.url_analyzer import analyze_url_heuristics

_SCHEMELESS_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/\S*)?$", re.IGNORECASE)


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


def analyze_url(url: str, check_threat_intel: bool = True, resolve_redirects: bool = True) -> AnalysisResult:
    start = time.perf_counter()
    res = analyze_url_heuristics(url, check_intel=check_threat_intel, resolve_redirects=resolve_redirects)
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

    # Inspect embedded URLs if requested (cap redirect resolution to first URL)
    if extract_urls and entities.urls:
        for idx, embedded_url in enumerate(entities.urls[:3]):
            url_res = analyze_url_heuristics(
                embedded_url, check_intel=True, resolve_redirects=(idx == 0)
            )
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


def analyze_image(image_bytes: bytes, filename: str = "upload.png") -> Dict:
    """
    Multimodal image inspection:
    1. Validate magic bytes, pixel dimensions, container integrity & single EXIF-transposed decode
    2. OpenCV QR extraction -> HTTP/domain URL check OR UPI Intent URI scam inspection -> Message NLP
    3. RapidOCR text extraction fallback for SMS/WhatsApp screenshots without QR codes
    """
    start = time.perf_counter()
    img_bgr = validate_and_decode_image(image_bytes)
    payload = decode_qr_from_image(img_bgr)
    if payload:
        upi_info = parse_upi_intent_uri(payload)
        if upi_info:
            summary_text = (
                f"UPI Payment QR: payee={upi_info['payee_name']} "
                f"vpa={upi_info['payee_vpa']} amount={upi_info['amount']} note={upi_info['note']}"
            )
            res = analyze_message(summary_text, extract_urls=False)
            if upi_info["matched_lures"]:
                res.fired_rules.append(
                    FiredRule(
                        rule_id="UPI_QR_COLLECT_LURE",
                        name="Deceptive UPI QR Refund / Cashback Lure",
                        severity=Severity.CRITICAL,
                        weight=40.0,
                        description=(
                            "QR encodes a UPI payment intent disguised with reward/refund wording. "
                            "Scanning a UPI QR & entering PIN always sends money OUT."
                        ),
                        matched_value=", ".join(upi_info["matched_lures"]),
                    )
                )
                res.xai_attribution.append(
                    XAIAttributionItem(
                        name="UPI QR Payment Bait",
                        category="threat",
                        impact=0.40,
                        description="UPI intent QR contains refund/cashback/KYC bait.",
                        evidence=upi_info["payee_vpa"] or ", ".join(upi_info["matched_lures"]),
                    )
                )
                res.risk_score = max(res.risk_score, 75)
                res.verdict = score_to_verdict(res.risk_score)
                res.scam_subtype = res.scam_subtype or "upi_refund_collect"
                res.advice = build_advice(res.verdict)
            if upi_info["payee_vpa"]:
                res.extracted_entities.email_addresses.append(upi_info["payee_vpa"])
            res.analysis_type = "image"
            res.quishing_detected = True
            res.processing_time_ms = max(1, int((time.perf_counter() - start) * 1000))
            return {
                "qr_detected": True,
                "ocr_detected": False,
                "decoded_payload": payload,
                "ocr_text": None,
                "upi_details": upi_info,
                "result": res,
            }

        stripped_payload = payload.strip()
        if stripped_payload.lower().startswith(("http://", "https://", "www.")) or _SCHEMELESS_DOMAIN_RE.match(stripped_payload):
            res = analyze_url(stripped_payload, check_threat_intel=True)
        else:
            res = analyze_message(stripped_payload, extract_urls=True)
        res.analysis_type = "image"
        res.quishing_detected = True
        res.processing_time_ms = max(1, int((time.perf_counter() - start) * 1000))
        return {
            "qr_detected": True,
            "ocr_detected": False,
            "decoded_payload": payload,
            "ocr_text": None,
            "upi_details": None,
            "result": res,
        }

    # Fallback: OCR text inspection on screenshots without QR codes
    ocr_text = extract_ocr_text_from_image(img_bgr)
    if ocr_text:
        res = analyze_message(ocr_text, extract_urls=True)
        res.analysis_type = "image"
        res.quishing_detected = False
        res.processing_time_ms = max(1, int((time.perf_counter() - start) * 1000))
        return {
            "qr_detected": False,
            "ocr_detected": True,
            "decoded_payload": None,
            "ocr_text": ocr_text[:500],
            "upi_details": None,
            "result": res,
        }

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
    return {
        "qr_detected": False,
        "ocr_detected": False,
        "decoded_payload": None,
        "ocr_text": None,
        "upi_details": None,
        "result": res,
    }
