"""
Multimodal Image Analyzer:
1. OpenCV QR Decoder (Quishing URL + UPI Intent URI parser)
2. RapidOCR ONNX Text Extraction fallback for SMS/WhatsApp screenshots
"""
from functools import lru_cache
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

import numpy as np

UPI_LURE_TERMS = (
    "cashback", "refund", "lottery", "prize", "reward", "winner",
    "claim", "kyc", "verify", "approve", "urgent", "blocked",
)


@lru_cache(maxsize=1)
def _get_ocr_engine():
    try:
        from rapidocr_onnxruntime import RapidOCR
        return RapidOCR()
    except Exception:
        return None


def decode_qr_from_bytes(image_bytes: bytes) -> Optional[str]:
    """Decode QR code payload from raw image bytes using OpenCV."""
    try:
        import cv2
    except ImportError:
        return None

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None

    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    if data and data.strip():
        return data.strip()
    return None


def parse_upi_intent_uri(payload: str) -> Optional[Dict[str, Any]]:
    """Parse `upi://pay?pa=...&pn=...&am=...&tn=...` QR payloads for collect/cashback traps."""
    if not payload or not payload.strip().lower().startswith("upi://"):
        return None

    parsed = urlparse(payload.strip())
    qs = parse_qs(parsed.query)
    vpa = (qs.get("pa", [""])[0] or "").strip()
    payee_name = (qs.get("pn", [""])[0] or "").strip()
    amount = (qs.get("am", [""])[0] or "").strip()
    note = (qs.get("tn", [""])[0] or "").strip()
    currency = (qs.get("cu", ["INR"])[0] or "INR").strip()

    combined_text = f"{vpa} {payee_name} {note}".lower()
    matched_lures = [term for term in UPI_LURE_TERMS if term in combined_text]

    return {
        "scheme": parsed.scheme.lower(),
        "action": (parsed.netloc or "pay").lower(),
        "payee_vpa": vpa,
        "payee_name": payee_name,
        "amount": amount,
        "note": note,
        "currency": currency,
        "matched_lures": matched_lures,
    }


def extract_ocr_text_from_bytes(image_bytes: bytes) -> Optional[str]:
    """Run CPU ONNX RapidOCR on screenshot images when no QR code is present."""
    try:
        import cv2
    except ImportError:
        return None

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None

    ocr = _get_ocr_engine()
    if ocr is None:
        return None

    try:
        result, _ = ocr(img)
    except Exception:
        return None

    if not result:
        return None

    lines = [str(item[1]).strip() for item in result if len(item) >= 2 and str(item[1]).strip()]
    joined = " ".join(lines).strip()
    return joined if len(joined) >= 6 else None
