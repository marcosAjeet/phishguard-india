"""
Multimodal Image Analyzer:
1. OpenCV QR Decoder (Quishing URL + UPI Intent URI parser)
2. RapidOCR ONNX Text Extraction fallback for SMS/WhatsApp screenshots
"""
import io
import re
import threading
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

MAX_IMAGE_PIXELS = 25_000_000
MAX_IMAGE_DIMENSION = 2048
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class ImageValidationError(ValueError):
    """Raised when uploaded bytes are not a valid, bounded raster image."""


UPI_LURE_TERMS = (
    "cashback", "refund", "lottery", "prize", "reward", "winner",
    "claim", "kyc", "verify", "approve", "urgent", "blocked",
    "bijli", "turant", "adhikari", "adikaari", "challan", "echallan",
    "fine", "penalty", "disconnect", "disconnection", "electricity",
    "warrant", "arrest", "customs", "police", "subsidy", "bonus",
    "gift", "kbc", "jeeta", "khata", "abhi", "overdue",
    "pending bill", "electricity bill", "bijli bill", "bill update", "bill",
)

_ocr_lock = threading.Lock()
_ocr_engine: Any = None
_ocr_init_attempted = False


def _get_ocr_engine():
    global _ocr_engine, _ocr_init_attempted
    if _ocr_init_attempted:
        return _ocr_engine
    with _ocr_lock:
        if not _ocr_init_attempted:
            try:
                from rapidocr_onnxruntime import RapidOCR
                _ocr_engine = RapidOCR()
            except Exception:
                _ocr_engine = None
            _ocr_init_attempted = True
    return _ocr_engine


def _has_valid_raster_magic(data: bytes) -> bool:
    if len(data) < 6:
        return False
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if data.startswith(b"\xff\xd8\xff"):
        return True
    if data.startswith((b"GIF87a", b"GIF89a")):
        return True
    if data.startswith(b"BM"):
        return True
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return True
    return False


def validate_and_decode_image(image_bytes: bytes) -> np.ndarray:
    """
    Validate raster magic bytes, enforce pixel-count ceiling before full decode,
    verify container integrity, EXIF-orient, downscale to <=2048px, and return BGR ndarray.
    """
    if not image_bytes or not _has_valid_raster_magic(image_bytes):
        raise ImageValidationError(
            "Unsupported or corrupted image format. Upload a valid PNG, JPG, WEBP, GIF, or BMP."
        )

    try:
        with Image.open(io.BytesIO(image_bytes)) as probe:
            w, h = probe.size
            if w <= 0 or h <= 0 or (w * h) > MAX_IMAGE_PIXELS:
                raise ImageValidationError(
                    f"Image dimensions ({w}x{h}) exceed the maximum allowed 25 MP pixel limit."
                )
            probe.verify()
    except ImageValidationError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError, SyntaxError, EOFError) as exc:
        raise ImageValidationError("Corrupted or invalid image file.") from exc

    try:
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            pil_img = ImageOps.exif_transpose(pil_img)
            if pil_img.mode in ("RGBA", "LA", "PA") or (
                pil_img.mode == "P" and "transparency" in pil_img.info
            ):
                rgba_img = pil_img.convert("RGBA")
                white_bg = Image.new("RGBA", rgba_img.size, (255, 255, 255, 255))
                rgb_img = Image.alpha_composite(white_bg, rgba_img).convert("RGB")
            else:
                rgb_img = pil_img.convert("RGB")
            if max(rgb_img.size) > MAX_IMAGE_DIMENSION:
                rgb_img.thumbnail((MAX_IMAGE_DIMENSION, MAX_IMAGE_DIMENSION), Image.Resampling.LANCZOS)
            arr = np.asarray(rgb_img)
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError, SyntaxError, EOFError) as exc:
        raise ImageValidationError("Corrupted or truncated image file.") from exc

    try:
        import cv2
        return cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
    except ImportError:
        return arr[:, :, ::-1].copy()


def _try_qr_variants(detector, candidate: np.ndarray, cv2) -> Optional[str]:
    try:
        data, _, _ = detector.detectAndDecode(candidate)
        if data and data.strip():
            return data.strip()
    except cv2.error:
        pass
    try:
        gray = candidate if candidate.ndim == 2 else cv2.cvtColor(candidate, cv2.COLOR_BGR2GRAY)
        _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        data, _, _ = detector.detectAndDecode(thresh)
        if data and data.strip():
            return data.strip()
    except cv2.error:
        pass
    return None


def decode_qr_from_image(img_bgr: np.ndarray) -> Optional[str]:
    """Decode QR code payload from a pre-decoded BGR image array using OpenCV."""
    try:
        import cv2
    except ImportError:
        return None

    detector = cv2.QRCodeDetector()
    direct = _try_qr_variants(detector, img_bgr, cv2)
    if direct:
        return direct

    # Add quiet-zone white padding for tight-margin (e.g. border=1/2) QR codes
    try:
        padded = cv2.copyMakeBorder(
            img_bgr, 48, 48, 48, 48, cv2.BORDER_CONSTANT, value=(255, 255, 255)
        )
    except cv2.error:
        return None

    padded_hit = _try_qr_variants(detector, padded, cv2)
    if padded_hit:
        return padded_hit

    # OpenCV QRCodeDetector can fail on very high-res (>1024px) downscaled modules; retry at normalized scales
    h, w = padded.shape[:2]
    max_dim = max(h, w)
    for target_dim in (1024, 640):
        if max_dim > target_dim:
            scale = target_dim / float(max_dim)
            resized = cv2.resize(
                padded,
                (max(1, int(w * scale)), max(1, int(h * scale))),
                interpolation=cv2.INTER_AREA,
            )
            hit = _try_qr_variants(detector, resized, cv2)
            if hit:
                return hit
    return None


def decode_qr_from_bytes(image_bytes: bytes) -> Optional[str]:
    """Decode QR code payload from raw image bytes."""
    try:
        img_bgr = validate_and_decode_image(image_bytes)
    except ImageValidationError:
        return None
    return decode_qr_from_image(img_bgr)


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
    matched_lures = [
        term for term in UPI_LURE_TERMS
        if re.search(rf"\b{re.escape(term)}\b", combined_text)
    ]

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


def extract_ocr_text_from_image(img_bgr: np.ndarray) -> Optional[str]:
    """Run CPU ONNX RapidOCR on a pre-decoded BGR image array."""
    ocr = _get_ocr_engine()
    if ocr is None:
        return None

    try:
        result, _ = ocr(img_bgr)
    except Exception:
        return None

    if not result:
        return None

    lines = [str(item[1]).strip() for item in result if len(item) >= 2 and str(item[1]).strip()]
    joined = " ".join(lines).strip()
    return joined if len(joined) >= 6 else None


def extract_ocr_text_from_bytes(image_bytes: bytes) -> Optional[str]:
    """Run CPU ONNX RapidOCR on screenshot image bytes when no QR code is present."""
    try:
        img_bgr = validate_and_decode_image(image_bytes)
    except ImageValidationError:
        return None
    return extract_ocr_text_from_image(img_bgr)
