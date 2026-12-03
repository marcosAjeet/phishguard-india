"""
QR Code / Quishing Image Analyzer using OpenCV
"""
from typing import Optional
import numpy as np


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
