"""
Analysis Endpoints (URL, Message, Image/QR, Batch)
Includes upload size/type validation and single-transaction batch persistence.
"""
import json
import uuid
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import ScanHistory
from app.db.session import get_db
from app.schemas.analysis import (
    AnalyzeResponse,
    BatchAnalyzeRequest,
    BatchAnalyzeResponse,
    BatchItemResult,
    ImageAnalyzeResponse,
    MessageAnalyzeRequest,
    UrlAnalyzeRequest,
)
from app.services.analyzer import analyze_image, analyze_message, analyze_url
from app.services.masking import mask_pii

router = APIRouter()


def _build_scan_record(request_id: str, analysis_type: str, raw_input: str, result) -> ScanHistory:
    return ScanHistory(
        request_id=request_id,
        analysis_type=analysis_type,
        input_hash=result.input_hash,
        input_preview=mask_pii(raw_input),
        verdict=result.verdict.value,
        risk_score=result.risk_score,
        confidence=result.confidence,
        scam_subtype=result.scam_subtype,
        brands_json=json.dumps(result.extracted_entities.brands),
        processing_time_ms=result.processing_time_ms,
    )


def _save_scan(db: Session, request_id: str, analysis_type: str, raw_input: str, result) -> None:
    db.add(_build_scan_record(request_id, analysis_type, raw_input, result))
    db.commit()


@router.post("/analyze/url", response_model=AnalyzeResponse)
def analyze_url_endpoint(payload: UrlAnalyzeRequest, db: Session = Depends(get_db)):
    if not payload.url.strip():
        raise HTTPException(status_code=422, detail="URL cannot be empty")
    req_id = str(uuid.uuid4())
    result = analyze_url(payload.url, check_threat_intel=payload.check_threat_intel)
    if payload.save_history:
        _save_scan(db, req_id, "url", payload.url, result)
    return AnalyzeResponse(request_id=req_id, result=result)


@router.post("/analyze/message", response_model=AnalyzeResponse)
def analyze_message_endpoint(payload: MessageAnalyzeRequest, db: Session = Depends(get_db)):
    if not payload.text.strip():
        raise HTTPException(status_code=422, detail="Message text cannot be empty")
    req_id = str(uuid.uuid4())
    result = analyze_message(payload.text, extract_urls=payload.extract_urls)
    if payload.save_history:
        _save_scan(db, req_id, "message", payload.text, result)
    return AnalyzeResponse(request_id=req_id, result=result)


@router.post("/analyze/image", response_model=ImageAnalyzeResponse)
async def analyze_image_endpoint(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if file.content_type and not file.content_type.startswith("image/"):
        raise HTTPException(status_code=422, detail="File must be an image (PNG, JPG, WEBP)")

    content = await file.read(settings.MAX_IMAGE_BYTES + 1)
    if not content:
        raise HTTPException(status_code=422, detail="Uploaded image file is empty")
    if len(content) > settings.MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds 5 MB limit")

    req_id = str(uuid.uuid4())
    img_out = analyze_image(content, filename=file.filename or "upload.png")
    preview = img_out["decoded_payload"] or img_out["ocr_text"] or f"[Image: {file.filename}]"
    _save_scan(db, req_id, "image", preview, img_out["result"])
    return ImageAnalyzeResponse(
        request_id=req_id,
        qr_detected=img_out["qr_detected"],
        ocr_detected=img_out["ocr_detected"],
        decoded_payload=img_out["decoded_payload"],
        ocr_text=img_out["ocr_text"],
        upi_details=img_out["upi_details"],
        result=img_out["result"],
    )


@router.post("/analyze/batch", response_model=BatchAnalyzeResponse)
def analyze_batch_endpoint(payload: BatchAnalyzeRequest, db: Session = Depends(get_db)):
    results = []
    records = []
    successful = 0
    failed = 0

    for idx, item in enumerate(payload.items):
        if item.url and item.url.strip():
            raw = item.url.strip()
            res = analyze_url(raw)
            records.append(_build_scan_record(str(uuid.uuid4()), "url", raw, res))
            results.append(BatchItemResult(index=idx, input=item.url, analysis_type="url", result=res))
            successful += 1
        elif item.message and item.message.strip():
            raw = item.message.strip()
            res = analyze_message(raw)
            records.append(_build_scan_record(str(uuid.uuid4()), "message", raw, res))
            results.append(BatchItemResult(index=idx, input=item.message, analysis_type="message", result=res))
            successful += 1
        else:
            results.append(BatchItemResult(index=idx, input="", analysis_type="url", error="Empty item"))
            failed += 1

    # Single atomic database transaction for the entire batch
    if records:
        db.add_all(records)
        db.commit()

    return BatchAnalyzeResponse(
        total=len(payload.items),
        successful=successful,
        failed=failed,
        results=results,
    )
