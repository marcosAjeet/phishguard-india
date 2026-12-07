"""
Analyst Feedback Loop & Live Model Evaluation Endpoints (Track 4)
"""
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import ScanFeedback, ScanHistory
from app.db.session import get_db
from app.schemas.analysis import FeedbackRequest, FeedbackResponse
from app.services.masking import mask_pii

router = APIRouter()
_feedback_lock = threading.Lock()


def _project_root() -> Path:
    return settings.BASE_DIR.parent


@router.post("/feedback", response_model=FeedbackResponse)
def submit_feedback(payload: FeedbackRequest, db: Session = Depends(get_db)):
    scan = db.query(ScanHistory).filter(ScanHistory.request_id == payload.request_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan request_id not found")

    with _feedback_lock:
        existing = db.query(ScanFeedback).filter(ScanFeedback.request_id == payload.request_id).first()
        if existing:
            raise HTTPException(status_code=409, detail="Feedback already submitted for this request_id")

        record = ScanFeedback(
            request_id=payload.request_id,
            true_label=payload.true_label.value,
            notes=mask_pii(payload.notes, max_len=500) if payload.notes else None,
        )
        try:
            db.add(record)
            db.commit()
            db.refresh(record)
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Feedback already submitted for this request_id")

        # Append PII-masked correction to active-learning ledger for Medallion ETL pickup
        project_root = _project_root()
        feedback_dir = project_root / "data" / "feedback"
        entry = {
            "request_id": payload.request_id,
            "analysis_type": scan.analysis_type,
            "masked_input": mask_pii(scan.input_preview, max_len=256),
            "original_verdict": scan.verdict,
            "true_label": payload.true_label.value,
            "scam_subtype": scan.scam_subtype,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        feedback_dir.mkdir(parents=True, exist_ok=True)
        with (feedback_dir / "corrections.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    return FeedbackResponse(
        id=record.id,
        request_id=record.request_id,
        true_label=payload.true_label,
        recorded_at=record.created_at.isoformat(),
        queued_for_retraining=True,
    )


@router.get("/evaluation")
def get_model_evaluation():
    project_root = _project_root()
    report_path = project_root / "data" / "gold" / "eval_report.json"
    if not report_path.exists():
        from ml.data_pipeline import build_medallion_datasets
        from ml.evaluate import evaluate_models

        build_medallion_datasets(project_root)
        return evaluate_models(project_root)

    return json.loads(report_path.read_text(encoding="utf-8"))
