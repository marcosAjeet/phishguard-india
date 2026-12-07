"""
History Endpoints (Student 3 & Student 4)
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.db.models import ScanHistory
from app.db.session import get_db
from app.schemas.analysis import HistoryItem, HistoryResponse, Verdict
from app.services.masking import mask_pii

router = APIRouter()


@router.get("/history", response_model=HistoryResponse)
def list_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    analysis_type: Optional[str] = Query(None, max_length=20),
    verdict: Optional[str] = Query(None, max_length=20),
    search: Optional[str] = Query(None, max_length=200),
    db: Session = Depends(get_db),
):
    filters = []
    if analysis_type:
        filters.append(ScanHistory.analysis_type == analysis_type)
    if verdict:
        filters.append(ScanHistory.verdict == verdict)
    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        filters.append(ScanHistory.input_preview.ilike(f"%{escaped}%", escape="\\"))

    total = db.query(func.count(ScanHistory.id)).filter(*filters).scalar() or 0
    rows = (
        db.query(
            ScanHistory.id,
            ScanHistory.request_id,
            ScanHistory.analysis_type,
            ScanHistory.input_preview,
            ScanHistory.verdict,
            ScanHistory.risk_score,
            ScanHistory.scam_subtype,
            ScanHistory.created_at,
        )
        .filter(*filters)
        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = [
        HistoryItem(
            id=r.id,
            request_id=r.request_id,
            analysis_type=r.analysis_type,
            input_preview=mask_pii(r.input_preview, max_len=256),
            verdict=Verdict(r.verdict),
            risk_score=r.risk_score,
            scam_subtype=r.scam_subtype,
            created_at=r.created_at.isoformat(),
        )
        for r in rows
    ]
    return HistoryResponse(items=items, total=total, page=page, page_size=page_size)


@router.delete("/history/{item_id}")
def delete_history_item(item_id: int, db: Session = Depends(get_db)):
    row = db.query(ScanHistory).filter(ScanHistory.id == item_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="History record not found")
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": item_id}


@router.delete("/history")
def clear_history(db: Session = Depends(get_db)):
    deleted = db.query(ScanHistory).delete()
    db.commit()
    return {"cleared": True, "count": deleted}
