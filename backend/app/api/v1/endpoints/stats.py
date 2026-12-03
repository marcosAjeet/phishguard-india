"""
Analytics & Telemetry Stats Endpoint
"""
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.db.models import ScanHistory
from app.db.session import get_db
from app.schemas.analysis import StatsResponse

router = APIRouter()


@router.get("/stats", response_model=StatsResponse)
def get_stats(days: int = Query(30, ge=1, le=365), db: Session = Depends(get_db)):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    rows = db.query(ScanHistory).filter(ScanHistory.created_at >= cutoff.replace(tzinfo=None)).all()
    if not rows:
        rows = db.query(ScanHistory).all()

    verdict_counts = Counter(r.verdict for r in rows)
    scam_counts = Counter(r.scam_subtype for r in rows if r.scam_subtype)

    daily = defaultdict(lambda: {"total": 0, "phishing": 0, "suspicious": 0, "safe": 0})
    brand_counts = Counter()
    total_ms = 0

    for r in rows:
        day_key = r.created_at.strftime("%Y-%m-%d")
        daily[day_key]["total"] += 1
        if r.verdict in daily[day_key]:
            daily[day_key][r.verdict] += 1
        total_ms += r.processing_time_ms or 0
        if r.brands_json:
            try:
                for b in json.loads(r.brands_json):
                    brand_counts[b] += 1
            except Exception:
                pass

    over_time = [{"date": k, **v} for k, v in sorted(daily.items())]
    top_brands = [{"brand": b, "count": c} for b, c in brand_counts.most_common(8)]
    avg_ms = round(total_ms / len(rows), 2) if rows else 0.0

    return StatsResponse(
        total_analyses=len(rows),
        verdict_distribution=dict(verdict_counts),
        scam_type_distribution=dict(scam_counts),
        analyses_over_time=over_time,
        top_impersonated_brands=top_brands,
        average_processing_time_ms=avg_ms,
    )
