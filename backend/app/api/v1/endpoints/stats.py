"""
SQL-Optimized Analytics & Telemetry Stats Endpoint (Database Optimizer)
Uses SQL GROUP BY, COUNT, and AVG pushdown instead of loading all rows into memory.
"""
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func
from sqlalchemy.orm import Session
from app.db.models import ScanHistory
from app.db.session import get_db
from app.schemas.analysis import StatsResponse

router = APIRouter()


@router.get("/stats", response_model=StatsResponse)
def get_stats(days: int = Query(30, ge=1, le=365), db: Session = Depends(get_db)):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).replace(tzinfo=None)
    base_filter = ScanHistory.created_at >= cutoff

    # 1. Total & average latency in a single SQL aggregate query
    total_count, avg_ms_raw = (
        db.query(func.count(ScanHistory.id), func.avg(ScanHistory.processing_time_ms))
        .filter(base_filter)
        .one()
    )

    # Fallback if window has 0 rows (e.g., seeded historical data)
    if total_count == 0:
        base_filter = ScanHistory.id.isnot(None)
        total_count, avg_ms_raw = (
            db.query(func.count(ScanHistory.id), func.avg(ScanHistory.processing_time_ms))
            .filter(base_filter)
            .one()
        )

    # 2. Verdict distribution via indexed GROUP BY (ix_scan_verdict_created)
    verdict_rows = (
        db.query(ScanHistory.verdict, func.count(ScanHistory.id))
        .filter(base_filter)
        .group_by(ScanHistory.verdict)
        .all()
    )
    verdict_counts = {v: int(c) for v, c in verdict_rows}

    # 3. Scam subtype distribution via SQL GROUP BY (exclude safe scans)
    scam_rows = (
        db.query(ScanHistory.scam_subtype, func.count(ScanHistory.id))
        .filter(
            base_filter,
            ScanHistory.verdict != "safe",
            ScanHistory.scam_subtype.isnot(None),
        )
        .group_by(ScanHistory.scam_subtype)
        .all()
    )
    scam_counts = {s: int(c) for s, c in scam_rows}

    # 4. Daily time series aggregated in SQL (single scan, conditional sums)
    day_expr = func.strftime("%Y-%m-%d", ScanHistory.created_at)
    daily_rows = (
        db.query(
            day_expr.label("day"),
            func.count(ScanHistory.id).label("total"),
            func.sum(case((ScanHistory.verdict == "phishing", 1), else_=0)).label("phishing"),
            func.sum(case((ScanHistory.verdict == "suspicious", 1), else_=0)).label("suspicious"),
            func.sum(case((ScanHistory.verdict == "safe", 1), else_=0)).label("safe"),
        )
        .filter(base_filter)
        .group_by(day_expr)
        .order_by(day_expr.asc())
        .all()
    )
    over_time = [
        {
            "date": row.day,
            "total": int(row.total or 0),
            "phishing": int(row.phishing or 0),
            "suspicious": int(row.suspicious or 0),
            "safe": int(row.safe or 0),
        }
        for row in daily_rows
    ]

    # 5. Projected column query for brands (no SELECT *, bounded to recent 1,000 rows)
    brand_counts: Counter = Counter()
    brand_rows = (
        db.query(ScanHistory.brands_json)
        .filter(
            base_filter,
            ScanHistory.verdict != "safe",
            ScanHistory.brands_json.isnot(None),
            ScanHistory.brands_json != "[]",
        )
        .order_by(ScanHistory.created_at.desc())
        .limit(1000)
        .all()
    )
    for (bjson,) in brand_rows:
        try:
            for b in json.loads(bjson):
                brand_counts[b] += 1
        except Exception:
            pass

    top_brands = [{"brand": b, "count": c} for b, c in brand_counts.most_common(8)]
    avg_ms = round(float(avg_ms_raw or 0.0), 2)

    return StatsResponse(
        total_analyses=int(total_count or 0),
        verdict_distribution=verdict_counts,
        scam_type_distribution=scam_counts,
        analyses_over_time=over_time,
        top_impersonated_brands=top_brands,
        average_processing_time_ms=avg_ms,
    )
