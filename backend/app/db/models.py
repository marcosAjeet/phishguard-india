"""
SQLite Scan History Model (Student 3 — Shashi Ranjan Kumar)
"""
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from app.db.base import Base


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    request_id = Column(String(64), unique=True, index=True, nullable=False)
    analysis_type = Column(String(20), nullable=False, index=True)  # url | message | image
    input_hash = Column(String(64), nullable=False, index=True)
    input_preview = Column(String(256), nullable=False)
    verdict = Column(String(20), nullable=False, index=True)  # safe | suspicious | phishing
    risk_score = Column(Integer, nullable=False)
    confidence = Column(Float, nullable=False, default=0.8)
    scam_subtype = Column(String(64), nullable=True)
    brands_json = Column(Text, nullable=True)  # JSON list of detected brands
    processing_time_ms = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
