"""
SQLite Scan History Model with Composite Indexes
"""
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Index, Integer, String, Text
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

    __table_args__ = (
        Index("ix_scan_verdict_created", "verdict", "created_at"),
        Index("ix_scan_type_created", "analysis_type", "created_at"),
    )


class ScanFeedback(Base):
    __tablename__ = "scan_feedback"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    request_id = Column(String(64), unique=True, index=True, nullable=False)
    true_label = Column(String(20), nullable=False)  # safe | suspicious | phishing
    notes = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
