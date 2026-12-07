"""
PhishGuard India — API & Analysis Pydantic Schemas
"""
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Verdict(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FiredRule(BaseModel):
    rule_id: str
    name: str
    severity: Severity
    weight: float
    description: str
    matched_value: Optional[str] = None


class FeatureContribution(BaseModel):
    feature: str
    value: Any
    contribution: float
    description: str


class ExtractedEntities(BaseModel):
    urls: List[str] = Field(default_factory=list)
    phone_numbers: List[str] = Field(default_factory=list)
    email_addresses: List[str] = Field(default_factory=list)
    money_amounts: List[str] = Field(default_factory=list)
    brands: List[str] = Field(default_factory=list)
    otps: List[str] = Field(default_factory=list)


class AdviceItem(BaseModel):
    action: str
    description: str
    priority: int


class ThreatIntelMatch(BaseModel):
    match_type: str
    feed: str
    confidence: float
    indicator: str


class XAIAttributionItem(BaseModel):
    name: str
    category: str  # "threat" or "trust"
    impact: float
    description: str
    evidence: Optional[str] = None


class AnalysisResult(BaseModel):
    verdict: Verdict
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    analysis_type: str  # "url", "message", "image"
    input_hash: str
    fired_rules: List[FiredRule] = Field(default_factory=list)
    top_features: List[FeatureContribution] = Field(default_factory=list)
    extracted_entities: ExtractedEntities = Field(default_factory=ExtractedEntities)
    scam_subtype: Optional[str] = None
    advice: List[AdviceItem] = Field(default_factory=list)
    processing_time_ms: int = 0
    model_version: str = "2.5.0-hybrid"
    threat_intel_match: Optional[ThreatIntelMatch] = None
    quishing_detected: bool = False
    favicon_brand_mismatch: bool = False
    official_brand_verified: bool = False
    verified_brand_name: Optional[str] = None
    xai_attribution: List[XAIAttributionItem] = Field(default_factory=list)


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    check_threat_intel: bool = True
    save_history: bool = True


class MessageAnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10000)
    extract_urls: bool = True
    save_history: bool = True


class AnalyzeResponse(BaseModel):
    request_id: str
    result: AnalysisResult


class ImageAnalyzeResponse(BaseModel):
    request_id: str
    qr_detected: bool
    ocr_detected: bool = False
    decoded_payload: Optional[str] = None
    ocr_text: Optional[str] = None
    upi_details: Optional[Dict[str, Any]] = None
    result: AnalysisResult


class BatchItemRequest(BaseModel):
    url: Optional[str] = Field(None, max_length=2048)
    message: Optional[str] = Field(None, max_length=10000)


class BatchAnalyzeRequest(BaseModel):
    items: List[BatchItemRequest] = Field(..., min_length=1, max_length=1000)


class BatchItemResult(BaseModel):
    index: int
    input: str
    analysis_type: str
    result: Optional[AnalysisResult] = None
    error: Optional[str] = None


class BatchAnalyzeResponse(BaseModel):
    total: int
    successful: int
    failed: int
    results: List[BatchItemResult]


class HistoryItem(BaseModel):
    id: int
    request_id: str
    analysis_type: str
    input_preview: str
    verdict: Verdict
    risk_score: int
    scam_subtype: Optional[str] = None
    created_at: str


class HistoryResponse(BaseModel):
    items: List[HistoryItem]
    total: int
    page: int
    page_size: int


class StatsResponse(BaseModel):
    total_analyses: int
    verdict_distribution: Dict[str, int]
    scam_type_distribution: Dict[str, int]
    analyses_over_time: List[Dict[str, Any]]
    top_impersonated_brands: List[Dict[str, Any]]
    average_processing_time_ms: float


class FeedbackRequest(BaseModel):
    request_id: str = Field(..., min_length=4, max_length=64)
    true_label: Verdict
    notes: Optional[str] = Field(None, max_length=500)


class FeedbackResponse(BaseModel):
    id: int
    request_id: str
    true_label: Verdict
    recorded_at: str
    queued_for_retraining: bool = True
