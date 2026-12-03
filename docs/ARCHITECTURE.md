# System Architecture Specification — PhishGuard India

## High-Level Architecture
- **Architecture Pattern:** Modular Monolith (FastAPI backend + React SPA frontend)
- **Communication Pattern:** REST over JSON (OpenAPI 3.1 auto-generated at `/docs` & `/openapi.json`)
- **Data Pattern:** Traditional CRUD + PII-Masked Audit Log (`scan_history`)
- **Deployment Pattern:** Container / PaaS (Render Web Service + Static CDN / Vercel)
- **API Contract:** OpenAPI 3.1 (`/api/v1/*` + legacy compatibility aliases `/analyze-url`, `/analyze-text`, `/history`)
- **Migration Strategy:** Expand-and-contract (`init_db` additive schema + composite indexes; clean path to Alembic + PostgreSQL)
- **Reliability Pattern:** Sliding-window rate limiting (`429` + `Retry-After`), 5 MB upload ceiling (`413`), atomic single-transaction batch inserts, static-only URL parsing (zero outbound SSRF/fetches)
- **Observability Pattern:** Structured JSON logging (`structlog`) with `X-Request-ID` correlation headers and latency telemetry (`duration_ms`)

---

## Service Decomposition

### 1. API & Edge Gateway Layer (`backend/app/main.py`, `backend/app/core/middleware.py`)
- **`ObservabilityAndSecurityMiddleware`**:
  - Propagates or generates `X-Request-ID` on every request/response.
  - Emits structured access logs (`request_id`, `method`, `path`, `status_code`, `duration_ms`).
  - Attaches defense-in-depth headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`).
  - Enforces per-client sliding-window rate limits on `/api/v1/analyze*` and `/analyze-*` endpoints (`120 req / 60s`).
- **Global Exception Envelope**: Standardizes unhandled `500` errors with `{"error": {"code", "message", "request_id"}}` without leaking internal tracebacks.

### 2. Hybrid Detection & ML Pipeline (`backend/app/services/`)
- **URL Engine (`url_analyzer.py`, `brand_protection.py`)**: Static lexical inspection (no external HTTP calls), `.bank.in`/`.gov.in`/`.sbi` institutional trust registry, JPCERT/URLhaus indicator cache, and Random Forest classifier (`0.65 * rules + 0.35 * ml`).
- **NLP Engine (`message_analyzer.py`, `ml_models.py`)**: Hinglish-aware normalization, 3-bucket Indian scam trigger lists (Urgency, Threats, Lures), entity extraction, and TF-IDF + Logistic Regression classification across 11 Indian fraud categories.
- **QR / Quishing Vision (`image_analyzer.py`)**: Bounded 5 MB image decode via OpenCV `QRCodeDetector`, routing decoded URLs/text through the detection pipeline.
- **Privacy Layer (`masking.py`)**: Masks phone numbers, emails, OTPs, and UPI handles before DB persistence and computes deterministic SHA-256 input digests.

---

## Database Architecture (`backend/app/db/`)

### `scan_history` Schema & Indexes
```sql
CREATE TABLE scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id VARCHAR(64) NOT NULL UNIQUE,
    analysis_type VARCHAR(20) NOT NULL,
    input_hash VARCHAR(64) NOT NULL,
    input_preview VARCHAR(256) NOT NULL,
    verdict VARCHAR(20) NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence FLOAT NOT NULL DEFAULT 0.8,
    scam_subtype VARCHAR(64),
    brands_json TEXT,
    processing_time_ms INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);

CREATE INDEX ix_scan_verdict_created ON scan_history(verdict, created_at);
CREATE INDEX ix_scan_type_created ON scan_history(analysis_type, created_at);
```

- **SQLite Concurrency Tuning:** Enables `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA foreign_keys=ON` on connect.
- **Batch Persistence Optimization:** `/api/v1/analyze/batch` batches up to 1,000 `ScanHistory` rows into a single atomic `db.add_all()` + `db.commit()` transaction.

---

## Scaling Path (10x Load)
1. **Database:** Swap `DATABASE_URL` from SQLite WAL to PostgreSQL with connection pooling (`pool_size=20`, `max_overflow=10`).
2. **Rate Limiter & Threat Cache:** Move `InMemoryRateLimiter` and `trusted_domains.json` lookup to Redis for multi-worker/multi-replica horizontal scaling.
3. **Async Queue for Large Batches:** Offload >500-item batch CSV jobs to a background worker (Celery/ARQ) with status polling.

---

## Service Level Objectives (SLOs)
- **p95 Analysis Latency:** `< 200 ms` (observed `< 50 ms` for URL & message inference).
- **Security Posture:** Zero SSRF exposure (static URL parsing only), PII masked at rest, bounded upload memory (`5 MB`).
