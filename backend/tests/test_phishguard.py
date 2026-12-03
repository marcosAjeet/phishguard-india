"""
PhishGuard India — Unit, Security, Reliability & API Integration Tests
"""
import io
from fastapi.testclient import TestClient
from app.core.middleware import InMemoryRateLimiter, rate_limiter
from app.main import app
from app.services.masking import hash_input, mask_pii

client = TestClient(app)


def test_health_and_security_headers():
    resp = client.get("/health", headers={"X-Request-ID": "req-health-1"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert resp.headers["X-Request-ID"] == "req-health-1"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_official_indian_bank_domain_is_safe():
    resp = client.post("/api/v1/analyze/url", json={"url": "https://onlinesbi.sbi.bank.in/", "save_history": False})
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] == "safe"
    assert res["risk_score"] == 0
    assert res["official_brand_verified"] is True


def test_official_gov_domain_is_safe():
    resp = client.post("/api/v1/analyze/url", json={"url": "https://www.incometax.gov.in/", "save_history": False})
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] == "safe"
    assert res["risk_score"] == 0


def test_raw_ip_phishing_url_detected():
    resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "http://192.168.45.12/sbi-kyc-login/verify", "save_history": False},
    )
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] == "phishing"
    assert res["risk_score"] >= 61
    assert "URL_RAW_IP" in {r["rule_id"] for r in res["fired_rules"]}


def test_lookalike_xyz_url_flagged():
    resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "https://indiapost-parcel-tracking.xyz/status", "save_history": False},
    )
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] in ("suspicious", "phishing")
    assert res["risk_score"] >= 31


def test_empty_url_returns_422():
    resp = client.post("/api/v1/analyze/url", json={"url": ""})
    assert resp.status_code == 422


def test_scam_kyc_message_detected():
    msg = "Dear Customer, Your SBI YONO Account will be blocked today. Update PAN at http://sbi-kyc-update.top/login"
    resp = client.post("/api/v1/analyze/message", json={"text": msg, "save_history": True})
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] == "phishing"
    assert res["risk_score"] >= 61
    assert res["scam_subtype"] == "kyc_bank_block"


def test_genuine_otp_message_is_safe():
    msg = "842910 is your OTP for SBI NetBanking login. Valid for 5 minutes. Do not share OTP with anyone."
    resp = client.post("/api/v1/analyze/message", json={"text": msg, "save_history": False})
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] == "safe"
    assert res["risk_score"] <= 30


def test_batch_analysis_single_transaction():
    resp = client.post(
        "/api/v1/analyze/batch",
        json={
            "items": [
                {"url": "https://onlinesbi.sbi.bank.in/"},
                {"message": "Electricity power will be disconnected tonight at 9:30 PM. Call 9876543210."},
                {"url": ""},
            ]
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 3
    assert data["successful"] == 2
    assert data["failed"] == 1


def test_image_upload_validation_and_size_limit():
    # Reject non-image MIME type
    bad = client.post(
        "/api/v1/analyze/image",
        files={"file": ("test.txt", io.BytesIO(b"hello"), "text/plain")},
    )
    assert bad.status_code == 422

    # Reject oversized image (> 5 MB)
    oversized = client.post(
        "/api/v1/analyze/image",
        files={"file": ("big.png", io.BytesIO(b"0" * (5 * 1024 * 1024 + 10)), "image/png")},
    )
    assert oversized.status_code == 413


def test_compat_aliases_and_history_stats():
    r1 = client.post("/analyze-url", json={"url": "https://accounts.google.com/signin"})
    assert r1.status_code == 200
    r2 = client.post("/analyze-text", json={"text": "Electricity power will be disconnected tonight at 9:30 PM. Call 9876543210."})
    assert r2.status_code == 200
    hist = client.get("/api/v1/history")
    assert hist.status_code == 200
    assert hist.json()["total"] >= 1
    stats = client.get("/api/v1/stats")
    assert stats.status_code == 200
    assert stats.json()["total_analyses"] >= 1


def test_rate_limiter_enforces_429(monkeypatch):
    small_limiter = InMemoryRateLimiter(max_requests=2, window_seconds=60)
    monkeypatch.setattr("app.core.middleware.rate_limiter", small_limiter)
    assert client.post("/api/v1/analyze/url", json={"url": "https://sbi.co.in", "save_history": False}).status_code == 200
    assert client.post("/api/v1/analyze/url", json={"url": "https://sbi.co.in", "save_history": False}).status_code == 200
    blocked = client.post("/api/v1/analyze/url", json={"url": "https://sbi.co.in", "save_history": False})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    rate_limiter.reset()


def test_pii_masking_and_hash():
    masked = mask_pii("Call 9876543210 or email test@example.com or pay ajeet@oksbi OTP: 482910")
    assert "9876543210" not in masked
    assert "test@example.com" not in masked
    assert "ajeet@oksbi" not in masked
    assert "482910" not in masked
    assert len(hash_input("https://sbi.co.in")) == 64


def test_medallion_pipeline_idempotency():
    from pathlib import Path
    from ml.data_pipeline import build_medallion_datasets

    root = Path(__file__).resolve().parent.parent.parent
    run1 = build_medallion_datasets(root)
    run2 = build_medallion_datasets(root)
    assert run1["bronze_count"] == 30
    assert run1["silver_count"] == 30
    assert run1["gold_count"] == 30
    assert run1["gold_count"] == run2["gold_count"]


def test_db_backup_and_restore_drill(tmp_path):
    from pathlib import Path
    from app.core.config import settings
    from app.db.backup import backup_and_verify_restore

    db_file = Path(settings.DATABASE_URL.replace("sqlite:///", ""))
    report = backup_and_verify_restore(db_file, tmp_path / "backups")
    assert report["verified"] is True
    assert report["integrity_check"] == "ok"
    assert report["restored_rows"] == report["source_rows"]
    assert report["rto_ms"] >= 0

