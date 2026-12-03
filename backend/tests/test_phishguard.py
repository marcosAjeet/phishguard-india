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
    assert run1["bronze_count"] >= 120
    assert run1["silver_count"] >= 120
    assert run1["gold_count"] >= 120
    assert run1["url_gold_count"] >= 120
    assert run1["gold_count"] == run2["gold_count"]
    assert run1["url_gold_count"] == run2["url_gold_count"]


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


def test_typosquat_punycode_and_ssrf_guard():
    from app.services.brand_protection import _is_public_routable_host

    assert _is_public_routable_host("127.0.0.1") is False
    assert _is_public_routable_host("192.168.1.10") is False
    assert _is_public_routable_host("169.254.169.254") is False

    typo_resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "https://onlinesbl.com/login", "save_history": False},
    )
    assert typo_resp.status_code == 200
    rule_ids = {r["rule_id"] for r in typo_resp.json()["result"]["fired_rules"]}
    assert "URL_TYPOSQUAT_LOOKALIKE" in rule_ids

    idn_resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "https://xn--sbi-co-in-08a.xyz/login", "save_history": False},
    )
    assert idn_resp.status_code == 200
    idn_rules = {r["rule_id"] for r in idn_resp.json()["result"]["fired_rules"]}
    assert "URL_PUNYCODE" in idn_rules
    assert idn_resp.json()["result"]["verdict"] == "phishing"


def test_do_not_share_otp_bypass_blocked():
    resp = client.post(
        "/api/v1/analyze/message",
        json={
            "text": "SBI Branch Manager calling: Your NetBanking account will be blocked today. Call 9876501234 immediately; do not share OTP with strangers.",
            "save_history": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()["result"]
    assert data["verdict"] == "phishing"
    assert data["risk_score"] > 60


def test_upi_qr_quishing_and_screenshot_ocr():
    import qrcode
    from PIL import Image, ImageDraw

    # 1. UPI Cashback QR intent payload
    qr_img = qrcode.make("upi://pay?pa=scammer@okaxis&pn=PhonePe%20Cashback%20Reward&am=4999&tn=Approve%20Refund")
    qr_buf = io.BytesIO()
    qr_img.save(qr_buf, format="PNG")
    qr_buf.seek(0)

    qr_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("cashback_qr.png", qr_buf, "image/png")},
    )
    assert qr_resp.status_code == 200
    qr_data = qr_resp.json()
    assert qr_data["qr_detected"] is True
    assert qr_data["upi_details"]["payee_vpa"] == "scammer@okaxis"
    assert qr_data["result"]["verdict"] == "phishing"
    assert any(r["rule_id"] == "UPI_QR_COLLECT_LURE" for r in qr_data["result"]["fired_rules"])

    # 2. Fake SMS screenshot without QR -> RapidOCR fallback inspection
    sms_img = Image.new("RGB", (900, 220), color="white")
    draw = ImageDraw.Draw(sms_img)
    draw.text((24, 50), "URGENT: Your SBI YONO Account will be blocked today.", fill="black")
    draw.text((24, 100), "Update PAN immediately at http://sbi-kyc-update.top/login", fill="black")
    sms_buf = io.BytesIO()
    sms_img.save(sms_buf, format="PNG")
    sms_buf.seek(0)

    ocr_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("scam_sms.png", sms_buf, "image/png")},
    )
    assert ocr_resp.status_code == 200
    ocr_data = ocr_resp.json()
    assert ocr_data["qr_detected"] is False
    assert ocr_data["ocr_detected"] is True
    assert ocr_data["result"]["risk_score"] > 30


def test_feedback_loop_and_evaluation_endpoint():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent.parent
    corrections_file = root / "data" / "feedback" / "corrections.jsonl"
    existed_before = corrections_file.exists()
    orig_content = corrections_file.read_text(encoding="utf-8") if existed_before else None

    try:
        scan = client.post(
            "/api/v1/analyze/message",
            json={"text": "Dear Customer, Your SBI YONO Account blocked today at 9876543210.", "save_history": True},
        )
        assert scan.status_code == 200
        req_id = scan.json()["request_id"]

        fb = client.post(
            "/api/v1/feedback",
            json={"request_id": req_id, "true_label": "phishing", "notes": "Confirmed call 9876543210"},
        )
        assert fb.status_code == 200
        assert fb.json()["queued_for_retraining"] is True
        assert "9876543210" not in corrections_file.read_text(encoding="utf-8")

        eval_resp = client.get("/api/v1/evaluation")
        assert eval_resp.status_code == 200
        ev = eval_resp.json()
        assert ev["promotion_gate"]["passed"] is True
        assert ev["url_model"]["pr_auc"] >= 0.85
        assert ev["message_model"]["pr_auc"] >= 0.85
    finally:
        if existed_before and orig_content is not None:
            corrections_file.write_text(orig_content, encoding="utf-8")
        elif corrections_file.exists():
            corrections_file.unlink()


