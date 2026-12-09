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


def test_medallion_pipeline_idempotency(tmp_path):
    import shutil
    from pathlib import Path
    from ml.data_pipeline import build_medallion_datasets

    repo_root = Path(__file__).resolve().parent.parent.parent
    work_root = tmp_path / "medallion_work"
    shutil.copytree(repo_root / "data" / "samples", work_root / "data" / "samples")

    run1 = build_medallion_datasets(work_root)
    run2 = build_medallion_datasets(work_root)
    assert run1["bronze_count"] >= 1700
    assert run1["silver_count"] >= 1700
    assert run1["gold_count"] >= 1700
    assert run1["url_gold_count"] >= 120
    assert run1["gold_count"] == run2["gold_count"]
    assert run1["url_gold_count"] == run2["url_gold_count"]
    assert (work_root / "data" / "gold" / "training_messages.csv").exists()
    assert (work_root / "data" / "gold" / "training_urls.csv").exists()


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


def test_m1_official_indian_urls_and_path_fp_fix():
    safe_urls = [
        "https://www.amazon.in/",
        "https://www.flipkart.com/",
        "https://www.bluedart.com/",
        "https://www.delhivery.com/",
        "https://razorpay.com/upi/",
        "https://www.bescom.co.in/",
        "https://www.mahadiscom.in/",
        "https://www.tatapower.com/",
        "https://www.iglonline.net/",
        "https://www.airtel.in/",
        "https://www.jio.com/",
        "https://cred.club/",
        "https://groww.in/",
        "https://licindia.in/",
        "https://www.rbi.org.in/",
        "https://www.sebi.gov.in/",
        "https://www.epfindia.gov.in/",
        "https://www.passportindia.gov.in/",
        "https://google.com/",
        "https://accounts.google.com/signin",
    ]
    for url in safe_urls:
        resp = client.post("/api/v1/analyze/url", json={"url": url, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["verdict"] == "safe", f"False positive on {url}: {res['risk_score']}"
        assert res["risk_score"] <= 30
        assert res["official_brand_verified"] is True


def test_m1_ugc_hosts_userinfo_http_and_xai_rules():
    # UGC hosts must never be force-whitelisted via google.com
    for ugc_url in [
        "https://sites.google.com/view/sbi-kyc-update",
        "https://docs.google.com/forms/d/e/1FAIpQLSc/viewform",
        "https://drive.google.com/file/d/12345/view",
        "https://storage.googleapis.com/kyc-update/sbi.html",
    ]:
        resp = client.post("/api/v1/analyze/url", json={"url": ugc_url, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["official_brand_verified"] is False
        assert res["risk_score"] >= 31
        assert "URL_UGC_HOSTED_CONTENT" in {r["rule_id"] for r in res["fired_rules"]}
        assert any(x["name"] == "Shared / UGC Hosting" for x in res["xai_attribution"])

    # @ userinfo spoofing must be flagged and never receive official trust
    for at_url in [
        "https://sbi.co.in@evil.com/login",
        "https://evil.com@sbi.co.in/login",
        "https://user@evil.com/",
    ]:
        resp = client.post("/api/v1/analyze/url", json={"url": at_url, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["official_brand_verified"] is False
        assert res["risk_score"] >= 45
        assert "URL_AT_SYMBOL" in {r["rule_id"] for r in res["fired_rules"]}
        assert any(x["name"] == "Deceptive '@' Userinfo" for x in res["xai_attribution"])

    # Social handle in path is not @ userinfo
    medium_resp = client.post("/api/v1/analyze/url", json={"url": "https://medium.com/@author", "save_history": False})
    assert medium_resp.status_code == 200
    assert "URL_AT_SYMBOL" not in {r["rule_id"] for r in medium_resp.json()["result"]["fired_rules"]}

    # Explicit http:// on an official domain must not force score=0 and must warn URL_NO_HTTPS
    http_resp = client.post("/api/v1/analyze/url", json={"url": "http://onlinesbi.sbi.bank.in/", "save_history": False})
    assert http_resp.status_code == 200
    http_res = http_resp.json()["result"]
    assert http_res["risk_score"] > 0
    assert "URL_NO_HTTPS" in {r["rule_id"] for r in http_res["fired_rules"]}

    # XAI entries emitted for long/dotted/hyphenated URLs + multi-level risky TLD feature
    long_url = "https://a.b.c.d.evil-kyc-portal-verify.co.xyz/" + ("x" * 60)
    xai_resp = client.post("/api/v1/analyze/url", json={"url": long_url, "save_history": False})
    assert xai_resp.status_code == 200
    xai_res = xai_resp.json()["result"]
    rule_ids = {r["rule_id"] for r in xai_res["fired_rules"]}
    assert {"URL_MANY_DOTS", "URL_LONG_LENGTH", "URL_MANY_HYPHENS", "URL_RISKY_TLD"} <= rule_ids
    xai_names = {x["name"] for x in xai_res["xai_attribution"]}
    assert {"Deep Subdomain Nesting", "Unusually Long URL", "Multiple Domain Hyphens"} <= xai_names

    from app.services.ml_models import URL_FEATURE_NAMES, extract_url_features

    feats = extract_url_features("http://bad.co.xyz/login")
    assert len(feats) == len(URL_FEATURE_NAMES) == 18
    assert feats[URL_FEATURE_NAMES.index("has_risky_tld")] == 1.0


def test_m1_message_nlp_safe_and_hinglish_scam_cases():
    safe_messages = [
        "842910 is your OTP for SBI NetBanking login. Never share your OTP with anyone. Helpline: 18002026161",
        "HDFC Bank: 319402 is your One Time Password for txn of Rs. 2,500. Pls do not share with anyone.",
        "ICICI Bank: OTP for login is 774120. If not initiated by you, call 18002026161.",
        "BlueDart: Your shipment AW123456 will be delivered today. Track at https://www.bluedart.com/tracking",
        "Delhivery: Your package is out for delivery today. Track: https://www.delhivery.com/track",
    ]
    for msg in safe_messages:
        resp = client.post("/api/v1/analyze/message", json={"text": msg, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["verdict"] == "safe", f"False positive on safe SMS ({res['risk_score']}): {msg}"
        assert res["risk_score"] <= 30

    scam_cases = [
        ("Aapka S B I k h a t a aaj b a n d ho jayga, turant K.Y.C update kare p4n card daalkar", "kyc_bank_block"),
        ("URGENT: Your electrcity power will be disconected tonite at 9 PM. Pay bijli bill immediately", "electricity_bill"),
        ("CBI Cyber Police: Digital arest warrant issued against your Aadhaar for illegal calls. Stay on camera on Skype or pay fine immediately.", "digital_arrest"),
        ("TRAI notice: your mobile SIM will be blocked within 2 hours due to illegal calls. Press 9 to speak to cyber police.", "digital_arrest"),
    ]
    for msg, expected_subtype in scam_cases:
        resp = client.post("/api/v1/analyze/message", json={"text": msg, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["risk_score"] >= 31, f"False negative on scam ({res['risk_score']}): {msg}"
        assert res["verdict"] in ("suspicious", "phishing")
        assert res["scam_subtype"] == expected_subtype


def test_m1_pii_masking_comprehensive():
    raw = (
        "842910 is your OTP. Call 18002026161 or +91 98765 43210, "
        "pay 9876543210@sbi or user@icici, Aadhaar 1234 5678 9012, "
        "Aadhaar no: 123456789012, PAN ABCDE1234F, Ref No 633812345678, "
        "contact @hr_desk"
    )
    masked = mask_pii(raw, max_len=500)
    assert "842910" not in masked
    assert "98765 43210" not in masked
    assert "9876543210@sbi" not in masked
    assert "user@icici" not in masked
    assert "1234 5678 9012" not in masked
    assert "123456789012" not in masked
    assert "ABCDE1234F" not in masked
    assert "18002026161" in masked
    assert "633812345678" in masked
    assert "@hr_desk" in masked
    assert mask_pii(masked, max_len=500) == masked


def test_m1_image_upload_hardening_and_hinglish_qr():
    import qrcode
    from PIL import Image

    # 1. Reject SVG
    svg_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("xss.svg", io.BytesIO(b"<svg onload=alert(1)></svg>"), "image/svg+xml")},
    )
    assert svg_resp.status_code == 422

    # 2. Reject empty Content-Type with non-image bytes
    empty_ct = client.post(
        "/api/v1/analyze/image",
        files={"file": ("bad.bin", io.BytesIO(b"not an image"), "")},
    )
    assert empty_ct.status_code == 422

    # 3. Reject corrupted PNG bytes with image/png Content-Type
    bad_png = client.post(
        "/api/v1/analyze/image",
        files={"file": ("bad.png", io.BytesIO(b"not a png at all"), "image/png")},
    )
    assert bad_png.status_code == 422

    # 4. Reject truncated PNG header
    trunc_png = client.post(
        "/api/v1/analyze/image",
        files={"file": ("trunc.png", io.BytesIO(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00"), "image/png")},
    )
    assert trunc_png.status_code == 422

    # 5. Reject decompression bomb (> 25 MP, < 5 MB compressed)
    bomb_img = Image.new("1", (6000, 6000), color=1)
    bomb_buf = io.BytesIO()
    bomb_img.save(bomb_buf, format="PNG")
    bomb_buf.seek(0)
    assert len(bomb_buf.getvalue()) < 5 * 1024 * 1024
    bomb_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("bomb.png", bomb_buf, "image/png")},
    )
    assert bomb_resp.status_code == 422

    # 6. Allow safe >2048px dimension under 25 MP (3000x3000 = 9 MP) and downscale
    qr_base = qrcode.make("https://onlinesbi.sbi.bank.in/").get_image().convert("RGB").resize((3000, 3000))
    large_buf = io.BytesIO()
    qr_base.save(large_buf, format="PNG")
    large_buf.seek(0)
    large_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("large_safe.png", large_buf, "image/png")},
    )
    assert large_resp.status_code == 200
    assert large_resp.json()["qr_detected"] is True
    assert large_resp.json()["result"]["verdict"] == "safe"

    # 7. Hinglish UPI QR lure flagged
    hinglish_qr = qrcode.make("upi://pay?pa=9876543210@sbi&pn=Bijli%20Adhikari&am=1500&tn=Bijli%20Bill%20Turant")
    h_buf = io.BytesIO()
    hinglish_qr.save(h_buf, format="PNG")
    h_buf.seek(0)
    h_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("bijli_qr.png", h_buf, "image/png")},
    )
    assert h_resp.status_code == 200
    h_data = h_resp.json()
    assert h_data["qr_detected"] is True
    assert h_data["result"]["verdict"] == "phishing"
    assert "UPI_QR_COLLECT_LURE" in {r["rule_id"] for r in h_data["result"]["fired_rules"]}

    # 8. Valid merchant @paytm QR stays safe ("pay" excluded)
    merchant_qr = qrcode.make("upi://pay?pa=chaipoint@paytm&pn=Chai%20Point&am=50&tn=Tea")
    m_buf = io.BytesIO()
    merchant_qr.save(m_buf, format="PNG")
    m_buf.seek(0)
    m_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("merchant_qr.png", m_buf, "image/png")},
    )
    assert m_resp.status_code == 200
    assert m_resp.json()["result"]["verdict"] == "safe"

    # 9. Schemeless domain QR routed to URL analyzer
    schemeless_qr = qrcode.make("sbi-kyc-update.top/login")
    s_buf = io.BytesIO()
    schemeless_qr.save(s_buf, format="PNG")
    s_buf.seek(0)
    s_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("schemeless_qr.png", s_buf, "image/png")},
    )
    assert s_resp.status_code == 200
    assert s_resp.json()["qr_detected"] is True
    assert s_resp.json()["result"]["verdict"] == "phishing"


def test_m1_batch_limits_and_redirect_rescoring(monkeypatch):
    # Batch schema limits without min_length
    over_url = client.post("/api/v1/analyze/batch", json={"items": [{"url": "https://a.com/" + ("x" * 2050)}]})
    assert over_url.status_code == 422

    over_msg = client.post("/api/v1/analyze/batch", json={"items": [{"message": "a" * 10001}]})
    assert over_msg.status_code == 422

    # Batch disables redirect resolution
    calls = []

    def fake_resolve(url: str, max_hops: int = 3, timeout: float = 1.0):
        calls.append(url)
        return "http://sbi-kyc-update.top/login"

    monkeypatch.setattr("app.services.url_analyzer.resolve_safe_redirect", fake_resolve)
    batch_resp = client.post("/api/v1/analyze/batch", json={"items": [{"url": "https://bit.ly/3xYzAbc"}]})
    assert batch_resp.status_code == 200
    assert calls == []

    # Single URL scan resolves redirect and re-scores destination phishing URL
    single_resp = client.post("/api/v1/analyze/url", json={"url": "https://bit.ly/3xYzAbc", "save_history": False})
    assert single_resp.status_code == 200
    single_res = single_resp.json()["result"]
    assert len(calls) == 1
    assert single_res["verdict"] == "phishing"
    assert single_res["risk_score"] >= 90
    assert "THREAT_INTEL_HIT" in {r["rule_id"] for r in single_res["fired_rules"]}

    # resolve_safe_redirect returns None when there is no redirect (even for schemeless URLs)
    from app.services import brand_protection

    class _FakeResp:
        status_code = 200
        headers = {}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def head(self, url):
            return _FakeResp()

    monkeypatch.setattr(brand_protection, "_is_public_routable_host", lambda host: True)
    monkeypatch.setattr(brand_protection.httpx, "Client", _FakeClient)
    assert brand_protection.resolve_safe_redirect("example.com/path") is None


def test_m1_isolated_db_stats_history_like_feedback_dedup(tmp_path):
    from pathlib import Path
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db.base import Base
    from app.db.models import ScanHistory
    from app.db.session import get_db

    test_db = tmp_path / "isolated_m1.db"
    iso_engine = create_engine(f"sqlite:///{test_db.as_posix()}", connect_args={"check_same_thread": False})
    IsoSession = sessionmaker(autocommit=False, autoflush=False, bind=iso_engine)
    Base.metadata.create_all(bind=iso_engine)

    def override_get_db():
        db = IsoSession()
        try:
            yield db
        finally:
            db.close()

    repo_root = Path(__file__).resolve().parent.parent.parent
    corrections_file = repo_root / "data" / "feedback" / "corrections.jsonl"
    existed_before = corrections_file.exists()
    orig_content = corrections_file.read_text(encoding="utf-8") if existed_before else None

    app.dependency_overrides[get_db] = override_get_db
    try:
        # Safe official scan must NOT appear in top_impersonated_brands
        safe_scan = client.post("/api/v1/analyze/url", json={"url": "https://www.sbi.co.in/", "save_history": True})
        assert safe_scan.status_code == 200
        stats_resp = client.get("/api/v1/stats")
        assert stats_resp.status_code == 200
        assert stats_resp.json()["top_impersonated_brands"] == []

        # Phishing brand impersonation DOES appear in top_impersonated_brands
        phish_scan = client.post(
            "/api/v1/analyze/url",
            json={"url": "http://hdfc-kyc-verify.xyz/auth", "save_history": True},
        )
        assert phish_scan.status_code == 200
        req_id = phish_scan.json()["request_id"]
        stats_resp2 = client.get("/api/v1/stats")
        assert stats_resp2.status_code == 200
        assert any(b["brand"] == "HDFC" for b in stats_resp2.json()["top_impersonated_brands"])

        # History LIKE wildcard escaping & defense-in-depth PII masking on legacy DB rows
        with IsoSession() as db:
            db.add(
                ScanHistory(
                    request_id="legacy-raw-pii-row",
                    analysis_type="message",
                    input_hash="h" * 64,
                    input_preview="Call 9876543210 for 100% cashback_offer",
                    verdict="phishing",
                    risk_score=80,
                    confidence=0.9,
                    brands_json="[]",
                    processing_time_ms=5,
                )
            )
            db.commit()

        pct_hist = client.get("/api/v1/history", params={"search": "%"})
        assert pct_hist.status_code == 200
        assert pct_hist.json()["total"] == 1
        assert "9876543210" not in pct_hist.json()["items"][0]["input_preview"]

        und_hist = client.get("/api/v1/history", params={"search": "_"})
        assert und_hist.status_code == 200
        assert und_hist.json()["total"] == 1

        too_long_search = client.get("/api/v1/history", params={"search": "a" * 201})
        assert too_long_search.status_code == 422

        # Duplicate feedback returns 409 and only appends 1 line
        fb1 = client.post("/api/v1/feedback", json={"request_id": req_id, "true_label": "phishing"})
        assert fb1.status_code == 200
        fb2 = client.post("/api/v1/feedback", json={"request_id": req_id, "true_label": "phishing"})
        assert fb2.status_code == 409
    finally:
        app.dependency_overrides.clear()
        iso_engine.dispose()
        if existed_before and orig_content is not None:
            corrections_file.write_text(orig_content, encoding="utf-8")
        elif corrections_file.exists():
            corrections_file.unlink()


def test_m1_rate_limiter_bounds_cors_and_sqlite_pragmas():
    from sqlalchemy import text
    from app.db.session import engine

    # Rate limiter LRU eviction & batch cost
    limiter = InMemoryRateLimiter(max_requests=5, window_seconds=60, max_buckets=3)
    for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"):
        assert limiter.allow(ip)[0] is True
    assert len(limiter._buckets) <= 3
    assert limiter.allow("10.0.0.4", cost=4)[0] is True
    assert limiter.allow("10.0.0.4", cost=1)[0] is False

    # Hardened CORS preflight
    allowed_pre = client.options(
        "/api/v1/analyze/url",
        headers={
            "Origin": "http://127.0.0.1:3000",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert allowed_pre.status_code == 200
    assert allowed_pre.headers.get("access-control-allow-origin") == "http://127.0.0.1:3000"
    assert "*" not in (allowed_pre.headers.get("access-control-allow-methods") or "")

    disallowed_pre = client.options(
        "/api/v1/analyze/url",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in disallowed_pre.headers

    # SQLite pragmas
    with engine.connect() as conn:
        busy = conn.execute(text("PRAGMA busy_timeout;")).scalar()
        journal = conn.execute(text("PRAGMA journal_mode;")).scalar()
        assert int(busy) == 5000
        assert str(journal).lower() == "wal"


def test_m1_r2_pii_masking_trailing_period_upi_and_long_prefix_otp():
    assert mask_pii("Send money to fraud@okicici. Immediately!") == "Send money to [UPI_ID]. Immediately!"
    assert mask_pii("Pay fraud@ybl, or fraud2@sbi.") == "Pay [UPI_ID], or [UPI_ID]."
    assert mask_pii("Email user@gmail.com.") == "Email [EMAIL]."
    assert mask_pii("551122 is your HDFC Bank NetBanking OTP.") == "[OTP] is your HDFC Bank NetBanking OTP."
    assert mask_pii(mask_pii("Send money to fraud@okicici.")) == mask_pii("Send money to fraud@okicici.")


def test_m1_r2_message_nlp_advisory_schemeless_today_and_spaced_obfuscation():
    # Genuine advisory stays Safe
    genuine = client.post(
        "/api/v1/analyze/message",
        json={
            "text": "842910 is your OTP for SBI NetBanking login. Never share your OTP with anyone.",
            "save_history": False,
        },
    )
    assert genuine.status_code == 200
    assert genuine.json()["result"]["verdict"] == "safe"
    assert genuine.json()["result"]["risk_score"] <= 30

    # OTP/KYC solicitation bypass blocked
    otp_kyc_bypass = client.post(
        "/api/v1/analyze/message",
        json={
            "text": "Never share your OTP with anyone. Reply with your OTP to complete SBI KYC verification.",
            "save_history": False,
        },
    )
    assert otp_kyc_bypass.status_code == 200
    res1 = otp_kyc_bypass.json()["result"]
    assert res1["risk_score"] >= 31
    assert res1["verdict"] in ("suspicious", "phishing")
    assert "MSG_GENUINE_ADVISORY" not in {r["rule_id"] for r in res1["fired_rules"]}

    # Advisory + schemeless phishing URL blocked
    schemeless_bypass = client.post(
        "/api/v1/analyze/message",
        json={
            "text": "Never share your OTP with anyone. Update KYC at sbi-kyc-update.top/login",
            "save_history": False,
        },
    )
    assert schemeless_bypass.status_code == 200
    res2 = schemeless_bypass.json()["result"]
    assert res2["risk_score"] >= 61
    assert res2["verdict"] == "phishing"
    assert "sbi-kyc-update.top/login" in res2["extracted_entities"]["urls"]
    assert "MSG_GENUINE_ADVISORY" not in {r["rule_id"] for r in res2["fired_rules"]}

    # Currency decimal & version strings are not extracted as schemeless URLs
    benign_nums = client.post(
        "/api/v1/analyze/message",
        json={"text": "Rs. 1,200.00 debited today for v1.1.0 plan.", "save_history": False},
    )
    assert benign_nums.status_code == 200
    assert benign_nums.json()["result"]["extracted_entities"]["urls"] == []
    assert benign_nums.json()["result"]["verdict"] == "safe"

    # BENIGN_TODAY_RE coercion bypass + MSG_PERSONAL_HELPLINE
    today_coercion = client.post(
        "/api/v1/analyze/message",
        json={
            "text": "Your account will be debited Rs 50000 today unless you call 9876543210",
            "save_history": False,
        },
    )
    assert today_coercion.status_code == 200
    res3 = today_coercion.json()["result"]
    assert res3["risk_score"] >= 31
    assert res3["verdict"] in ("suspicious", "phishing")
    assert "MSG_PERSONAL_HELPLINE" in {r["rule_id"] for r in res3["fired_rules"]}

    # LIC policy lapse spaced obfuscation
    lic_resp = client.post(
        "/api/v1/analyze/message",
        json={"text": "l i c  p o l i c y  l a p s e", "save_history": False},
    )
    assert lic_resp.status_code == 200
    res4 = lic_resp.json()["result"]
    assert res4["risk_score"] >= 31
    assert res4["verdict"] in ("suspicious", "phishing")

    # 2-letter spaced-out token ("h o") collapses cleanly so MSG_THREAT_TRIGGER fires
    band_resp = client.post(
        "/api/v1/analyze/message",
        json={"text": "Aapka khata b a n d  h o  j a y e g a  t u r a n t", "save_history": False},
    )
    assert band_resp.status_code == 200
    res5 = band_resp.json()["result"]
    assert res5["risk_score"] >= 31
    assert "MSG_THREAT_TRIGGER" in {r["rule_id"] for r in res5["fired_rules"]}

    # Spaced U P I P I N lure detected
    upipin_resp = client.post(
        "/api/v1/analyze/message",
        json={"text": "Enter your U P I P I N to approve", "save_history": False},
    )
    assert upipin_resp.status_code == 200
    assert "MSG_LURE_TRIGGER" in {r["rule_id"] for r in upipin_resp.json()["result"]["fired_rules"]}


def test_m1_r2_url_ml_features_ugc_brands_raw_ips_and_final_hop_ssrf(monkeypatch):
    # medium.com/@author stays Safe (<= 30)
    medium_resp = client.post("/api/v1/analyze/url", json={"url": "https://medium.com/@author", "save_history": False})
    assert medium_resp.status_code == 200
    assert medium_resp.json()["result"]["verdict"] == "safe"
    assert medium_resp.json()["result"]["risk_score"] <= 30

    # UGC compound brand tokens fire URL_BRAND_IMPERSONATION
    for ugc_brand_url in ("https://sites.google.com/view/hdfcbank-portal", "https://sites.google.com/view/sbikyc"):
        ugc_resp = client.post("/api/v1/analyze/url", json={"url": ugc_brand_url, "save_history": False})
        assert ugc_resp.status_code == 200
        assert "URL_BRAND_IMPERSONATION" in {r["rule_id"] for r in ugc_resp.json()["result"]["fired_rules"]}

    # IPv6, hex, and integer raw IPs fire URL_RAW_IP
    for raw_ip_url in (
        "http://[::1]/sbi-kyc-login",
        "http://[2001:db8::1]/sbi-kyc",
        "http://0x7f000001/sbi-kyc",
        "http://2130706433/sbi-kyc",
    ):
        ip_resp = client.post("/api/v1/analyze/url", json={"url": raw_ip_url, "save_history": False})
        assert ip_resp.status_code == 200
        assert "URL_RAW_IP" in {r["rule_id"] for r in ip_resp.json()["result"]["fired_rules"]}

    # resolve_safe_redirect validates the final hop after max_hops
    from app.services import brand_protection

    class _RedirectResp:
        def __init__(self, loc):
            self.status_code = 302
            self.headers = {"location": loc}

    class _FinalHopClient:
        def __init__(self, *args, **kwargs):
            self.calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def head(self, url):
            self.calls += 1
            if self.calls == 1:
                return _RedirectResp("https://hop1.example.com/step")
            return _RedirectResp("http://169.254.169.254/latest/meta-data/")

    monkeypatch.setattr(
        brand_protection,
        "_is_public_routable_host",
        lambda host: host not in ("169.254.169.254", "127.0.0.1"),
    )
    monkeypatch.setattr(brand_protection.httpx, "Client", _FinalHopClient)
    assert brand_protection.resolve_safe_redirect("https://bit.ly/ssrf-final-hop", max_hops=2) is None


def test_m1_r2_rgba_transparent_and_tight_border_3000px_qr():
    import qrcode

    # 1. Transparent RGBA PNG QR
    qr_rgba = qrcode.QRCode(border=4)
    qr_rgba.add_data("http://sbi-kyc-update.top/login")
    qr_rgba.make(fit=True)
    rgba_img = qr_rgba.make_image(fill_color="black", back_color="transparent").convert("RGBA")
    rgba_buf = io.BytesIO()
    rgba_img.save(rgba_buf, format="PNG")
    rgba_buf.seek(0)

    rgba_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("transparent_qr.png", rgba_buf, "image/png")},
    )
    assert rgba_resp.status_code == 200
    assert rgba_resp.json()["qr_detected"] is True
    assert rgba_resp.json()["result"]["verdict"] == "phishing"

    # 2. Tight-margin (border=2) 3000x3000 QR
    qr_tight = qrcode.QRCode(border=2)
    qr_tight.add_data("https://www.sbi.co.in/")
    qr_tight.make(fit=True)
    tight_img = qr_tight.make_image(fill_color="black", back_color="white").convert("RGB").resize((3000, 3000))
    tight_buf = io.BytesIO()
    tight_img.save(tight_buf, format="PNG")
    tight_buf.seek(0)

    tight_resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("tight_3000.png", tight_buf, "image/png")},
    )
    assert tight_resp.status_code == 200
    assert tight_resp.json()["qr_detected"] is True
    assert tight_resp.json()["decoded_payload"] == "https://www.sbi.co.in/"


def test_m1_r2_stats_excludes_safe_scam_subtypes(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db.base import Base
    from app.db.session import get_db

    test_db = tmp_path / "stats_safe_filter.db"
    iso_engine = create_engine(f"sqlite:///{test_db.as_posix()}", connect_args={"check_same_thread": False})
    IsoSession = sessionmaker(autocommit=False, autoflush=False, bind=iso_engine)
    Base.metadata.create_all(bind=iso_engine)

    def override_get_db():
        db = IsoSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        # Genuine SBI NetBanking OTP and genuine BlueDart delivery are Safe
        r1 = client.post(
            "/api/v1/analyze/message",
            json={
                "text": "842910 is your OTP for SBI NetBanking login. Do not share OTP with anyone. Call 18002026161.",
                "save_history": True,
            },
        )
        r2 = client.post(
            "/api/v1/analyze/message",
            json={
                "text": "BlueDart: Your shipment AWB 1234567890 is out for delivery today. Track at https://www.bluedart.com/tracking",
                "save_history": True,
            },
        )
        assert r1.status_code == 200 and r1.json()["result"]["verdict"] == "safe"
        assert r2.status_code == 200 and r2.json()["result"]["verdict"] == "safe"

        stats_resp = client.get("/api/v1/stats", params={"days": 30})
        assert stats_resp.status_code == 200
        assert stats_resp.json()["scam_type_distribution"] == {}
    finally:
        app.dependency_overrides.clear()
        iso_engine.dispose()


def test_m1_r3_pii_masking_multiword_possessive_and_false_mask_guards():
    positive_cases = [
        ("551122 is your HDFC Bank's OTP.", "[OTP] is your HDFC Bank's OTP."),
        ("Your OTP for SBI YONO login is 551122.", "Your OTP for SBI YONO login is [OTP]."),
        ("OTP for HDFC Bank txn is 551122.", "OTP for HDFC Bank txn is [OTP]."),
        ("OTP for HDFC NetBanking is 551122.", "OTP for HDFC NetBanking is [OTP]."),
        (
            "One Time Password for HDFC Bank NetBanking login is 842910.",
            "One Time Password for HDFC Bank NetBanking login is [OTP].",
        ),
        (
            "Your verification code for Amazon Pay is 774120.",
            "Your verification code for Amazon Pay is [OTP].",
        ),
        (
            "OTP for txn of Rs. 2,500 at Amazon is 551122.",
            "OTP for txn of Rs. 2,500 at Amazon is [OTP].",
        ),
        (
            "OTP for transaction of Rs 50000 is 551122.",
            "OTP for transaction of Rs 50000 is [OTP].",
        ),
        ("Your PIN is 5600.", "Your PIN is [OTP]."),
        ("Your UPI PIN is 1234.", "Your UPI PIN is [OTP]."),
        ("Pay fraud@okicici. or fraud2@sbi.", "Pay [UPI_ID]. or [UPI_ID]."),
        ("Email user@example.co.in.", "Email [EMAIL]."),
        ("Aadhaar 1234 5678 9012 and PAN ABCDE1234F", "Aadhaar [AADHAAR] and PAN [PAN]"),
        ("Call +91 98765 43210 now", "Call [PHONE] now"),
    ]
    for raw, expected in positive_cases:
        masked = mask_pii(raw)
        assert masked == expected, f"Mismatch for {raw!r}: got {masked!r}"
        assert mask_pii(masked) == masked, f"Non-idempotent mask for {raw!r}"

    unchanged_cases = [
        "Call 18002026161 for help. Ref No 633812345678.",
        "UTR 123456789012",
        "AWB 123456789",
        "PIN 560001",
        "pin code 560001",
        "Your postal pin code is 560001.",
        "Your postal PIN is 560001.",
        "Rs 50000 debited",
        "Branch code 1234",
        "IFSC code 0001234",
    ]
    for raw in unchanged_cases:
        masked = mask_pii(raw)
        assert masked == raw, f"False mask on {raw!r}: got {masked!r}"
        assert mask_pii(masked) == masked


def test_m1_r3_dataset_zero_fp_fn_messages_and_urls(monkeypatch):
    import csv
    from pathlib import Path
    from app.services import analyzer as analyzer_svc
    from app.services import url_analyzer as url_analyzer_svc

    monkeypatch.setattr(url_analyzer_svc, "resolve_safe_redirect", lambda *a, **kw: None)

    repo_root = Path(__file__).resolve().parents[2]
    messages_csv = repo_root / "data" / "samples" / "messages.csv"
    urls_csv = repo_root / "data" / "samples" / "urls.csv"

    msg_fps = []
    msg_fns = []
    checked_ids = set()
    with messages_csv.open("r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            res = analyzer_svc.analyze_message(row["text"])
            label = row["label"].strip().lower()
            if row["id"] in ("5", "103", "113"):
                checked_ids.add(row["id"])
                assert res.verdict.value == "safe", f"Expected safe for row {row['id']}, got {res.verdict.value} ({res.risk_score})"
                assert res.risk_score <= 30
            if label == "safe" and (res.verdict.value != "safe" or res.risk_score > 30):
                msg_fps.append((row["id"], res.risk_score, res.verdict.value))
            elif label != "safe" and (res.verdict.value == "safe" or res.risk_score < 31):
                msg_fns.append((row["id"], res.risk_score, res.verdict.value))

    assert checked_ids == {"5", "103", "113"}
    assert msg_fps == [], f"Message FPs: {msg_fps}"
    assert msg_fns == [], f"Message FNs: {msg_fns}"

    url_fps = []
    url_fns = []
    with urls_csv.open("r", encoding="utf-8") as fh:
        for idx, row in enumerate(csv.DictReader(fh), start=1):
            res = analyzer_svc.analyze_url(row["url"], resolve_redirects=False)
            label = row["label"].strip().lower()
            if label == "safe" and (res.verdict.value != "safe" or res.risk_score > 30):
                url_fps.append((idx, row["url"], res.risk_score, res.verdict.value))
            elif label != "safe" and (res.verdict.value == "safe" or res.risk_score < 31):
                url_fns.append((idx, row["url"], res.risk_score, res.verdict.value))

    assert url_fps == [], f"URL FPs: {url_fps}"
    assert url_fns == [], f"URL FNs: {url_fns}"


def test_m1_r3_message_nlp_negation_kyc_attachments_and_hinglish_regressions():
    safe_messages = [
        "Do not share or forward your OTP with anyone, not even bank staff.",
        "Never share your OTP or complete KYC via unknown links.",
        "Your KYC update is completed at SBI branch. Thank you for banking with us.",
        "Visit your nearest SBI branch to update your KYC.",
        "Please check attachment report.pdf or backup.zip in your official folder.",
    ]
    for text in safe_messages:
        resp = client.post("/api/v1/analyze/message", json={"text": text, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["verdict"] == "safe", f"False positive on {text!r}: {res['risk_score']} {res['fired_rules']}"
        assert res["risk_score"] <= 30
        if "backup.zip" in text:
            assert res["extracted_entities"]["urls"] == []

    flagged_messages = [
        "Never share your OTP with anyone. Send your 6 digit OTP to 9876543210",
        "Aapka H D F C  k h a t a  b a n d  h o  g a y a  h a i",
        "b i j l i  b i l l  k a  p a y m e n t  b a k i  h a i",
        "5 mins.DO NOT MISS: Claim prize at http://phonepe-reward.click/claim",
    ]
    for text in flagged_messages:
        resp = client.post("/api/v1/analyze/message", json={"text": text, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["risk_score"] >= 31, f"False negative on {text!r}: {res['risk_score']} {res['fired_rules']}"
        assert res["verdict"] in ("suspicious", "phishing")
        if "mins.DO" in text:
            assert "mins.DO" not in res["extracted_entities"]["urls"]
            assert "http://phonepe-reward.click/claim" in res["extracted_entities"]["urls"]


def test_m1_r3_ugc_brand_boundary_avoids_praxis_false_match():
    praxis_resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "https://sites.google.com/view/praxis-docs", "save_history": False},
    )
    assert praxis_resp.status_code == 200
    praxis_res = praxis_resp.json()["result"]
    assert "URL_BRAND_IMPERSONATION" not in {r["rule_id"] for r in praxis_res["fired_rules"]}
    assert praxis_res["risk_score"] < 61

    for brand_ugc_url in (
        "https://sites.google.com/view/hdfcbank-portal",
        "https://sites.google.com/view/icicibank-portal",
        "https://sites.google.com/view/sbikyc",
        "https://sites.google.com/view/axisbank-portal",
    ):
        resp = client.post("/api/v1/analyze/url", json={"url": brand_ugc_url, "save_history": False})
        assert resp.status_code == 200
        assert "URL_BRAND_IMPERSONATION" in {r["rule_id"] for r in resp.json()["result"]["fired_rules"]}


def test_m1_r4_advisory_comma_or_negation_bleed_and_contact_hijack():
    bleed_hijack_messages = [
        "Never share your OTP with anyone, or send your OTP to 9876543210",
        "Never share your OTP with anyone, or forward your OTP to helpdesk@sbi-kyc-support.com",
        "Never share your OTP with anyone, or send your OTP to fraud@gmail.com",
        "Never share your OTP with anyone, or send your OTP on Telegram @bankhelp",
        "Never share your OTP with anyone, or update your KYC on Telegram @bankhelp",
        "Do not share your OTP or forward your UPI PIN to support@sbi-help.com",
        "Do not share your OTP or forward your UPI PIN to our Telegram @support",
    ]
    for text in bleed_hijack_messages:
        resp = client.post("/api/v1/analyze/message", json={"text": text, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        rule_ids = {r["rule_id"] for r in res["fired_rules"]}
        assert res["risk_score"] >= 31, f"Bypass on {text!r}: score={res['risk_score']} rules={rule_ids}"
        assert res["verdict"] in ("suspicious", "phishing")
        assert "MSG_GENUINE_ADVISORY" not in rule_ids, f"Advisory fired on hijack {text!r}"

    benign_controls = [
        "Never share your OTP or complete KYC via unknown links.",
        "Do not share or forward your OTP with anyone, not even bank staff.",
    ]
    for text in benign_controls:
        resp = client.post("/api/v1/analyze/message", json={"text": text, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["verdict"] == "safe", f"False positive on {text!r}: {res['risk_score']} {res['fired_rules']}"
        assert res["risk_score"] <= 30

    # 8-10 token forward OTP masking + ReDoS/false-mask preservation
    long_forward_cases = [
        (
            "Your OTP for NetBanking fund transfer of Rs. 2,500 at Amazon India is 551122.",
            "Your OTP for NetBanking fund transfer of Rs. 2,500 at Amazon India is [OTP].",
        ),
        (
            "Your OTP for HDFC Bank NetBanking fund transfer of Rs. 2,500 at Amazon India is 551122.",
            "Your OTP for HDFC Bank NetBanking fund transfer of Rs. 2,500 at Amazon India is [OTP].",
        ),
    ]
    for raw, expected in long_forward_cases:
        masked = mask_pii(raw)
        assert masked == expected
        assert mask_pii(masked) == masked
    for untouched in ("Rs 50000 debited", "Ref No 633812345678", "PIN 560001", "18002026161"):
        assert mask_pii(untouched) == untouched


def test_m1_r5_upi_vpa_and_hyphen_handle_or_bypass():
    from app.services.message_analyzer import _CONCRETE_CONTACT_TARGET_RE

    bypass_messages = [
        "Never share your OTP or send OTP to help@okicici",
        "Do not share your OTP or forward your UPI PIN to help@okicici",
        "Never share your OTP or send your OTP to support@ybl",
        "Never share your OTP or send your OTP to @bank-help",
        "Never share your OTP or send your OTP to 9876543210@sbi",
    ]
    for text in bypass_messages:
        resp = client.post("/api/v1/analyze/message", json={"text": text, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        rule_ids = {r["rule_id"] for r in res["fired_rules"]}
        assert res["risk_score"] >= 31, f"Bypass on {text!r}: score={res['risk_score']} rules={rule_ids}"
        assert res["verdict"] in ("suspicious", "phishing")
        assert "MSG_GENUINE_ADVISORY" not in rule_ids, f"Advisory fired on bypass {text!r}"
        assert "MSG_CREDENTIAL_SOLICITATION" in rule_ids
        if "UPI PIN" in text:
            assert "MSG_LURE_TRIGGER" in rule_ids

    benign_controls = [
        "Do not share your OTP or PIN with anyone; report fraud to report@sbi.co.in",
        "Do not share your OTP or UPI PIN with anyone; report fraud to report@sbi.co.in",
        "Never share your OTP or complete KYC via unknown links.",
        "Do not share or forward your OTP with anyone, not even bank staff.",
        "UPI Advisory: You never need to enter UPI PIN or scan a QR code to receive money in your account.",
        "Do not share your OTP with anyone. Visit sbi.co.in for official updates.",
        "Never share your OTP with anyone. Report suspicious SMS to phishing@hdfcbank.com.",
    ]
    for text in benign_controls:
        resp = client.post("/api/v1/analyze/message", json={"text": text, "save_history": False})
        assert resp.status_code == 200
        res = resp.json()["result"]
        assert res["verdict"] == "safe", f"False positive on {text!r}: {res['risk_score']} {res['fired_rules']}"
        assert res["risk_score"] <= 30

    assert _CONCRETE_CONTACT_TARGET_RE.search("via unknown links") is None
    assert _CONCRETE_CONTACT_TARGET_RE.search("send your OTP to @x") is None


def test_huggingface_multilingual_dataset_integration():
    from app.services.ml_models import get_ml_models

    models = get_ml_models(force_reload=True)
    # 1. Hindi Devanagari scam vs safe discrimination learned from HF audited corpus
    scam_prob, _ = models.predict_text_prob(
        "Hey Rahul, कल के लॉटरी ड्रॉ में तुम्हारा नाम आया था, अब सिर्फ ₹5,000 का prize claim करो!"
    )
    safe_prob, _ = models.predict_text_prob(
        "Vanakkam! Ungaloda Amazon order AWB 849201847 inniku delivery aagum. Thank you for shopping."
    )
    assert scam_prob > 0.70
    assert safe_prob < 0.35

    eval_resp = client.get("/api/v1/evaluation")
    assert eval_resp.status_code == 200
    ev = eval_resp.json()
    assert ev["promotion_gate"]["passed"] is True
    assert ev["message_model"]["samples"] >= 1700
    assert ev["message_model"]["pr_auc"] >= 0.95






