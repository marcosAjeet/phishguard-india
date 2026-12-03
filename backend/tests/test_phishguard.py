"""
PhishGuard India — Unit & API Integration Tests (Student 6 — Sagar)
"""
from fastapi.testclient import TestClient
from app.main import app
from app.services.masking import hash_input, mask_pii

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_official_indian_bank_domain_is_safe():
    """Happy path: https://onlinesbi.sbi.bank.in/ must score 0 and be Safe."""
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
    rule_ids = {r["rule_id"] for r in res["fired_rules"]}
    assert "URL_RAW_IP" in rule_ids


def test_lookalike_xyz_url_flagged():
    """Edge case: lookalike Indian brand on .xyz must be suspicious or phishing."""
    resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "https://indiapost-parcel-tracking.xyz/status", "save_history": False},
    )
    assert resp.status_code == 200
    res = resp.json()["result"]
    assert res["verdict"] in ("suspicious", "phishing")
    assert res["risk_score"] >= 31


def test_empty_url_returns_422():
    """Failure mode: empty URL returns HTTP 422."""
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


def test_pii_masking_and_hash():
    masked = mask_pii("Call 9876543210 or email test@example.com or pay ajeet@oksbi OTP: 482910")
    assert "9876543210" not in masked
    assert "test@example.com" not in masked
    assert "ajeet@oksbi" not in masked
    assert "482910" not in masked
    assert len(hash_input("https://sbi.co.in")) == 64
