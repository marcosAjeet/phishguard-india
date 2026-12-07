# PhishGuard India v1.1.0 — Commercial QA & Production-Readiness Audit Report

**Target:** `https://github.com/marcosAjeet/phishguard-india` (baseline commit `1ff00a6`)  
**Workspace:** `c:\Users\Ajeet\OneDrive\Desktop\Capstone Project\phishguard`  
**Audit Date:** 2026-12-07  
**Verdict:** **PRODUCTION-READY** (all discovered defects remediated and re-verified live in Chrome + automated suites)

---

## 1. Audit Scope & Live Environment

| Component | Runtime / Tooling | Verification Endpoint / Target |
|---|---|---|
| **Backend** | FastAPI `2.5.0` (`uvicorn app.main:app --host 127.0.0.1 --port 8000`, Python `3.12.10`), SQLite WAL (`busy_timeout=5000`), scikit-learn `phishguard_models.joblib`, OpenCV + RapidOCR | `http://127.0.0.1:8000/health` (`200 OK`, `{"status":"ok","database":"connected","version":"2.5.0"}`) |
| **Frontend** | React `18.3.1` + TypeScript `5.4.5` + Vite `5.4.21` (`npm run dev -- --host 127.0.0.1 --port 3000`), proxying `/api` & `/health` to `:8000` | `http://127.0.0.1:3000/health` (`200 OK`, identical JSON payload) |
| **Live Browser QA** | Google Chrome `158.0.8127.108` driven via `rea` MCP (`capture_browser_scenario` + `inspect_analysis_view`) and Python 3.12 `websockets`/`httpx` CDP (`1440x900` desktop & `375x812` mobile, light & dark themes) | All 6 SPA routes (`/analyze`, `/history`, `/analytics`, `/batch`, `/model-dataset`, `/about`) across 20 QA scenarios (`QA-01`..`QA-20`) |

### Scorecard Summary
- **Backend `pytest`**: **38/38 passed** (`73.99s`, exit `0`; `0 FP / 0 FN` on `120+120` Medallion Gold URLs & messages)
- **Frontend `tsc --noEmit`**: **0 errors** (exit `0`)
- **Frontend `vitest run`**: **40/40 passed** across **8/8** test files (exit `0`)
- **Frontend `npm run build`**: **0 errors** (`2533` modules transformed, exit `0`)
- **Live Browser Console / Page Errors**: **0 `console.error`**, **0 uncaught `pageerror`** after remediation
- **Repository Hygiene**: `git status --short data/` empty; temporary test artifacts & `data/feedback/corrections.jsonl` cleaned; `backend/phishguard.db` restored

---

## 2. What Was Tested

1. **Routes, Theme & Accessibility (`QA-01`, `QA-02`, `QA-15`..`QA-19`)**:
   - `/` redirect to `/analyze`, `/history`, `/analytics`, `/batch`, `/model-dataset`, `/about` at `1440x900` and `375x812` mobile.
   - Light/dark theme toggle (`.dark` class + `localStorage.theme` persistence across page reload + `RiskGauge` `MutationObserver`).
   - Helpline `1930` emergency modal (`#emergency-modal-title`, `Tab` focus trap, `Escape` dismissal, mobile drawer `"Emergency response (1930)"`).
2. **Official URL False-Positive Protection (`QA-03`)**:
   - `https://onlinesbi.sbi.bank.in/`, `https://www.incometax.gov.in/`, `https://onlinesbi.sbi/`, `https://www.amazon.in/gp/css/order-history`, `https://www.bluedart.com/tracking`, `https://razorpay.com/upi/`.
3. **Adversarial URL Detection & Auto-Mode Routing (`QA-04`)**:
   - Punycode (`https://xn--sbi-co-in-08a.xyz/login`), raw IP (`http://192.168.45.12/sbi-kyc-login/verify`), `@` credential userinfo (`https://sbi.co.in@evil.com`), UGC abuse (`https://sites.google.com/view/sbi-kyc-update`), URL shortener (`https://bit.ly/sbi-kyc-urgent`), schemeless URL (`sbi-kyc-update.top/login`).
4. **Message NLP, Genuine OTP/Delivery Alerts & Hinglish/Regional Scams (`QA-05`, `QA-06`)**:
   - Benign SBI OTP with toll-free `18002026161`, BlueDart delivery alert (`"delivered today"`), HDFC debit alert.
   - Spaced-obfuscation (`"Aapka k h a t a  b a n d..."`), Digital Arrest (`"Mumbai Cyber Police: Digital arest..."`), typo electricity lure (`"Electrcity powr disconected..."`), URL-prefixed message (`"https://evil.com your KYC blocked immediately"`).
5. **Image Quishing / UPI QR / RapidOCR & Upload Hardening (`QA-07`, `QA-08`)**:
   - Safe UPI QR (`chaipoint@okicici`), Hinglish lure UPI QR (`9876543210@sbi`, `Bijli Bill Turant`), malicious URL QR, non-QR SMS screenshot (RapidOCR), blank PNG, client rejection of `.svg` & `>5 MB`, `422` corrupted PNG, and direct proxy `413` (`>5 MB`) & `422` (`image/svg+xml`).
6. **Analyst Feedback, History, Batch CSV, Analytics & Security Probes (`QA-09`..`QA-14`, `QA-20`)**:
   - `POST /api/v1/feedback` (`200` + `data/feedback/corrections.jsonl` append + `409` duplicate rejection), `/history` search focus retention, `[OTP]`/`[UPI_ID]` PII masking, `QR / Image` filter, SQL LIKE `%` escaping, `Clear history` `alertdialog`, RFC-4180 quoted-comma CSV + formula neutralization (`'=1+1`), Okabe-Ito Recharts SVGs, CORS preflight (`127.0.0.1:3000` vs `https://evil.example.com`), security headers, payload bounds (`422`), and 16-thread SQLite WAL concurrency (`32` writes).

---

## 3. Failures & Gaps Discovered (Baseline `1ff00a6` & Cross-Stack)

### Backend Findings (Baseline `1ff00a6`)
1. **Critical UGC Phishing Bypass**: `backend/app/data/trusted_domains.json:30`, `brand_protection.py:94-96`, `url_analyzer.py:350-351` matched `*.google.com` via `endswith`, forcing `sites.google.com/view/sbi-kyc-update` and `docs.google.com/forms/...` to score **`0` (Safe)**.
2. **Adversarial `@` Userinfo Bypass**: `brand_protection.py:69-74,108-120` ignored `parsed.username`/`password`, allowing `https://sbi.co.in@evil.com` to score **`29` (Safe)**.
3. **Legitimate Indian Brand False Positives**: `trusted_domains.json:11-39` omitted `amazon.in`, `flipkart.com`, `bluedart.com`, `delhivery.com`, `razorpay.com`, etc., and `brand_protection.py:116-119` matched `"upi"` as a path substring — flagging `amazon.in` (`50`), `flipkart.com` (`51`), `bluedart.com` (`44`), `delhivery.com` (`42`), and `razorpay.com/upi/` (`57`).
4. **Hinglish, Spaced-Obfuscation, Typo & Digital-Arrest Misses + Delivery `"today"` FPs**: `message_analyzer.py:18-65,94-96` missed `"Digital arest"` (`30` Safe), `"k h a t a  b a n d"` (`27` Safe), and `"Electrcity powr disconected"` (`22` Safe), while `"delivered today"` triggered `MSG_URGENCY_TRIGGER` (`51–54` Suspicious).
5. **PII Masking Leaks & Toll-Free Mangling**: `masking.py:8-28` left prefix OTPs (`842910 is your OTP`), common VPAs (`@sbi`, `@icici`), spaced `+91` phones, Aadhaar, and PAN unmasked, while mangling `18002026161` to `1[PHONE]` and `8002026161`.
6. **Image Upload Validation & Decompression Bomb Gaps**: `analyze.py:70-85` and `image_analyzer.py:27-44,74-100` returned **`200 Safe`** on empty `Content-Type`, `image/svg+xml`, and corrupted PNG bytes, decoded images twice without pixel limits (`6000x6000` took `4.26s`), and missed Hinglish UPI lures (`image_analyzer.py:12-15`).
7. **Unbounded Batch Inputs, Blocking Shortener Requests & Stats/History/CORS/Limiter Gaps**: `BatchItemRequest` (`schemas/analysis.py:117-124`) lacked `max_length` (accepted 25 KB URLs); `resolve_safe_redirect()` blocked up to 4.5s without re-scoring destination URLs; `stats.py:84-99` counted safe brands in `top_impersonated_brands`; `history.py:28-43` lacked LIKE escaping; `feedback.py:23-60` lacked duplicate locking; `main.py:47-53` allowed `allow_methods=["*"]`/`allow_headers=["*"]`; `middleware.py:26` had unbounded rate-limiter dict; `test_medallion_pipeline_idempotency` mutated tracked `data/` files.

### Frontend & Cross-Stack Findings
8. **`/history` Search Focus Loss & Infinite Error Spinner**: `HistoryPage.tsx:36,72,97` unmounted `<input>` on every keystroke (`isLoading` overlay), and `:73` rendered `<LoadingOverlay />` indefinitely on API failure.
9. **`/batch` Broken CSV Parsing & `375px` Overflow**: `BatchPage.tsx:44` used `split(',')`, corrupting quoted-comma SMS payloads; `:117` overflowed `375px` viewports; lacked client file-size/row bounds and `reader.onerror`.
10. **Omnibar Auto-Detection & Error Extraction**: `AnalyzePage.tsx:137-143` routed `sbi-kyc-update.top/login` to Message NLP and `"https://evil.com your KYC blocked"` to URL; `api.ts:5` had a `15s` timeout and Axios errors dropped FastAPI `detail`.
11. **CSV Injection, `#` Truncation, Unconfirmed Clear & Missing States**: `HistoryPage.tsx:61-64,85` & `BatchPage.tsx:58-61` lacked formula neutralization and used `encodeURI` (truncating `#`); `Clear history` lacked confirmation; `image` surface filter was missing; `AnalyticsPage` & `ModelDatasetPage` lacked error/empty states and shifted dates via `new Date("YYYY-MM-DD")`; `AnalyzePage` mutated `result.advice` in render, read stale `omnibarText` in `MessageHighlighter`, lacked `digital_arrest`/`policy_scam` labels (`AnalyzePage.tsx:65-77`, `AboutPage.tsx:41`), dropped `email_addresses`/`money_amounts`/`otps` (`AnalyzePage.tsx:659-683`), left feedback buttons enabled on `409` (`AnalyzePage.tsx:196-205`), and clipped non-UPI QR payloads (`AnalyzePage.tsx:563`).
12. **Live Browser `/favicon.ico` 404 Console Error**: Discovered during initial `rea` MCP Chrome session (`http://127.0.0.1:3000/favicon.ico` returned `404 Not Found`, logging 2 `console.error` events because `frontend/index.html` had no favicon).

---

## 4. Fixes Implemented (Across M1, M2, and M3)

- **Backend (M1 — 19 files)**:
  - Scoped `official_brands` vs `ugc_shared_hosts` (`trusted_domains.json`, `brand_protection.py`, `url_analyzer.py`), added Indian e-commerce/courier/fintech/utility domains, inspected `parsed.username`/`password` for `@` credential tricks, separated `explicit_http` & `has_userinfo`, added `is_raw_ip_host()`, fixed `has_risky_tld`/`has_at_symbol` in `ml_models.py`, and emitted XAI items for all heuristic signals.
  - Added spaced-letter & leetspeak de-obfuscation, `digital_arrest` & `policy_scam` subtypes, Damerau-Levenshtein typo tolerance, `BENIGN_TODAY_RE` guard, lookaround `PHONE_RE`, and clause-bounded solicitation/negation guards in `message_analyzer.py`.
  - Hardened `analyze.py` & `image_analyzer.py` (`413` >5 MB, `422` magic-byte + Pillow `verify()` + `25 MP` cap, single EXIF-transposed decode + `2048px` downscale + `_ocr_lock`, Hinglish `UPI_LURE_TERMS`).
  - Hardened `mask_pii` (`masking.py`), `BatchItemRequest` bounds & SSRF redirect re-scoring (`schemas/analysis.py`, `analyze.py`), `verdict != "safe"` stats filter (`stats.py`), LIKE escaping (`history.py`), `_feedback_lock` + `unique=True` `409` (`feedback.py`, `models.py`), CORS/LRU rate limiter/SQLite `busy_timeout=5000` (`main.py`, `middleware.py`, `session.py`), and `tmp_path` test isolation (`data_pipeline.py`, `test_phishguard.py`).
- **Frontend (M2 — 11 files)**:
  - Added RFC-4180 `utils/csv.ts` (with formula neutralization & `Blob` URL revocation) and `utils/inputClassifier.ts`; added `getApiErrorMessage` and `120s`/`60s` timeouts in `api.ts`.
  - Fixed `/history` debounced search + inline loading + error retry + `image` filter + `alertdialog` clear confirmation; fixed `/batch` client bounds + `flex-wrap` mobile layout + original `{item.index + 1}` row numbers; fixed `/analyze` immutable advice sort, `submittedText` snapshot, image mode/error guards, clipboard `try/catch`; added error/empty states & `parseISO` on `/analytics` and `/model-dataset`; added mobile `1930` button & modal focus trap in `Layout.tsx`.
- **Cross-Stack & Live-QA Polish (M3 — 4 files)**:
  - `frontend/src/pages/AnalyzePage.tsx`: Added `digital_arrest` (`'Digital Arrest / Cyber Police Extortion'`) & `policy_scam` (`'Insurance / LIC Policy Lapse Scam'`) to `SCAM_SUBTYPE_LABELS`; rendered `email_addresses`, `money_amounts`, and `otps` in `Extracted entities` with `"No entities extracted"` fallback; locked feedback buttons (`setFeedbackSent('already recorded')`) on `409` in `feedbackMutation.onError`; switched non-UPI `QR Payload` to `break-all` with `title={imageMeta.decodedPayload}`.
  - `frontend/src/pages/AboutPage.tsx`: Updated capability copy to `"Covers 13 Indian fraud vectors..."`.
  - `frontend/index.html`: Added inline SVG `<link rel="icon" ...>` eliminating the live `/favicon.ico` `404` `console.error`.
  - `frontend/src/__tests__/AnalyzePage.test.tsx`: Added 2 unit tests covering subtype labels, all 6 entity categories + empty fallback, `409` feedback lock, and QR payload wrapping.

---

## 5. Live Re-Verification Evidence

### Live Browser & API Observations (`QA-01`..`QA-20`)
- **Health & Proxy (`QA-01`)**: `GET http://127.0.0.1:8000/health` and `GET http://127.0.0.1:3000/health` -> `200 OK` `{"status":"ok","database":"connected","version":"2.5.0"}`.
- **Official URLs (`QA-03`)**: All 6 (`onlinesbi.sbi.bank.in`, `incometax.gov.in`, `onlinesbi.sbi`, `amazon.in`, `bluedart.com`, `razorpay.com/upi/`) -> `200 OK`, `verdict: "safe"`, `risk_score: 0`, green `"Official regulatory domain verified"` banner (`onlinesbi.sbi.bank.in` confirmed in `rea` XHR capture).
- **Adversarial URLs (`QA-04`)**: `xn--sbi-co-in-08a.xyz/login` (`Phishing`), `192.168.45.12/sbi-kyc-login/verify` (`Phishing`), `sbi.co.in@evil.com` (`Suspicious`), `sites.google.com/view/sbi-kyc-update` (`Phishing`, `risk_score: 74` in `rea` XHR capture), `bit.ly/sbi-kyc-urgent` (`Suspicious`), schemeless `sbi-kyc-update.top/login` (auto-detected `"URL inspection"` -> `Phishing`).
- **Benign SMS & Hinglish/Digital Arrest Scams (`QA-05`, `QA-06`)**: Genuine SBI OTP (`18002026161` NOT extracted in `Extracted entities`), BlueDart delivery alert, and HDFC alert (`Money amounts: Rs. 1,250.00`) all scored `Safe`. Spaced `"k h a t a  b a n d"` (`Phishing`), `"Digital arest"` (`Suspicious`, `risk_score: 42`, badge `"Digital Arrest / Cyber Police Extortion"`, `Money amounts: Rs 50000`), typo `"Electrcity powr disconected"` (`Suspicious`), and `"https://evil.com your KYC blocked"` (auto-detected `"Message NLP"` -> `Phishing`).
- **Quishing, OCR & Upload Hardening (`QA-07`, `QA-08`)**: Valid UPI QR (`chaipoint@okicici` -> `Safe`), Hinglish UPI QR (`9876543210@sbi`, `Bijli Bill Turant` -> `Phishing`), Malicious URL QR (`QR Payload` `break-all` + `title` -> `Phishing`), RapidOCR SMS screenshot (`Screenshot OCR Text` rendered), blank PNG (`Safe`, `"No entities extracted"`). `.svg` & `>5 MB` blocked client-side; corrupted `.png` -> `422` toast `"Unsupported or corrupted image format..."`; direct proxy `POST /api/v1/analyze/image` -> `413` (`"Image exceeds 5 MB limit"`) and `422` (`image/svg+xml`).
- **Feedback `200`/`409` & `corrections.jsonl` (`QA-09`)**: UI click `Accurate` -> `200` (`{"id":22,"request_id":"7e8ee999-...","true_label":"suspicious","queued_for_retraining":true}`), buttons disabled; replay `POST /api/v1/feedback` -> `409` (`{"detail":"Feedback already submitted for this request_id"}`) with zero duplicate lines written to `data/feedback/corrections.jsonl`.
- **History, Batch, Analytics, Models, Theme, Modal & Mobile (`QA-10`..`QA-19`)**: `/history` retained focus typing `"OTP"`, masked `[OTP]`/`[UPI_ID]`, filtered `image` rows, escaped `%` in LIKE (`matched_rows: 3`, all containing `%`), opened `alertdialog` before `Clear history`, and verified empty `/analytics` fallback (`'—'`). `/batch` parsed BOM/CRLF quoted-comma CSV (`5/5 processed`), preserved original row indices (`["2","3"]`) on `Phishing` filter tab. `/analytics` rendered 7 non-zero Recharts `<svg>` elements with Okabe-Ito `#0072B2`, `#E69F00`, `#D55E00` and excluded safe-only brands (`Amazon`, `BlueDart`, `Razorpay`) from `top_impersonated_brands`. `/model-dataset` rendered `"Promotion gate: PASSED (PR-AUC ≥ 0.85)"`, `100.0% PR-AUC`, `97.5% PR-AUC`, 11 subtype rows, 5 dataset rows. Theme toggle persisted `.dark`/`localStorage.theme` across reload; Helpline `1930` modal trapped `Tab` focus and closed on `Escape`. Mobile `375x812` checked across all 6 routes (including `/analyze` & `/batch` results): `scrollWidth === 375 <= innerWidth (375)` everywhere, **0 `console.error`**, **0 uncaught exceptions**.
- **Production Security & Concurrency (`QA-20`)**: CORS `OPTIONS` allowed `http://127.0.0.1:3000`, omitted `Access-Control-Allow-Origin` for `https://evil.example.com`; security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Request-ID`) verified; oversized URL/Message/Batch payloads returned `422`; 16-thread x 2-write SQLite WAL concurrency probe completed `32/32` `200 OK`.

### Automated Verification Commands (Post-Final-Edit)
- **Backend**:
  ```powershell
  $env:PYTHONPATH="c:\Users\Ajeet\OneDrive\Desktop\Capstone Project\phishguard\backend"
  C:\Users\Ajeet\AppData\Local\Programs\Python\Python312\python.exe -m pytest backend/tests/test_phishguard.py -v
  ```
  Result: `38 passed, 2 warnings in 73.99s` (exit `0`).
- **Frontend**:
  ```powershell
  cd frontend
  npx tsc --noEmit   # exit 0 (0 errors)
  npx vitest run     # Test Files 8 passed (8), Tests 40 passed (40) (exit 0)
  npm run build      # built in 12.24s, 2533 modules transformed (exit 0)
  ```
- **Data Hygiene**: `git status --short data/` -> empty.

---

## 6. Startup Instructions

1. **Start Backend (`127.0.0.1:8000`)**:
   ```powershell
   $env:PYTHONPATH = "c:\Users\Ajeet\OneDrive\Desktop\Capstone Project\phishguard\backend"
   C:\Users\Ajeet\AppData\Local\Programs\Python\Python312\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. **Start Frontend (`127.0.0.1:3000`, proxies `/api` & `/health` to `:8000`)**:
   ```powershell
   cd "c:\Users\Ajeet\OneDrive\Desktop\Capstone Project\phishguard\frontend"
   npm run dev -- --host 127.0.0.1 --port 3000
   ```
3. Open `http://127.0.0.1:3000` in a browser (verify `GET http://127.0.0.1:3000/health` returns `{"status":"ok","database":"connected","version":"2.5.0"}`).
