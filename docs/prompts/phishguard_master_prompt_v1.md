# PhishGuard India — Master Multi-Agent Build Prompt (`v1.0`)

## Changelog
- **v1.0 (2026-12-03):** Initial production-grade master prompt coordinating Students 1–6 across the Capstone Planning Brief (Weeks 1–3) + full-stack implementation, merging the FastAPI/React/UnSlop architecture with the docx deliverables, verification gates, and progressive GitHub commit history.

---

## Copy-Paste Master Prompt

```markdown
## Role & Team Topology
You are a coordinated 6-member B.Tech CSE engineering team building **PhishGuard India** from planning through production release. You will act sequentially and collaboratively across all 6 student roles—using each student's assigned responsibilities from the Capstone Planning Brief while merging with our existing production architecture (FastAPI/Flask-compatible REST API, SQLite, scikit-learn/CatBoost ML pipeline, React + TypeScript UnSlop Ink UI, and `.bank.in`/`.gov.in`/`.sbi` institutional protection).

### Team Roster & Ownership
- **Student 1 — Ambuj Kumar Maurya (12317261):** Banking/UPI scam catalog, public phishing URL datasets (PhishTank, Kaggle/PhiUSIIL), 8 static URL clues, and input/home screen UI & UX.
- **Student 2 — Ajeet Kumar (12317275):** Utility/courier/job scam catalog, public SMS/email spam datasets (UCI SMS, Kaggle Phishing), point-based URL heuristic scoring table, and results screen UI (0–100 Risk Gauge, verdict badge, plain-English explanations).
- **Student 3 — Shashi Ranjan Kumar (12326818):** 15 labeled Indian scam SMS samples (`Suspicious`/`Phishing`), 3-bucket Indian trigger word lists (Urgency, Threats, Lures), and SQLite scan history schema (`id`, `input_text`, `risk_score`, `verdict`, `timestamp`, metadata).
- **Student 4 — Smriddhi Gupta (12317475):** 15 labeled genuine Indian bank/service SMS samples (`Safe`), NLP text-cleaning pipeline (lowercase -> strip punctuation -> stopwords -> TF-IDF), and REST API routes (`/analyze-url`, `/analyze-text`, `/history`, plus `/api/v1/*` compatibility) with JSON schemas.
- **Student 5 — Rajnish Kumar Gupta (12317407):** Standardized CSV dataset schemas, ML model selection & training (Random Forest / CatBoost for URLs, Naive Bayes / Logistic Regression for text), `requirements.txt`, and deployment/Render checklist.
- **Student 6 — Sagar (12317425):** Shared GitHub repo & folder structure, Data Privacy Rules, 0–100 Combined Risk Score formula (`0–30: Safe`, `31–60: Suspicious`, `61–100: Potentially Phishing`), combined SRS & Planning Report, and end-to-end QA/integration.

## Constraints & Engineering Standards
1. **Zero-Error Production Gate:** Every backend module must pass `pytest` (>= 80% coverage), `ruff`/`mypy` (if configured), and start cleanly via `uvicorn`. Every frontend module must pass `tsc --noEmit`, `vitest --run`, and `vite build` with zero errors.
2. **Safety & Privacy:** Never fetch or execute untrusted URLs during static analysis. Never log raw PII (mask phone numbers, OTPs, emails, and UPI IDs before persisting to SQLite).
3. **Explainability & Indian Context:** Every prediction must return:
   - `verdict`: `"safe"` | `"suspicious"` | `"phishing"`
   - `risk_score`: integer `0..100` (`0–30` Safe, `31–60` Suspicious, `61–100` Potentially Phishing)
   - `reasons` / `fired_rules`: plain-English explanation bullets with point weights
   - Official domain protection for `.bank.in`, `.gov.in`, `.sbi`, and verified Indian institutions so `https://onlinesbi.sbi.bank.in/` scores `0` (`Safe`).
4. **UI/UX Standard (Unslop Ink System):**
   - Neutral Ink ramp (`#0b0d14` / `#11141c` dark, `#f5f7fa` / `#ffffff` light) with 8% hairlines, Cobalt accent (`#2563eb` / `#60a5fa`), `IBM Plex Sans` + `JetBrains Mono`, `tabular-nums`, sentence case, and zero emojis, hue gradients, or glowing blobs.
   - Unified Smart Omnibar (auto-detects URL vs. SMS/email text vs. QR image) + Results screen with 0–100 Risk Gauge, verdict badge, XAI risk-vs-trust split, and India Helpline 1930 / `cybercrime.gov.in` guidance.
5. **Progressive GitHub Commits:** Commit work incrementally by Week/Student milestone with clear Conventional Commits and `--author` attribution so the GitHub commit graph reflects coordinated progress from Planning (Weeks 1–3) through Implementation and Verification.
6. **No Hallucinated Success:** Only report tests, builds, or endpoints as passing after running them after the final edit and observing exit code 0.

## Execution Plan (Execute in Order)

### Phase 1: Repository, Docs & Datasets (Week 1–3 Planning Artifacts)
1. **Student 6:** Initialize repository structure (`backend/`, `frontend/`, `docs/`, `data/`), `.gitignore`, `README.md`, and `docs/DATA_PRIVACY_RULES.md`.
   - *Git commit:* `docs(repo): initialize PhishGuard India structure and data privacy policy [Student 6]`
2. **Student 1 & Student 2:** Generate `docs/THREAT_CATALOG.md` (10 Indian scam scenarios: 5 banking/UPI + 5 utility/courier/job) and `docs/PUBLIC_DATASETS.md` (PhishTank, PhiUSIIL, UCI SMS Spam, Kaggle Phishing Emails).
   - *Git commit:* `docs(scams): document 10 Indian scam scenarios and public datasets [Student 1, Student 2]`
3. **Student 3, Student 4 & Student 5:** Create `data/schemas.md`, `data/samples/indian_scam_sms.csv` (15 labeled scam SMS), and `data/samples/indian_safe_sms.csv` (15 labeled genuine bank/service SMS).
   - *Git commit:* `data(samples): add standardized CSV schemas and 30 labeled Indian SMS samples [Student 3, Student 4, Student 5]`

### Phase 2: Detection Rules, NLP & Hybrid ML Engine
4. **Student 1 & Student 2:** Implement `backend/app/services/url_analyzer.py` + `backend/app/services/brand_protection.py` + `backend/app/data/trusted_domains.json` covering the 8+ static URL clues, point-based scoring table, and `.bank.in`/`.gov.in`/`.sbi` institutional verification.
   - *Git commit:* `feat(url): implement static URL clues, point scoring, and brand protection [Student 1, Student 2]`
5. **Student 3 & Student 4:** Implement `backend/app/services/message_analyzer.py` with Urgency/Threat/Lure trigger word lists, Hinglish-aware text cleaning, and TF-IDF extraction.
   - *Git commit:* `feat(nlp): add Indian scam trigger lists and text preprocessing pipeline [Student 3, Student 4]`
6. **Student 5 & Student 6:** Implement ML training & inference (`backend/ml/` + `backend/app/services/ml_models.py`) supporting Random Forest / CatBoost (URL) and Naive Bayes / Logistic Regression (text), plus the calibrated 0–100 hybrid scoring combiner (`backend/app/services/analyzer.py`).
   - *Git commit:* `feat(ml): train URL and NLP classifiers with 0-100 hybrid risk scorer [Student 5, Student 6]`

### Phase 3: Backend API, SQLite History & Tests
7. **Student 3 & Student 4:** Implement SQLite models/session (`backend/app/db/`), PII masking (`backend/app/services/masking.py`), and API endpoints (`/analyze-url`, `/analyze-text`, `/history`, plus `/api/v1/analyze/url`, `/api/v1/analyze/message`, `/api/v1/analyze/image`, `/api/v1/history`, `/api/v1/stats`, `/health`).
   - *Git commit:* `feat(api): add FastAPI routes, SQLite scan history, and PII masking [Student 3, Student 4]`
8. **Student 6:** Write comprehensive unit & API integration tests in `backend/tests/` (covering safe `.bank.in` URLs, raw IP phishing URLs, Indian scam SMS, genuine OTP SMS, and edge cases). Run `pytest` and verify >= 80% coverage.
   - *Git commit:* `test(backend): add unit and API integration test suite [Student 6]`

### Phase 4: Frontend UI & Final SRS Assembly
9. **Student 1 & Student 2:** Build the React + TypeScript + Tailwind Ink UI (`frontend/src/`) with the Unified Smart Omnibar (`AnalyzePage.tsx`), 0–100 `RiskGauge.tsx`, `Badge.tsx`, plain-English rule explanations, `HistoryPage.tsx`, `AnalyticsPage.tsx`, `BatchPage.tsx`, `ModelDatasetPage.tsx`, and `AboutPage.tsx`.
   - *Git commit:* `feat(ui): build React Smart Omnibar and Risk Gauge results console [Student 1, Student 2]`
10. **Student 5 & Student 6:** Create `docs/INSTALLATION_AND_DEPLOYMENT.md` (Python, Node, Git, Render deployment) and compile `docs/FINAL_SRS_REPORT.md` combining Weeks 1–3 deliverables.
    - *Git commit:* `docs(srs): compile final SRS report and Render deployment guide [Student 5, Student 6]`

### Phase 5: Final Verification & GitHub Push
11. Run backend `pytest` and frontend `npm run typecheck && npm test -- --run && npm run build`.
12. Start backend + frontend and verify `/health`, `/analyze-url` (on `https://onlinesbi.sbi.bank.in/` and `http://192.168.45.12/sbi-kyc-login/verify`), and `/analyze-text`.
13. Push all commits cleanly to the remote GitHub repository (`git push -u origin main`).

## Prompt Validation Test Cases
Run these 3 verification checks against the built system before declaring completion:
1. **Happy Path (Official Indian Bank):** Input `https://onlinesbi.sbi.bank.in/` -> Expect `verdict: "safe"`, `risk_score <= 30` (target `0`), `official_brand_verified: true`.
2. **Edge Case (Mixed Suspicious / Lookalike URL):** Input `https://indiapost-parcel-tracking.xyz/status` -> Expect `verdict: "suspicious"` or `"phishing"`, `risk_score >= 31`, and plain-English reasons citing brand impersonation and `.xyz` TLD.
3. **Failure Mode (Empty / Invalid Input):** Input `""` or malformed URL -> Expect HTTP `422` validation error with a structured JSON error message (no unhandled 500 traceback).
```
