# PhishGuard India — Final SRS & Project Planning Report

**Compiled By:** Student 6 — Sagar (`12317425`)  
**Team:** Ambuj Kumar Maurya (`12317261`), Ajeet Kumar (`12317275`), Shashi Ranjan Kumar (`12326818`), Smriddhi Gupta (`12317475`), Rajnish Kumar Gupta (`12317407`), Sagar (`12317425`)

---

## 1. Problem Statement & Indian Threat Catalog
Users in India face targeted digital scams across SMS, WhatsApp, email, and QR codes—including KYC suspension lures, UPI collect/cashback traps, fake electricity disconnection threats, India Post parcel fees, and WFH task scams. PhishGuard India provides a unified inspection console returning **Safe** (`0–30`), **Suspicious** (`31–60`), or **Potentially Phishing** (`61–100`) with plain-English explanations. See [THREAT_CATALOG.md](THREAT_CATALOG.md).

## 2. Dataset Blueprint & Ethics Policy
- **Public Datasets:** PhiUSIIL, PhishTank, JPCERT/CC, Tranco Top 1M, UCI SMS Spam Collection, Kaggle Phishing Emails ([PUBLIC_DATASETS.md](PUBLIC_DATASETS.md)).
- **CSV Schemas & Labeled Samples:** Defined in [schemas.md](../data/schemas.md) with 30 curated Indian samples (`indian_scam_sms.csv` + `indian_safe_sms.csv`).
- **Privacy Policy:** No scraping of personal chats; phone numbers, emails, OTPs, and UPI handles are masked before SQLite storage ([DATA_PRIVACY_RULES.md](DATA_PRIVACY_RULES.md)).

## 3. Detection Logic & Hybrid Scoring Design
- **URL Branch:** Static lexical/host clues + point-based scoring table (`+25` raw IP, `+25` brand impersonation, `+20` `@` symbol, `+20` risky TLD, `+15` KYC/login keywords, `-40` `.bank.in`/`.gov.in`/`.sbi` trust) + Random Forest classifier.
- **Message NLP Branch:** Urgency/Threat/Lure trigger lists + text normalization + TF-IDF + Logistic Regression across 11 Indian scam subtypes.
- **Hybrid Formula:** `0.65 * heuristic_score + 0.35 * ml_probability_score`, clamped to `0–100` (`0–30 Safe`, `31–60 Suspicious`, `61–100 Potentially Phishing`).

## 4. System Architecture & Verification
- **Backend:** FastAPI (`/api/v1/*` + `/analyze-url`, `/analyze-text`, `/history`) + SQLite (`scan_history`) + OpenCV QR decoder.
- **Frontend:** React 18 + TypeScript + Tailwind CSS (Ink UI) with Unified Smart Omnibar, 0–100 Risk Gauge, XAI Attribution, History, Analytics, Batch CSV scan, and Helpline 1930 guidance.
- **Deployment:** [INSTALLATION_AND_DEPLOYMENT.md](INSTALLATION_AND_DEPLOYMENT.md).
