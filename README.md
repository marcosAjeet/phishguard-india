# PhishGuard India

**PhishGuard India** is a unified cybersecurity platform where users can inspect suspicious **URLs**, **SMS / WhatsApp / Email messages**, and **QR code screenshots (Quishing)** to get an instant verdict (**Safe**, **Suspicious**, or **Potentially Phishing**), a calibrated **0–100 Risk Score**, and plain-English explanations.

## Team Roster (B.Tech CSE Capstone)

| Role | Reg. No | Name | Primary Ownership |
|---|---|---|---|
| **Student 1** | 12317261 | Ambuj Kumar Maurya | Banking/UPI scams, URL datasets, 8 static URL clues, Input UI |
| **Student 2** | 12317275 | Ajeet Kumar | Utility/courier/job scams, SMS/email datasets, URL scoring table, Results UI |
| **Student 3** | 12326818 | Shashi Ranjan Kumar | 15 labeled Indian scam SMS, Urgency/Threat/Lure word lists, SQLite schema |
| **Student 4** | 12317475 | Smriddhi Gupta | 15 labeled genuine Indian SMS, NLP cleaning pipeline, REST API routes |
| **Student 5** | 12317407 | Rajnish Kumar Gupta | CSV dataset schemas, ML training (RF/CatBoost & NB/LogReg), Deployment |
| **Student 6** | 12317425 | Sagar | GitHub repo & Privacy Policy, 0–100 hybrid scoring formula, SRS & QA |

## Architecture Overview

- **Backend (`backend/`)**: FastAPI REST API (`/api/v1/*` + `/analyze-url`, `/analyze-text`, `/history` aliases), SQLite persistence with PII masking, static URL heuristics, `.bank.in`/`.gov.in`/`.sbi` institutional protection, Hinglish-aware NLP, and ML classifiers.
- **Frontend (`frontend/`)**: React 18 + TypeScript + Tailwind CSS (Ink UI) with Unified Smart Omnibar, 0–100 Risk Gauge, Explainable AI (XAI) risk-vs-trust attribution, History, Analytics, Batch CSV scan, and India Helpline 1930 guidance.
- **Docs & Data (`docs/`, `data/`)**: Weekly planning deliverables, Threat Catalog, Data Privacy Rules, CSV schemas, and 30 labeled Indian SMS samples.

## Quick Start

### 1. Backend 
```powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend
```powershell
cd frontend
npm run dev
```
