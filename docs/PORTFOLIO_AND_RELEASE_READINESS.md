# PhishGuard India — Portfolio Delivery & Reality Check Report

**Compiled By:** Studio Producer, Git Workflow Master & Reality Checker Integration Review
**Repository:** `https://github.com/marcosAjeet/phishguard-india`

---

## 1. Strategic Portfolio Matrix (Team Delivery)

| Owner | Component Scope | Core Deliverables | Verified Evidence |
|---|---|---|---|
| **Student 1** | Core UI & Shell | Layout shell, light/dark Ink UI, Skip link, accessible dialogs | [Layout.tsx](../frontend/src/components/layout/Layout.tsx) |
| **Student 2** | URL Scoring & Visualizations | Static URL scoring, Risk Gauge, Okabe-Ito analytics charts | [url_analyzer.py](../backend/app/services/url_analyzer.py), [RiskGauge.tsx](../frontend/src/components/ui/RiskGauge.tsx), [AnalyticsPage.tsx](../frontend/src/pages/AnalyticsPage.tsx) |
| **Student 3** | API & Persistence | FastAPI endpoints, SQLite WAL mode, composite indexes, projected pagination, SQL stats pushdown | [stats.py](../backend/app/api/v1/endpoints/stats.py), [history.py](../backend/app/api/v1/endpoints/history.py) |
| **Student 4** | Privacy, Security & Reliability | PII masking/hashing, rate limiter, online `.backup()` restore drill + RTO measurement | [masking.py](../backend/app/services/masking.py), [backup.py](../backend/app/db/backup.py) |
| **Student 5** | Data Engineering & ML | Idempotent Bronze -> Silver -> Gold CSV pipeline + Random Forest / TF-IDF+LogReg trainers | [data_pipeline.py](../backend/ml/data_pipeline.py), [ml_models.py](../backend/app/services/ml_models.py) |
| **Student 6** | QA, SRS & Release Readiness | Final SRS, DB Operations Runbook, CI workflow template, pytest/Vitest & Playwright reality checks | [CI_WORKFLOW_TEMPLATE.yml](CI_WORKFLOW_TEMPLATE.yml), [DB_OPERATIONS_RUNBOOK.md](DB_OPERATIONS_RUNBOOK.md) |

---

## 2. Portfolio Risk & Contingency Posture

| Risk | Likelihood | Mitigation Implemented | Verification Status |
|---|---|---|---|
| Unverified UI claims (hardcoded metrics / threshold drift) | High (caught in review) | Aligned `RiskGauge` (`>60` Phishing) with backend rubric; clarified reference benchmark vs 30-row Gold corpus | Fixed & tested in Vitest |
| Database lock / data loss during concurrent scans | Medium | SQLite WAL + `pool_pre_ping=True` + tested online restore drill (`PRAGMA integrity_check`) | Verified in `pytest` |
| Monolithic frontend chart bundle bloat | Medium | Route-level `React.lazy` + Rollup `manualChunks` (`vendor-react`, `vendor-charts`, `vendor-icons`) | Verified in `vite build` |
| Missing CI regression gate across commits | Medium | GitHub Actions workflow template + `.gitattributes` LF normalization + feature-branch PR workflow | Ready in `docs/CI_WORKFLOW_TEMPLATE.yml` (move to `.github/workflows/ci.yml` with `workflow` scope) |

---

## 3. Release Readiness Gate (Reality Check Standard)
- **Automated Quality Gate**: Requires 100% passing backend `pytest`, frontend `tsc --noEmit`, `vitest --run`, `vite build`, AND live full-stack browser verification (`uvicorn` + `vite` serving UI against real API).
- **Known Scope Boundaries (Honest Accounting)**:
  - Trained ML text pipeline runs on the 30-row curated Bronze -> Gold corpus in [messages.csv](../data/samples/messages.csv) when offline benchmarks aren't bundled in Git (reference metrics displayed on `/model-dataset` are clearly labeled as offline benchmark numbers).
  - SQLite single-node persistence targets capstone/demo traffic (`RPO <= 24h`, verified sub-second local `RTO`); PostgreSQL migration would precede multi-instance horizontal scaling.
