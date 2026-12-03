# Data Privacy & Ethics Rules

**Owner:** Student 6 — Sagar (`12317425`)  
**Project:** PhishGuard India

## Core Privacy Commitments

1. **No Personal Data Scraping:** PhishGuard India never reads, scrapes, or collects private SMS inboxes, WhatsApp chats, or personal emails from user devices. Users explicitly paste or upload only the suspicious item they want to inspect.
2. **PII Masking Before Storage:** Before any scan record is persisted to SQLite (`scan_history`), personal identifiers are masked:
   - Phone numbers -> `[PHONE]`
   - Email addresses -> `[EMAIL]`
   - OTP codes -> `[OTP]`
   - UPI handles -> `[UPI_ID]`
3. **Cryptographic Input Digest:** Raw payloads are hashed with SHA-256 (`input_hash`) for deduplication and auditability without storing sensitive plaintext credentials.
4. **Static-First URL Inspection:** URLs are analyzed lexically and structurally without opening or executing untrusted target webpages in a browser, protecting analysts from drive-by downloads and tracking pixels.
5. **Public & Synthetic Training Data Only:** All model training uses public academic/threat-intel datasets (PhiUSIIL, PhishTank, UCI SMS Spam, Kaggle Phishing Emails) and team-authored synthetic Indian samples.
