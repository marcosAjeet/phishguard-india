# Standardized CSV Dataset Schemas

**Owner:** Student 5 — Rajnish Kumar Gupta (`12317407`)

## 1. URL Dataset Schema (`urls.csv`)
| Column | Type | Required | Description |
|---|---|---|---|
| `url` | string | Yes | Full URL including scheme (`http://` or `https://`) |
| `label` | string | Yes | `safe`, `suspicious`, or `phishing` |
| `source` | string | No | Dataset origin (`phiusiil`, `phishtank`, `tranco`, `synthetic`) |
| `brand` | string | No | Targeted brand if applicable (`SBI`, `IndiaPost`, `None`) |

## 2. Message Dataset Schema (`messages.csv`)
| Column | Type | Required | Description |
|---|---|---|---|
| `id` | integer | Yes | Unique row identifier |
| `text` | string | Yes | Raw SMS / WhatsApp / Email text (no real PII) |
| `label` | string | Yes | `safe`, `suspicious`, or `phishing` |
| `scam_subtype` | string | No | `kyc_bank_block`, `upi_refund_collect`, `electricity_bill`, `fake_courier_post`, `job_wfh`, `otp_theft`, `benign` |
| `language` | string | No | `en`, `hinglish` |
