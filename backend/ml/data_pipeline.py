"""
Idempotent Medallion Data Pipeline (Bronze -> Silver -> Gold)
Turns raw SMS & URL samples + analyst-verified feedback into deduplicated ML assets.
"""
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


VALID_LABELS = {"safe", "suspicious", "phishing"}

HF_LABEL_MAP = {
    "scam": "phishing",
    "phish": "phishing",
}

SCAM_TYPE_MAP = {
    "none": "benign",
    "fake_kyc": "kyc_bank_block",
    "fake_bank_otp": "otp_theft",
    "courier_customs": "fake_courier_post",
    "loan_offer": "loan_app_threats",
    "job_offer": "job_wfh",
    "lottery": "lottery_kbc",
    "electricity_bill": "electricity_bill",
}


def _build_messages_layers(
    samples_dir: Path,
    feedback_path: Path,
    silver_dir: Path,
    gold_dir: Path,
    ingested_at: str,
) -> Dict[str, int]:
    bronze_rows: List[Dict] = []

    sample_files = sorted(samples_dir.glob("messages*.csv")) + sorted(samples_dir.glob("hf_*.csv"))
    for csv_file in sample_files:
        with csv_file.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw_label = (row.get("label") or "").strip().lower()
                norm_label = HF_LABEL_MAP.get(raw_label, raw_label)
                raw_subtype = (row.get("scam_subtype") or row.get("scam_type") or "unknown").strip().lower()
                norm_subtype = SCAM_TYPE_MAP.get(raw_subtype, raw_subtype or "unknown")
                bronze_rows.append(
                    {
                        "source_id": row.get("id") or row.get("row_id") or "",
                        "text": row.get("text", ""),
                        "label": norm_label,
                        "scam_subtype": norm_subtype,
                        "language": (row.get("language") or "en").strip() or "en",
                        "_ingested_at": ingested_at,
                        "_source_file": csv_file.name,
                    }
                )

    feedback_ingested = 0
    if feedback_path.exists():
        for line in feedback_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("analysis_type") in ("message", "image") and rec.get("masked_input"):
                bronze_rows.append(
                    {
                        "source_id": f"fb_{rec.get('request_id', feedback_ingested)}",
                        "text": rec["masked_input"],
                        "label": rec.get("true_label", ""),
                        "scam_subtype": rec.get("scam_subtype") or (
                            "benign" if rec.get("true_label") == "safe" else "analyst_flagged"
                        ),
                        "language": "en",
                        "_ingested_at": ingested_at,
                        "_source_file": "feedback_corrections.jsonl",
                    }
                )
                feedback_ingested += 1

    seen_hashes = set()
    silver_rows: List[Dict] = []
    for r in bronze_rows:
        text = " ".join((r["text"] or "").split())
        label = (r["label"] or "").strip().lower()
        if not text or label not in VALID_LABELS:
            continue
        text_hash = hashlib.sha256(text.lower().encode("utf-8")).hexdigest()
        if text_hash in seen_hashes:
            continue
        seen_hashes.add(text_hash)

        quality_score = 1.0
        if len(text) < 20:
            quality_score -= 0.2
        if r["scam_subtype"] == "unknown":
            quality_score -= 0.1

        silver_rows.append(
            {
                "text_hash": text_hash,
                "text": text,
                "label": label,
                "binary_target": 0 if label == "safe" else 1,
                "scam_subtype": r["scam_subtype"],
                "language": r["language"],
                "data_quality_score": round(quality_score, 2),
                "_source_file": r["_source_file"],
                "_ingested_at": r["_ingested_at"],
            }
        )

    silver_fields = [
        "text_hash", "text", "label", "binary_target",
        "scam_subtype", "language", "data_quality_score", "_source_file", "_ingested_at",
    ]
    with (silver_dir / "indian_sms_silver.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=silver_fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(silver_rows)

    gold_rows = sorted(
        [r for r in silver_rows if r["data_quality_score"] >= 0.8],
        key=lambda x: (x["binary_target"], x["text_hash"]),
    )
    gold_fields = ["text_hash", "text", "label", "binary_target", "scam_subtype", "language", "data_quality_score"]
    with (gold_dir / "training_messages.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=gold_fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(gold_rows)

    return {
        "bronze_count": len(bronze_rows),
        "silver_count": len(silver_rows),
        "gold_count": len(gold_rows),
        "feedback_ingested": feedback_ingested,
    }


def _build_url_layers(
    samples_dir: Path,
    feedback_path: Path,
    silver_dir: Path,
    gold_dir: Path,
    ingested_at: str,
) -> Dict[str, int]:
    url_bronze: List[Dict] = []

    for csv_file in sorted(samples_dir.glob("urls*.csv")):
        with csv_file.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                url_bronze.append(
                    {
                        "url": row.get("url", ""),
                        "label": row.get("label", ""),
                        "source": row.get("source", "curated") or "curated",
                        "brand": row.get("brand", "None") or "None",
                        "_source_file": csv_file.name,
                        "_ingested_at": ingested_at,
                    }
                )

    if feedback_path.exists():
        for line in feedback_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("analysis_type") == "url" and rec.get("masked_input"):
                url_bronze.append(
                    {
                        "url": rec["masked_input"],
                        "label": rec.get("true_label", ""),
                        "source": "feedback",
                        "brand": "None",
                        "_source_file": "feedback_corrections.jsonl",
                        "_ingested_at": ingested_at,
                    }
                )

    seen_hashes = set()
    url_silver: List[Dict] = []
    for r in url_bronze:
        url = (r["url"] or "").strip()
        label = (r["label"] or "").strip().lower()
        if not url or label not in VALID_LABELS:
            continue
        url_hash = hashlib.sha256(url.lower().encode("utf-8")).hexdigest()
        if url_hash in seen_hashes:
            continue
        seen_hashes.add(url_hash)
        url_silver.append(
            {
                "url_hash": url_hash,
                "url": url,
                "label": label,
                "binary_target": 0 if label == "safe" else 1,
                "source": r["source"],
                "brand": r["brand"],
                "_source_file": r["_source_file"],
                "_ingested_at": r["_ingested_at"],
            }
        )

    silver_fields = ["url_hash", "url", "label", "binary_target", "source", "brand", "_source_file", "_ingested_at"]
    with (silver_dir / "urls_silver.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=silver_fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(url_silver)

    url_gold = sorted(url_silver, key=lambda x: (x["binary_target"], x["url_hash"]))
    gold_fields = ["url_hash", "url", "label", "binary_target", "source", "brand"]
    with (gold_dir / "training_urls.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=gold_fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(url_gold)

    return {
        "url_bronze_count": len(url_bronze),
        "url_silver_count": len(url_silver),
        "url_gold_count": len(url_gold),
    }


def build_medallion_datasets(project_root: Path) -> Dict[str, int]:
    """
    Execute idempotent Bronze -> Silver -> Gold pipeline for Indian SMS & URL datasets.
    Returns counts per layer and verifies zero duplicate hashes in Gold.
    """
    samples_dir = project_root / "data" / "samples"
    feedback_path = project_root / "data" / "feedback" / "corrections.jsonl"
    silver_dir = project_root / "data" / "silver"
    gold_dir = project_root / "data" / "gold"
    silver_dir.mkdir(parents=True, exist_ok=True)
    gold_dir.mkdir(parents=True, exist_ok=True)

    ingested_at = datetime.now(timezone.utc).isoformat()
    msg_summary = _build_messages_layers(samples_dir, feedback_path, silver_dir, gold_dir, ingested_at)
    url_summary = _build_url_layers(samples_dir, feedback_path, silver_dir, gold_dir, ingested_at)

    summary = {
        **msg_summary,
        **url_summary,
        "refreshed_at": ingested_at,
    }
    (gold_dir / "pipeline_manifest.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent.parent
    result = build_medallion_datasets(root)
    print(json.dumps(result, indent=2))
