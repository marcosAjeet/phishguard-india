"""
Idempotent Medallion Data Pipeline (Bronze -> Silver -> Gold)
Owner: Data Engineer — Turns raw SMS/URL samples into validated, deduplicated ML assets.
"""
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


def build_medallion_datasets(project_root: Path) -> Dict[str, int]:
    """
    Execute idempotent Bronze -> Silver -> Gold pipeline for Indian SMS datasets.
    Returns counts per layer and verifies zero duplicate hashes in Gold.
    """
    samples_dir = project_root / "data" / "samples"
    silver_dir = project_root / "data" / "silver"
    gold_dir = project_root / "data" / "gold"
    silver_dir.mkdir(parents=True, exist_ok=True)
    gold_dir.mkdir(parents=True, exist_ok=True)

    ingested_at = datetime.now(timezone.utc).isoformat()
    bronze_rows: List[Dict] = []

    for csv_file in sorted(samples_dir.glob("*.csv")):
        with csv_file.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                bronze_rows.append(
                    {
                        "source_id": row.get("id", ""),
                        "text": row.get("text", ""),
                        "label": row.get("label", ""),
                        "scam_subtype": row.get("scam_subtype", "unknown") or "unknown",
                        "language": row.get("language", "en") or "en",
                        "_ingested_at": ingested_at,
                        "_source_file": csv_file.name,
                    }
                )

    # Silver: schema enforcement, whitespace normalization, hash deduplication, quality scoring
    seen_hashes = set()
    silver_rows: List[Dict] = []
    valid_labels = {"safe", "suspicious", "phishing"}

    for r in bronze_rows:
        text = " ".join((r["text"] or "").split())
        label = (r["label"] or "").strip().lower()
        if not text or label not in valid_labels:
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

    silver_path = silver_dir / "indian_sms_silver.csv"
    silver_fields = [
        "text_hash", "text", "label", "binary_target",
        "scam_subtype", "language", "data_quality_score", "_source_file", "_ingested_at",
    ]
    with silver_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=silver_fields)
        writer.writeheader()
        writer.writerows(silver_rows)

    # Gold: deterministic, sorted, analytics/ML-ready dataset (only high-quality rows >= 0.8)
    gold_rows = sorted(
        [r for r in silver_rows if r["data_quality_score"] >= 0.8],
        key=lambda x: (x["binary_target"], x["text_hash"]),
    )
    gold_path = gold_dir / "training_messages.csv"
    gold_fields = ["text_hash", "text", "label", "binary_target", "scam_subtype", "language", "data_quality_score"]
    with gold_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=gold_fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(gold_rows)

    summary = {
        "bronze_count": len(bronze_rows),
        "silver_count": len(silver_rows),
        "gold_count": len(gold_rows),
        "refreshed_at": ingested_at,
    }
    (gold_dir / "pipeline_manifest.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent.parent
    print(json.dumps(build_medallion_datasets(root), indent=2))
