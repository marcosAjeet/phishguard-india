"""
Automated Medallion Rebuild, Holdout Gate Check & Calibrated Artifact Serialization.
"""
import json
from pathlib import Path

import joblib

from app.core.config import settings
from app.services.ml_models import URL_FEATURE_NAMES, PhishGuardMLModels
from ml.data_pipeline import build_medallion_datasets
from ml.evaluate import evaluate_models


def train_and_promote(project_root: Path) -> dict:
    pipeline_summary = build_medallion_datasets(project_root)
    eval_report = evaluate_models(project_root)

    if not eval_report["promotion_gate"]["passed"]:
        raise RuntimeError(f"Model failed promotion gate: {eval_report['promotion_gate']}")

    models = PhishGuardMLModels(allow_artifact=False)
    settings.MODEL_DIR.mkdir(parents=True, exist_ok=True)
    artifact_path = settings.MODEL_DIR / "phishguard_models.joblib"

    bundle = {
        "version": settings.MODEL_VERSION,
        "feature_count": len(URL_FEATURE_NAMES),
        "url_model": models.url_model,
        "text_pipeline": models.text_pipeline,
        "meta_blender": models.meta_blender,
    }
    joblib.dump(bundle, artifact_path, compress=3)

    return {
        "pipeline": pipeline_summary,
        "evaluation": eval_report,
        "artifact_path": str(artifact_path),
    }


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent.parent
    summary = train_and_promote(root)
    print(json.dumps(summary, indent=2))
