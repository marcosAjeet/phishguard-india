"""
PhishGuard India — Application Configuration
"""
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "PhishGuard India"
    APP_VERSION: str = "2.5.0"
    ENVIRONMENT: str = "development"
    MODEL_VERSION: str = "2.5.0-hybrid"

    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    DATA_DIR: Path = BASE_DIR / "app" / "data"
    MODEL_DIR: Path = BASE_DIR / "ml" / "artifacts"
    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'phishguard.db').as_posix()}"

    CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    CORS_ORIGIN_REGEX: str | None = r"^https://[a-zA-Z0-9.-]+\.vercel\.app$"

    # Risk score thresholds (0-30 Safe, 31-60 Suspicious, 61-100 Phishing)
    SAFE_MAX_SCORE: int = 30
    SUSPICIOUS_MAX_SCORE: int = 60

    # Reliability & abuse guardrails
    MAX_IMAGE_BYTES: int = 5 * 1024 * 1024  # 5 MB upload ceiling
    RATE_LIMIT_REQUESTS: int = 120
    RATE_LIMIT_WINDOW_SEC: int = 60

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
