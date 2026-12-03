"""
PhishGuard India — Application Configuration
"""
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings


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

    # Risk score thresholds (Student 6 spec: 0-30 Safe, 31-60 Suspicious, 61-100 Phishing)
    SAFE_MAX_SCORE: int = 30
    SUSPICIOUS_MAX_SCORE: int = 60

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
