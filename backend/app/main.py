"""
PhishGuard India — Main FastAPI Application Entry Point
Supports both /api/v1/* routes and Capstone SRS aliases (/analyze-url, /analyze-text, /history).
"""
import sys
from pathlib import Path

_backend_dir = str(Path(__file__).resolve().parent.parent)
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.api.v1.endpoints.analyze import analyze_message_endpoint, analyze_url_endpoint
from app.api.v1.endpoints.history import list_history
from app.api.v1.router import api_router
from app.core.config import settings
from app.db.session import get_db, init_db
from app.schemas.analysis import MessageAnalyzeRequest, UrlAnalyzeRequest
from app.services.ml_models import get_ml_models


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    get_ml_models()
    yield


def create_app() -> FastAPI:
    init_db()
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="PhishGuard India — Phishing URL, Scam Message & QR Code Detection Platform",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(api_router, prefix="/api/v1")

    @app.get("/health")
    def health():
        return {"status": "ok", "version": settings.APP_VERSION}

    # Capstone Brief compatibility aliases (Student 4)
    @app.post("/analyze-url")
    def compat_analyze_url(payload: UrlAnalyzeRequest, db: Session = Depends(get_db)):
        return analyze_url_endpoint(payload, db)

    @app.post("/analyze-text")
    def compat_analyze_text(payload: MessageAnalyzeRequest, db: Session = Depends(get_db)):
        return analyze_message_endpoint(payload, db)

    @app.get("/history")
    def compat_history(db: Session = Depends(get_db)):
        return list_history(page=1, page_size=20, db=db)

    return app


app = create_app()
