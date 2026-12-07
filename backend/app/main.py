"""
PhishGuard India — Main FastAPI Application Entry Point
"""
import sys
from pathlib import Path

_backend_dir = str(Path(__file__).resolve().parent.parent)
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

from contextlib import asynccontextmanager
import structlog
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.v1.endpoints.analyze import analyze_message_endpoint, analyze_url_endpoint
from app.api.v1.endpoints.history import list_history
from app.api.v1.router import api_router
from app.core.config import settings
from app.core.middleware import ObservabilityAndSecurityMiddleware
from app.db.session import check_db_health, get_db, init_db
from app.schemas.analysis import MessageAnalyzeRequest, UrlAnalyzeRequest
from app.services.ml_models import get_ml_models

logger = structlog.get_logger("phishguard.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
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

    app.add_middleware(ObservabilityAndSecurityMiddleware)
    allowed_origins = [o for o in settings.CORS_ORIGINS if o != "*"]
    allow_creds = bool(allowed_origins) and ("*" not in settings.CORS_ORIGINS)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins or ["http://127.0.0.1:3000"],
        allow_origin_regex=settings.CORS_ORIGIN_REGEX,
        allow_credentials=allow_creds,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-Request-ID", "Accept"],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        req_id = getattr(request.state, "request_id", "unknown")
        logger.error("unhandled_exception", request_id=req_id, error=str(exc))
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal error occurred.",
                    "request_id": req_id,
                }
            },
        )

    app.include_router(api_router, prefix="/api/v1")

    @app.get("/health")
    def health():
        db_ok = check_db_health()
        return {
            "status": "ok" if db_ok else "degraded",
            "database": "connected" if db_ok else "unavailable",
            "version": settings.APP_VERSION,
        }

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
