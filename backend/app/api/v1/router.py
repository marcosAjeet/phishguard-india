"""API v1 Router"""
from fastapi import APIRouter
from app.api.v1.endpoints import analyze, feedback, history, stats

api_router = APIRouter()
api_router.include_router(analyze.router, tags=["analysis"])
api_router.include_router(history.router, tags=["history"])
api_router.include_router(stats.router, tags=["stats"])
api_router.include_router(feedback.router, tags=["feedback & evaluation"])
