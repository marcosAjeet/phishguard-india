"""
Observability, Security Headers & Sliding-Window Rate Limiting Middleware
"""
import time
import uuid
from collections import OrderedDict, deque
from threading import Lock
from typing import Deque

import structlog
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings

logger = structlog.get_logger("phishguard.http")


class InMemoryRateLimiter:
    """Thread-safe bounded sliding-window rate limiter keyed by client IP."""

    def __init__(self, max_requests: int, window_seconds: int, max_buckets: int = 10_000) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_buckets = max(1, max_buckets)
        self._buckets: OrderedDict[str, Deque[float]] = OrderedDict()
        self._lock = Lock()
        self._last_prune = time.monotonic()

    def _prune_expired(self, cutoff: float) -> None:
        expired_keys = [
            k for k, dq in self._buckets.items()
            if not dq or dq[-1] <= cutoff
        ]
        for k in expired_keys:
            del self._buckets[k]

    def allow(self, key: str, cost: int = 1) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        cost = max(1, cost)
        with self._lock:
            if (now - self._last_prune) >= self.window_seconds or len(self._buckets) >= self.max_buckets:
                self._prune_expired(cutoff)
                self._last_prune = now

            q = self._buckets.get(key)
            if q is None:
                q = deque()
                self._buckets[key] = q
            else:
                self._buckets.move_to_end(key)

            while len(self._buckets) > self.max_buckets:
                self._buckets.popitem(last=False)

            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) + cost > self.max_requests:
                oldest = q[0] if q else now
                retry_after = max(1, int(self.window_seconds - (now - oldest)))
                return False, retry_after

            for _ in range(min(cost, self.max_requests)):
                q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = InMemoryRateLimiter(
    max_requests=settings.RATE_LIMIT_REQUESTS,
    window_seconds=settings.RATE_LIMIT_WINDOW_SEC,
)


class ObservabilityAndSecurityMiddleware(BaseHTTPMiddleware):
    """Attaches correlation IDs, structured access logs, rate limiting, and security headers."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        start = time.perf_counter()

        # Apply rate limit to analysis/mutation endpoints
        path = request.url.path
        if path.startswith(("/api/v1/analyze", "/analyze-")):
            client_ip = request.client.host if request.client else "unknown"
            allowed, retry_after = rate_limiter.allow(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "RATE_LIMIT_EXCEEDED",
                            "message": "Too many requests. Please retry shortly.",
                            "request_id": request_id,
                        }
                    },
                    headers={"Retry-After": str(retry_after), "X-Request-ID": request_id},
                )

        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        logger.info(
            "http_request",
            request_id=request_id,
            method=request.method,
            path=path,
            status_code=response.status_code,
            duration_ms=duration_ms,
        )
        return response
