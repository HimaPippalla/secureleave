"""Small in-memory sliding-window limiter (single-process).

For multi-replica deployments swap the store for Redis; the interface stays the same.
X-Forwarded-For is NOT trusted here; run uvicorn with --proxy-headers and
--forwarded-allow-ips set to your reverse proxy if you deploy behind one.
"""

import time
from collections import defaultdict, deque
from collections.abc import Callable
from threading import Lock

from fastapi import HTTPException, Request

from .config import get_settings


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str, limit: int, window: int = 60) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def rate_limit(scope: str, setting_name: str) -> Callable[[Request], None]:
    def dependency(request: Request) -> None:
        limit = getattr(get_settings(), setting_name)
        if not limiter.allow(f"{scope}:{client_ip(request)}", limit):
            raise HTTPException(429, "Too many requests", headers={"Retry-After": "60"})

    return dependency
