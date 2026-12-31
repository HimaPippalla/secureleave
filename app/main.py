import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import models  # noqa: F401  (register tables)
from .config import get_settings
from .database import Base, engine
from .ratelimit import client_ip, limiter
from .routers import admin, auth, leaves

log = logging.getLogger("secureleave")
settings = get_settings()

_DOC_PATHS = ("/docs", "/redoc", "/openapi.json")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    Base.metadata.create_all(engine)  # use Alembic migrations for real deployments
    yield


app = FastAPI(
    title="SecureLeave API",
    version="1.0.0",
    lifespan=lifespan,
    # Interactive docs/OpenAPI schema are disabled in production (smaller attack surface).
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None,
    openapi_url=None if settings.is_production else "/openapi.json",
)

if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,  # explicit allow-list, never "*"
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
    )


@app.middleware("http")
async def guardrails(request: Request, call_next):
    # 1. global per-IP rate limit
    if not limiter.allow(f"global:{client_ip(request)}", settings.global_rate_limit):
        return JSONResponse({"detail": "Too many requests"}, status_code=429, headers={"Retry-After": "60"})
    # 2. request body size cap
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > settings.max_body_bytes:
        return JSONResponse({"detail": "Request body too large"}, status_code=413)

    response = await call_next(request)

    # 3. security headers
    h = response.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Cache-Control"] = "no-store"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    if settings.is_production:
        h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if request.url.path not in _DOC_PATHS:
        h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception) -> JSONResponse:
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)  # no stack traces to clients


@app.get("/healthz", tags=["meta"])
def healthz() -> dict[str, str]:
    return {"status": "ok"}


app.include_router(auth.router)
app.include_router(leaves.router)
app.include_router(admin.router)
