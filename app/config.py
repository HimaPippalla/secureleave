"""Central configuration. All secrets come from the environment - never from code."""

import os
from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # SECRETS_DIR lets Kubernetes/Docker mount secrets as files (one file per field, e.g. secret_key)
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", secrets_dir=os.environ.get("SECRETS_DIR"))

    env: str = "development"  # development | test | ci | production
    database_url: str = "sqlite:///./secureleave.db"

    # No defaults on purpose: the app refuses to start without strong secrets.
    secret_key: str = Field(min_length=32)  # signs JWT access tokens
    audit_hmac_key: str = Field(min_length=32)  # keys the audit-log hash chain

    jwt_issuer: str = "secureleave"
    jwt_audience: str = "secureleave-api"
    access_token_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_days: int = Field(default=7, ge=1, le=30)

    max_failed_logins: int = Field(default=5, ge=3, le=20)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    login_rate_limit: int = 10  # requests / minute / IP on /auth/login
    global_rate_limit: int = 120  # requests / minute / IP overall

    allowed_email_domain: str | None = None  # e.g. "iiitkottayam.ac.in"
    cors_origins: list[str] = []
    max_body_bytes: int = 65_536

    @model_validator(mode="after")
    def _check_secrets(self) -> "Settings":
        if self.secret_key == self.audit_hmac_key:
            raise ValueError("SECRET_KEY and AUDIT_HMAC_KEY must be different (key separation)")
        if self.env == "production" and "change-me" in self.secret_key.lower():
            raise ValueError("Placeholder secret detected in production")
        return self

    @property
    def is_production(self) -> bool:
        return self.env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
