"""Application configuration loaded via environment variables."""

from __future__ import annotations

import base64
import hashlib
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SHADEGUARD_", env_file=".env", extra="ignore")

    app_name: str = "ShadeGuard API"
    version: str = "0.1.0"
    environment: str = "development"
    database_url: str = "sqlite:///./shadeguard.db"

    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    encryption_key: str | None = None
    access_token_expire_minutes: int = 480

    allowed_scan_roots: str = Field(default_factory=lambda: str(Path.cwd()))
    allow_private_urls: bool = False
    rate_limit_per_minute: int = 240
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    github_client_id: str | None = None
    github_client_secret: str | None = None
    github_redirect_uri: str = "http://localhost:3000/integrations"

    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    openai_api_key: str | None = None
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"

    celery_enabled: bool = False
    celery_broker_url: str = "redis://localhost:6379/0"
    celery_result_backend: str = "redis://localhost:6379/1"

    def parsed_scan_roots(self) -> list[Path]:
        return [Path(p.strip()).expanduser().resolve() for p in self.allowed_scan_roots.split(",") if p.strip()]

    def parsed_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def fernet_key_bytes(self) -> bytes:
        if self.encryption_key:
            return self.encryption_key.encode("utf-8")
        digest = hashlib.sha256(self.secret_key.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)


@lru_cache
def get_settings() -> Settings:
    return Settings()
