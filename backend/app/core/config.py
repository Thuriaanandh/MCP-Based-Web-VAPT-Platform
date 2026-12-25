"""Configuration management via Pydantic Settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "MCP-Based Web VAPT Platform"
    APP_VERSION: str = "2.0.0"
    DEBUG: bool = False

    # Network & CORS
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    # Security
    API_KEY: str = ""  # Empty disables auth for local dev; set in production
    RATE_LIMIT_REQUESTS: int = 60
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    ALLOW_PRIVATE_TARGETS: bool = True  # Set false on multi-tenant / internet-facing deployments
    ALLOW_CLOUD_METADATA: bool = False  # Always block 169.254.169.254 etc. by default

    # Scanner defaults (safe, non-destructive limits)
    REQUEST_TIMEOUT_SECONDS: float = 10.0
    MAX_CRAWL_PAGES: int = 15
    MAX_CRAWL_DEPTH: int = 2
    MAX_CONCURRENT_REQUESTS: int = 6
    USER_AGENT: str = "MCP-WebVAPT/2.0 (Authorized Defensive Security Assessment)"
    VERIFY_TLS: bool = False  # Allow inspecting self-signed certs on staging/dev targets

    # Storage
    DATABASE_URL: str = ""  # Defaults to sqlite+aiosqlite:///./data/webvapt.db

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def resolved_database_url(self) -> str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        data_dir = Path("data")
        data_dir.mkdir(parents=True, exist_ok=True)
        return f"sqlite+aiosqlite:///{(data_dir / 'webvapt.db').as_posix()}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
