"""
Application configuration module.

Uses `pydantic-settings` to read environment variables from `.env` safely,
validate their types, and provide typed settings across the FastAPI backend.
"""

from pathlib import Path
from typing import FrozenSet, List
from pydantic import computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.network_validators import normalize_and_validate_ip

# Resolve the project root directory (three levels up from backend/app/core/config.py)
ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Strongly typed application settings loaded from environment variables."""

    # General application metadata and server settings
    APP_NAME: str = "LANShield"
    APP_ENV: str = "development"
    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8000

    # Allowed frontend origins for Cross-Origin Resource Sharing (CORS)
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Authentication and JWT settings (must be overridden via .env in production)
    JWT_SECRET_KEY: str = "dev-insecure-fallback-secret-change-in-env-32chars"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    COOKIE_SECURE: bool = False
    INITIAL_ADMIN_USERNAME: str = "admin"
    INITIAL_ADMIN_PASSWORD: str = ""

    # PostgreSQL connection settings (credentials must come from .env)
    POSTGRES_USER: str = "lanshield"
    POSTGRES_PASSWORD: str = ""
    POSTGRES_DB: str = "lanshield_db"
    POSTGRES_HOST: str = "127.0.0.1"
    POSTGRES_PORT: int = 5432

    # Prepared Pi-hole integration settings (used starting in Phase 3)
    PIHOLE_BASE_URL: str = "http://127.0.0.1:8080"
    PIHOLE_API_PASSWORD: str = ""

    # Comma-separated exact IPv4/IPv6 addresses belonging to shared DNS infrastructure
    # (loopback and Docker bridge NAT gateway) that must not be attributed to an end device.
    LANSHIELD_SHARED_DNS_CLIENT_IPS: str = "127.0.0.1,::1,172.18.0.1"

    # Tell Pydantic where to locate the .env file and ignore unrelated frontend vars
    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @computed_field
    @property
    def cors_origins_list(self) -> List[str]:
        """Split comma-separated CORS_ORIGINS into a clean list of URLs."""
        # Strip surrounding whitespace and skip empty items
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @computed_field
    @property
    def shared_dns_client_ips(self) -> FrozenSet[str]:
        """Normalize configured infrastructure DNS client IPs for exact matching."""
        # Split comma-separated config entries and ignore whitespace-only segments.
        raw_items = [
            item.strip()
            for item in self.LANSHIELD_SHARED_DNS_CLIENT_IPS.split(",")
            if item.strip()
        ]
        # Normalize both IPv4 and IPv6 strings (e.g., 0:0:0:0:0:0:0:1 -> ::1).
        normalized = [normalize_and_validate_ip(item)[0] for item in raw_items]
        return frozenset(normalized)

    @computed_field
    @property
    def database_url(self) -> str:
        """Build the asynchronous SQLAlchemy PostgreSQL connection URL."""
        # Use the asyncpg driver for non-blocking database I/O with FastAPI
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )


# Instantiate a single shared settings object for the application
settings = Settings()
