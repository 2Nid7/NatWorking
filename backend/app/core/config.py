"""
Application configuration module.

Uses `pydantic-settings` to read environment variables from `.env` safely,
validate their types, and provide typed settings across the FastAPI backend.
"""

from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional
from pydantic import Field, ValidationError, computed_field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.network_validators import normalize_and_validate_ip

# Resolve the project root directory (three levels up from backend/app/core/config.py)
ROOT_DIR = Path(__file__).resolve().parents[3]

# Default development JWT secret preserved solely for local non-production convenience.
_DEV_FALLBACK_JWT_SECRET = "dev-insecure-fallback-secret-change-in-env-32chars"
# Default development Vite origins kept active only outside production mode.
_DEV_DEFAULT_CORS_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
# Explicitly permitted runtime environment names so typos like "prodution" fail fast.
_ALLOWED_APP_ENVS = frozenset({"development", "production", "test"})

# Known placeholder JWT secrets that must never be trusted in production deployments.
_INSECURE_JWT_PLACEHOLDERS = frozenset(
    {
        _DEV_FALLBACK_JWT_SECRET,
        "change_me_to_a_long_random_secret_key_at_least_32_chars",
    }
)
# Prefixes strongly indicating unedited template placeholders.
_INSECURE_JWT_PREFIXES = ("change_me", "changeme", "dev-insecure", "replace_me")
# Minimum HS256 secret length (32 bytes = 256 bits) matching RFC 7518 / PyJWT guidance.
_MIN_JWT_SECRET_BYTES = 32
# Minimum distinct characters to reject trivial repeated patterns like "aaaaaaaa...".
_MIN_JWT_DISTINCT_CHARS = 6


class Settings(BaseSettings):
    """Strongly typed application settings loaded from environment variables."""

    # General application metadata and server settings
    APP_NAME: str = "LANShield"
    APP_ENV: str = "development"
    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8000

    # Production hosting toggles. When omitted (`None`), defaults adapt safely from APP_ENV:
    # - development: SERVE_FRONTEND=False (Vite serves UI on :5173), ENABLE_API_DOCS=True.
    # - production:  SERVE_FRONTEND=True (FastAPI will host compiled UI), ENABLE_API_DOCS=False
    #                so unauthenticated Swagger/ReDoc/OpenAPI schema endpoints stay hidden.
    SERVE_FRONTEND: Optional[bool] = None
    # Relative or absolute path to compiled React assets; defaults to `<repo>/frontend/dist`.
    FRONTEND_DIST_DIR: str = ""
    ENABLE_API_DOCS: Optional[bool] = None

    # Allowed frontend origins for Cross-Origin Resource Sharing (CORS).
    # In production, same-origin hosting does not require CORS, so omitting CORS_ORIGINS
    # resolves to empty (`""`) instead of accidentally trusting development origins or `*`.
    CORS_ORIGINS: Optional[str] = None

    # Authentication and JWT settings (must be overridden via .env in production;
    # `repr=False` ensures secrets never appear in `repr(settings)` logs).
    JWT_SECRET_KEY: str = Field(default=_DEV_FALLBACK_JWT_SECRET, repr=False)
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    COOKIE_SECURE: Optional[bool] = None
    INITIAL_ADMIN_USERNAME: str = "admin"
    INITIAL_ADMIN_EMAIL: Optional[str] = None
    INITIAL_ADMIN_PASSWORD: str = Field(default="", repr=False)

    # PostgreSQL connection settings (credentials must come from .env)
    POSTGRES_USER: str = "lanshield"
    POSTGRES_PASSWORD: str = Field(default="", repr=False)
    POSTGRES_DB: str = "lanshield_db"
    POSTGRES_HOST: str = "127.0.0.1"
    POSTGRES_PORT: int = 5432

    # Prepared Pi-hole integration settings (used starting in Phase 3)
    PIHOLE_BASE_URL: str = "http://127.0.0.1:8080"
    PIHOLE_API_PASSWORD: str = Field(default="", repr=False)

    def __init__(self, **values: Any) -> None:
        """
        Load settings and strip raw secret input values from any ValidationError.

        Why this is necessary:
            Pydantic's default `ValidationError` embeds raw `input_value` dictionaries
            inside exception text, which would echo short/weak `JWT_SECRET_KEY` inputs
            into stderr or test logs. Redacting `input` preserves actionable error
            messages and `ValidationError` types while guaranteeing secrets never leak.
        """
        try:
            super().__init__(**values)
        except ValidationError as exc:
            sanitized_errors: List[Dict[str, Any]] = []
            for err in exc.errors():
                entry: Dict[str, Any] = {
                    "type": err["type"],
                    "loc": err["loc"],
                    "input": "[REDACTED]",
                }
                if err["type"] == "value_error":
                    orig_err = err.get("ctx", {}).get("error")
                    clean_msg = str(orig_err) if orig_err is not None else err["msg"]
                    entry["ctx"] = {"error": ValueError(clean_msg)}
                elif "ctx" in err:
                    entry["ctx"] = err["ctx"]
                sanitized_errors.append(entry)
            raise ValidationError.from_exception_data(
                self.__class__.__name__,
                sanitized_errors,
            ) from None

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
    def is_production(self) -> bool:
        """Return True when `APP_ENV` explicitly selects production mode."""
        return self.APP_ENV.strip().lower() == "production"

    @model_validator(mode="after")
    def _apply_environment_defaults_and_guardrails(self) -> "Settings":
        """
        Resolve environment-aware defaults and enforce production security guardrails.

        What this does:
            1. Normalizes `APP_ENV` and fills predictable defaults for `SERVE_FRONTEND`,
               `ENABLE_API_DOCS`, and `CORS_ORIGINS` when omitted.
            2. Validates `FRONTEND_DIST_DIR` path safety without hardcoding host paths.
            3. Rejects wildcard (`*`) CORS origins and weak/default `JWT_SECRET_KEY`
               values when running in production.
        """
        self.APP_ENV = (self.APP_ENV or "").strip().lower()
        # Reject unknown or empty APP_ENV names so typos like "prodution" cannot bypass prod checks.
        if self.APP_ENV not in _ALLOWED_APP_ENVS:
            allowed_list = ", ".join(sorted(_ALLOWED_APP_ENVS))
            raise ValueError(
                f"Configuration error: APP_ENV must be one of ({allowed_list})."
            )
        in_prod = self.APP_ENV == "production"

        # Normalize blank or whitespace-only INITIAL_ADMIN_EMAIL from .env/env vars to None
        # so empty env values match an omitted optional email cleanly.
        if self.INITIAL_ADMIN_EMAIL is not None:
            self.INITIAL_ADMIN_EMAIL = self.INITIAL_ADMIN_EMAIL.strip() or None

        # Predictable defaults prevent accidental exposure of API docs or dev origins in prod.
        if self.SERVE_FRONTEND is None:
            self.SERVE_FRONTEND = in_prod
        if self.ENABLE_API_DOCS is None:
            self.ENABLE_API_DOCS = not in_prod
        if self.CORS_ORIGINS is None:
            self.CORS_ORIGINS = "" if in_prod else _DEV_DEFAULT_CORS_ORIGINS
        if self.COOKIE_SECURE is None:
            self.COOKIE_SECURE = in_prod
        elif in_prod and not self.COOKIE_SECURE:
            raise ValueError(
                "Production configuration error: COOKIE_SECURE cannot be false when "
                "APP_ENV='production'. Serve LANShield behind HTTPS with COOKIE_SECURE=true."
            )

        # Never allow wildcard `*` CORS origins alongside cookie/JWT authentication.
        if "*" in [item.strip() for item in self.CORS_ORIGINS.split(",") if item.strip()]:
            raise ValueError(
                "Configuration error: wildcard '*' is not permitted in CORS_ORIGINS."
            )

        # Reject null-byte or path-resolution failures early on `FRONTEND_DIST_DIR`.
        if "\x00" in self.FRONTEND_DIST_DIR:
            raise ValueError("Configuration error: FRONTEND_DIST_DIR contains invalid null bytes.")

        if in_prod:
            # Because JWT signatures authenticate all admin API requests, a known dev fallback
            # or short secret in production would let attackers forge admin tokens.
            raw_secret = self.JWT_SECRET_KEY or ""
            stripped = raw_secret.strip()
            lowered = stripped.lower()
            is_known_insecure = (
                not stripped
                or stripped in _INSECURE_JWT_PLACEHOLDERS
                or lowered.startswith(_INSECURE_JWT_PREFIXES)
            )
            secret_bytes = len(stripped.encode("utf-8"))
            distinct_chars = len(set(stripped))

            if (
                is_known_insecure
                or secret_bytes < _MIN_JWT_SECRET_BYTES
                or distinct_chars < _MIN_JWT_DISTINCT_CHARS
            ):
                # Never log or include the secret value inside this exception message.
                raise ValueError(
                    "Production configuration error: JWT_SECRET_KEY must be set to a strong, "
                    "non-default random value of at least 32 bytes with sufficient character "
                    "variety (for example via: python -c \"import secrets; "
                    "print(secrets.token_urlsafe(32))\") before starting LANShield in production."
                )

        return self

    @computed_field
    @property
    def resolved_frontend_dist_dir(self) -> Path:
        """Resolve compiled React `dist` directory relative to repo root unless absolute."""
        configured = self.FRONTEND_DIST_DIR.strip()
        if not configured:
            return (ROOT_DIR / "frontend" / "dist").resolve()
        candidate = Path(configured).expanduser()
        if not candidate.is_absolute():
            candidate = ROOT_DIR / candidate
        return candidate.resolve()

    @computed_field
    @property
    def cors_origins_list(self) -> List[str]:
        """Split comma-separated CORS_ORIGINS into a clean list of explicit origin URLs."""
        if not self.CORS_ORIGINS:
            return []
        # Strip surrounding whitespace and skip empty items cleanly.
        return [
            origin.strip()
            for origin in self.CORS_ORIGINS.split(",")
            if origin.strip() and origin.strip() != "*"
        ]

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

    # Exclude `database_url` from `repr(settings)` so embedded PostgreSQL passwords
    # never appear when settings objects are formatted or logged.
    @computed_field(repr=False)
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
