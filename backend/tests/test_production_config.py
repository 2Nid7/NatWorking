"""
Focused tests for Task W2.2: Production configuration, security guardrails,
API documentation toggles, same-origin CORS hardening, and idempotent logging.
"""

import io
import logging
from pathlib import Path
import secrets
import sys
import httpx
from pydantic import ValidationError
import pytest

from app.core.config import ROOT_DIR, Settings
from app.core.logging import (
    _LANSHIELD_HANDLER_ATTR,
    _LOG_FORMAT,
    _NOISY_THIRD_PARTY_LOGGERS,
    configure_logging,
)
from app.main import create_app


def _make_strong_test_jwt_secret() -> str:
    """Generate a high-entropy random URL-safe secret strictly in memory for test cases."""
    return secrets.token_urlsafe(32)


def test_development_config_preserves_compatible_defaults() -> None:
    """Verify development mode keeps Vite CORS, docs enabled, UI serving off, and dev JWT."""
    dev_settings = Settings(_env_file=None, APP_ENV="development")

    assert dev_settings.is_production is False
    assert dev_settings.SERVE_FRONTEND is False
    assert dev_settings.ENABLE_API_DOCS is True
    assert dev_settings.cors_origins_list == [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    assert dev_settings.resolved_frontend_dist_dir == (ROOT_DIR / "frontend" / "dist").resolve()


@pytest.mark.parametrize(
    "weak_secret",
    [
        "",
        "   ",
        "dev-insecure-fallback-secret-change-in-env-32chars",
        "change_me_to_a_long_random_secret_key_at_least_32_chars",
        "too-short-secret-1234",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "changeme-but-padded-past-32-characters-long",
    ],
)
def test_production_rejects_insecure_or_weak_jwt_secrets_without_leaking(
    weak_secret: str,
) -> None:
    """
    Production mode must fail fast with an actionable error on fallback, empty,
    short (<32 byte), or low-entropy JWT secrets without exposing the secret string.
    """
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, APP_ENV="production", JWT_SECRET_KEY=weak_secret)

    error_text = str(exc_info.value)
    assert "JWT_SECRET_KEY" in error_text
    if weak_secret.strip():
        assert weak_secret.strip() not in error_text


def test_production_accepts_strong_jwt_secret_and_applies_safe_defaults() -> None:
    """Verify valid production settings apply explicit defaults and safe path resolution."""
    strong_secret = _make_strong_test_jwt_secret()
    prod_settings = Settings(
        _env_file=None,
        APP_ENV="production",
        JWT_SECRET_KEY=strong_secret,
        FRONTEND_DIST_DIR="frontend/dist",
    )

    assert prod_settings.is_production is True
    assert prod_settings.SERVE_FRONTEND is True
    assert prod_settings.ENABLE_API_DOCS is False
    assert prod_settings.cors_origins_list == []
    assert prod_settings.resolved_frontend_dist_dir == (ROOT_DIR / "frontend" / "dist").resolve()


async def test_api_documentation_disabled_in_production_and_enabled_in_dev(
    isolated_logging_state: None,
) -> None:
    """
    Production mode disables /docs, /redoc, and /openapi.json unless explicitly enabled;
    development mode preserves all three endpoints.
    """
    dev_app = create_app(Settings(_env_file=None, APP_ENV="development"))
    assert dev_app.docs_url == "/docs"
    assert dev_app.redoc_url == "/redoc"
    assert dev_app.openapi_url == "/openapi.json"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=dev_app), base_url="http://test"
    ) as client:
        assert (await client.get("/docs")).status_code == 200
        assert (await client.get("/redoc")).status_code == 200
        assert (await client.get("/openapi.json")).status_code == 200

    prod_app = create_app(
        Settings(
            _env_file=None,
            APP_ENV="production",
            JWT_SECRET_KEY=_make_strong_test_jwt_secret(),
        )
    )
    assert prod_app.docs_url is None
    assert prod_app.redoc_url is None
    assert prod_app.openapi_url is None

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app), base_url="http://test"
    ) as client:
        assert (await client.get("/docs")).status_code == 404
        assert (await client.get("/redoc")).status_code == 404
        assert (await client.get("/openapi.json")).status_code == 404

    override_app = create_app(
        Settings(
            _env_file=None,
            APP_ENV="production",
            JWT_SECRET_KEY=_make_strong_test_jwt_secret(),
            ENABLE_API_DOCS=True,
        )
    )
    assert override_app.openapi_url == "/openapi.json"


async def test_empty_production_cors_blocks_arbitrary_origins_and_forbids_wildcard(
    isolated_logging_state: None,
) -> None:
    """
    Empty CORS_ORIGINS in production never falls back to `*` or arbitrary cross-origin
    headers, while explicit wildcard `*` configuration is rejected immediately.
    """
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            APP_ENV="production",
            JWT_SECRET_KEY=_make_strong_test_jwt_secret(),
            CORS_ORIGINS="*",
        )

    prod_app = create_app(
        Settings(
            _env_file=None,
            APP_ENV="production",
            JWT_SECRET_KEY=_make_strong_test_jwt_secret(),
            CORS_ORIGINS="",
        )
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app), base_url="http://test"
    ) as client:
        preflight = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "https://attacker.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in {
            k.lower() for k in preflight.headers.keys()
        }


def test_logging_configuration_is_idempotent_across_repeated_create_app_calls(
    isolated_logging_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Repeated `configure_logging` / `create_app` calls never duplicate handlers or keep stale levels."""
    strong_secret = _make_strong_test_jwt_secret()
    root_logger = logging.getLogger()
    # Simulate an earlier caller leaving root at DEBUG before production initialization.
    root_logger.setLevel(logging.DEBUG)

    create_app(Settings(_env_file=None, APP_ENV="development"))
    create_app(Settings(_env_file=None, APP_ENV="test"))
    prod_settings = Settings(_env_file=None, APP_ENV="production", JWT_SECRET_KEY=strong_secret)
    prod_app = create_app(prod_settings)
    assert prod_app.state.settings is prod_settings
    configure_logging(app_env="production")

    managed_handlers = [
        h for h in root_logger.handlers if getattr(h, "_lanshield_console_handler", False)
    ]
    assert len(managed_handlers) == 1
    assert root_logger.level == logging.INFO
    assert logging.getLogger("app").level == logging.INFO
    assert logging.getLogger("httpx").level == logging.WARNING

    with caplog.at_level(logging.INFO, logger="app"):
        module_logger = logging.getLogger("app.test_module")
        module_logger.info("Production logging initialized safely")
    assert "Production logging initialized safely" in caplog.text

    # Switch back to development and confirm levels update without stacking handlers.
    configure_logging(app_env="development")
    assert len(
        [h for h in root_logger.handlers if getattr(h, "_lanshield_console_handler", False)]
    ) == 1
    assert logging.getLogger("app").level == logging.DEBUG
    assert logging.getLogger("httpx").level == logging.INFO


@pytest.mark.parametrize("valid_env", ["development", "production", "test", "  Production "])
def test_app_env_validation_accepts_known_environments(valid_env: str) -> None:
    """Only explicit `development`, `production`, and `test` APP_ENV values are valid."""
    kwargs = {"_env_file": None, "APP_ENV": valid_env}
    if valid_env.strip().lower() == "production":
        kwargs["JWT_SECRET_KEY"] = _make_strong_test_jwt_secret()

    loaded = Settings(**kwargs)
    assert loaded.APP_ENV == valid_env.strip().lower()


@pytest.mark.parametrize("invalid_env", ["prodution", "prod", "staging", "", "   "])
def test_app_env_validation_rejects_typos_and_unknown_values(invalid_env: str) -> None:
    """
    Typos like `prodution` must raise a clear error instead of silently falling back
    to development mode and bypassing production JWT/docs/CORS security checks.
    """
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, APP_ENV=invalid_env)

    assert "APP_ENV" in str(exc_info.value)


def test_copied_env_example_scenario_for_dev_and_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Copying `.env.example` and switching ONLY `APP_ENV=production` (+ a strong JWT secret)
    must not retain development Vite CORS origins, API docs, or UI-disabled behavior.
    """
    for key in (
        "APP_ENV",
        "CORS_ORIGINS",
        "SERVE_FRONTEND",
        "ENABLE_API_DOCS",
        "FRONTEND_DIST_DIR",
        "JWT_SECRET_KEY",
    ):
        monkeypatch.delenv(key, raising=False)

    template_text = (ROOT_DIR / ".env.example").read_text(encoding="utf-8")

    # 1. Exact copy of `.env.example` defaults cleanly to development mode.
    dev_env_file = tmp_path / ".env.dev"
    dev_env_file.write_text(template_text, encoding="utf-8")
    dev_settings = Settings(_env_file=dev_env_file)
    assert dev_settings.APP_ENV == "development"
    assert dev_settings.SERVE_FRONTEND is False
    assert dev_settings.ENABLE_API_DOCS is True
    assert dev_settings.cors_origins_list == [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # 2. Switching APP_ENV to production without setting a real JWT secret must fail.
    prod_placeholder_file = tmp_path / ".env.prod_bad"
    prod_placeholder_file.write_text(
        template_text.replace("APP_ENV=development", "APP_ENV=production"),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=prod_placeholder_file)
    assert "JWT_SECRET_KEY" in str(exc_info.value)
    assert "change_me_to_a_long_random_secret_key_at_least_32_chars" not in str(exc_info.value)

    # 3. Switching APP_ENV to production + real random JWT_SECRET_KEY leaves CORS empty.
    strong_secret = _make_strong_test_jwt_secret()
    prod_good_file = tmp_path / ".env.prod_good"
    prod_good_text = template_text.replace("APP_ENV=development", "APP_ENV=production").replace(
        "JWT_SECRET_KEY=change_me_to_a_long_random_secret_key_at_least_32_chars",
        f"JWT_SECRET_KEY={strong_secret}",
    )
    prod_good_file.write_text(prod_good_text, encoding="utf-8")
    prod_settings = Settings(_env_file=prod_good_file)

    assert prod_settings.APP_ENV == "production"
    assert prod_settings.SERVE_FRONTEND is True
    assert prod_settings.ENABLE_API_DOCS is False
    assert prod_settings.cors_origins_list == []


@pytest.fixture
def isolated_logging_state():
    """
    Snapshot and restore global Python `logging` state around a test so repeated
    `configure_logging` / `create_app` calls never contaminate unrelated tests.
    """
    root_logger = logging.getLogger()
    app_logger = logging.getLogger("app")

    prev_root_level = root_logger.level
    prev_root_handlers = list(root_logger.handlers)
    prev_app_level = app_logger.level
    prev_app_propagate = app_logger.propagate
    prev_third_party_levels = {
        name: logging.getLogger(name).level for name in _NOISY_THIRD_PARTY_LOGGERS
    }

    # Remove any previously attached LANShield console handler so each test starts clean.
    for handler in list(root_logger.handlers):
        if getattr(handler, _LANSHIELD_HANDLER_ATTR, False):
            root_logger.removeHandler(handler)

    try:
        yield
    finally:
        root_logger.handlers.clear()
        for handler in prev_root_handlers:
            root_logger.addHandler(handler)
        root_logger.setLevel(prev_root_level)
        app_logger.setLevel(prev_app_level)
        app_logger.propagate = prev_app_propagate
        for name, level in prev_third_party_levels.items():
            logging.getLogger(name).setLevel(level)


def test_settings_repr_redacts_all_secrets_and_database_url() -> None:
    """
    Verify `repr(prod_settings)` leaks none of JWT_SECRET_KEY, POSTGRES_PASSWORD,
    PIHOLE_API_PASSWORD, INITIAL_ADMIN_PASSWORD, or the computed database_url while
    keeping `database_url` accessible and properly formatted.
    """
    jwt_secret = _make_strong_test_jwt_secret()
    pg_password = "PgUniqueSecretPassword!991"
    pihole_password = "PiholeUniquePassword!882"
    admin_password = "AdminUniquePassword!773"

    prod_settings = Settings(
        _env_file=None,
        APP_ENV="production",
        JWT_SECRET_KEY=jwt_secret,
        POSTGRES_USER="lanshield_prod",
        POSTGRES_PASSWORD=pg_password,
        POSTGRES_HOST="127.0.0.1",
        POSTGRES_PORT=5432,
        POSTGRES_DB="lanshield_prod_db",
        PIHOLE_API_PASSWORD=pihole_password,
        INITIAL_ADMIN_PASSWORD=admin_password,
    )

    expected_url = (
        "postgresql+asyncpg://lanshield_prod:PgUniqueSecretPassword!991"
        "@127.0.0.1:5432/lanshield_prod_db"
    )
    assert prod_settings.database_url == expected_url

    rendered = repr(prod_settings)
    for sensitive_value in (
        jwt_secret,
        pg_password,
        pihole_password,
        admin_password,
        prod_settings.database_url,
    ):
        assert sensitive_value not in rendered


def test_production_logging_suppresses_debug_and_retains_info(
    isolated_logging_state: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    In production mode, propagated `app.*` DEBUG records must be suppressed while
    INFO records are formatted and emitted cleanly.
    """
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stream)

    configure_logging(app_env="production")
    child_logger = logging.getLogger("app.services.probe_module")
    child_logger.debug("SUPPRESSED_DEBUG_RECORD")
    child_logger.info("RETAINED_INFO_RECORD")

    output = stream.getvalue()
    assert "SUPPRESSED_DEBUG_RECORD" not in output
    assert "RETAINED_INFO_RECORD" in output
    assert "app.services.probe_module" in output


def test_repeated_logging_init_keeps_single_handler_and_valid_formatter(
    isolated_logging_state: None,
) -> None:
    """
    Repeated `create_app` / `configure_logging` calls must maintain exactly one
    LANShield-managed handler and restore its expected formatter cleanly.
    """
    prod_settings = Settings(
        _env_file=None,
        APP_ENV="production",
        JWT_SECRET_KEY=_make_strong_test_jwt_secret(),
    )
    dev_settings = Settings(_env_file=None, APP_ENV="development")

    create_app(dev_settings)
    create_app(prod_settings)

    root_logger = logging.getLogger()
    managed = [
        h for h in root_logger.handlers if getattr(h, _LANSHIELD_HANDLER_ATTR, False)
    ]
    assert len(managed) == 1

    # Simulate stale/missing formatter before re-initializing; configure_logging must restore it.
    managed[0].setFormatter(None)
    configure_logging(app_env="production")

    managed_after = [
        h for h in root_logger.handlers if getattr(h, _LANSHIELD_HANDLER_ATTR, False)
    ]
    assert len(managed_after) == 1
    assert managed_after[0].formatter is not None
    assert managed_after[0].formatter._fmt == _LOG_FORMAT


