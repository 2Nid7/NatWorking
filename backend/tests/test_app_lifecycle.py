"""
Focused lifecycle tests for Step 4 of W2.4:
- Application-scoped DB engine, session factory, and Pi-hole adapter ownership
- Startup fault tolerance (offline PostgreSQL or Pi-hole initialization errors)
- Settings-aware initial admin seeding during lifespan startup
- Independent shutdown cleanup and partial-startup resource disposal
- Multiple independent FastAPI apps and repeated lifespan executions
- Health endpoint app-scoped DB engine wiring and non-lifespan fallbacks

All tests run cleanly without requiring a live PostgreSQL server or Pi-hole instance.
"""

import asyncio
import logging
import secrets
from typing import Optional
from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.config import Settings
from app.core.logging import _LANSHIELD_HANDLER_ATTR, _NOISY_THIRD_PARTY_LOGGERS
from app.db import session as db_session_module
from app.integrations.pihole import client as pihole_client_module
from app.integrations.pihole.client import PiholeV6Adapter
from app.main import create_app


@pytest.fixture
def isolated_logging_state():
    """Snapshot and restore global logging state around tests invoking create_app()."""
    root_logger = logging.getLogger()
    app_logger = logging.getLogger("app")

    prev_root_level = root_logger.level
    prev_root_handlers = list(root_logger.handlers)
    prev_app_level = app_logger.level
    prev_app_propagate = app_logger.propagate
    prev_third_party = {
        name: logging.getLogger(name).level for name in _NOISY_THIRD_PARTY_LOGGERS
    }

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
        for name, level in prev_third_party.items():
            logging.getLogger(name).setLevel(level)


def _make_app_settings(**overrides: object) -> Settings:
    """Construct isolated Settings in memory without reading the workspace `.env`."""
    defaults: dict[str, object] = {
        "_env_file": None,
        "APP_ENV": "test",
        "JWT_SECRET_KEY": secrets.token_urlsafe(32),
        "SERVE_FRONTEND": False,
        "POSTGRES_USER": "lanshield_test",
        "POSTGRES_PASSWORD": "TestPgPassword!987",
        "POSTGRES_DB": "lanshield_test_db",
        "POSTGRES_HOST": "127.0.0.1",
        "POSTGRES_PORT": 5432,
        "PIHOLE_BASE_URL": "http://127.0.0.1:8080",
        "PIHOLE_API_PASSWORD": "TestPiholePassword!654",
        "INITIAL_ADMIN_USERNAME": "test_admin",
        "INITIAL_ADMIN_PASSWORD": "TestAdminPassword!321",
    }
    defaults.update(overrides)
    return Settings(**defaults)


class _SpyEngine:
    """
    Lightweight proxy around a real `AsyncEngine` so tests can observe
    `dispose()`/`connect()` calls without mutating slotted `AsyncEngine` attributes.
    """

    def __init__(
        self,
        real_engine: AsyncEngine,
        *,
        fail_dispose: Optional[Exception] = None,
        connect_ctx: Optional[object] = None,
    ) -> None:
        self._real = real_engine
        self._fail_dispose = fail_dispose
        self._connect_ctx = connect_ctx
        self.dispose_calls = 0
        self.connect_calls = 0

    async def dispose(self) -> None:
        self.dispose_calls += 1
        await self._real.dispose()
        if self._fail_dispose is not None:
            raise self._fail_dispose

    def connect(self) -> object:
        self.connect_calls += 1
        if self._connect_ctx is not None:
            return self._connect_ctx
        return self._real.connect()


def _make_mock_conn_ctx() -> tuple[MagicMock, AsyncMock]:
    """Build an async context manager mock for `engine.connect()` (`SELECT 1`)."""
    mock_conn = AsyncMock()
    mock_conn_ctx = MagicMock()
    mock_conn_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_conn_ctx.__aexit__ = AsyncMock(return_value=None)
    return mock_conn_ctx, mock_conn


async def test_lifespan_creates_app_scoped_resources_on_startup_not_in_create_app(
    isolated_logging_state: None,
) -> None:
    """Resources remain None until lifespan starts, then stay distinct from module globals."""
    app_settings = _make_app_settings(
        POSTGRES_DB="scoped_db_one",
        PIHOLE_BASE_URL="http://127.0.0.1:18080",
    )
    application = create_app(app_settings)

    assert application.state.db_engine is None
    assert application.state.db_session_factory is None
    assert application.state.pihole_adapter is None

    with patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)):
        async with application.router.lifespan_context(application):
            db_engine = application.state.db_engine
            session_factory = application.state.db_session_factory
            pihole_adapter = application.state.pihole_adapter

            assert isinstance(db_engine, AsyncEngine)
            assert session_factory is not None
            assert session_factory.kw["bind"] is db_engine
            assert isinstance(pihole_adapter, PiholeV6Adapter)
            assert pihole_adapter._base_url == "http://127.0.0.1:18080"

            assert db_engine is not db_session_module.engine
            assert session_factory is not db_session_module.AsyncSessionLocal
            assert pihole_adapter is not pihole_client_module.pihole_adapter


async def test_lifespan_passes_active_settings_to_initial_admin_seed(
    isolated_logging_state: None,
) -> None:
    """Startup seeding uses the app-scoped session factory and active application settings."""
    custom_settings = _make_app_settings(
        INITIAL_ADMIN_USERNAME="scoped_seed_admin",
        INITIAL_ADMIN_EMAIL="scoped@lanshield.local",
        INITIAL_ADMIN_PASSWORD="ScopedSeedPassword!999",
    )
    application = create_app(custom_settings)

    with patch(
        "app.main.ensure_initial_admin", new=AsyncMock(return_value=True)
    ) as mock_seed:
        async with application.router.lifespan_context(application):
            pass

    mock_seed.assert_awaited_once()
    args, kwargs = mock_seed.await_args
    assert len(args) == 1
    assert kwargs["app_settings"] is custom_settings


async def test_lifespan_starts_when_database_initialization_or_seeding_fails(
    isolated_logging_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """DB seed failure or DB factory failure never crashes FastAPI startup or leaks secrets."""
    secret_settings = _make_app_settings(
        POSTGRES_PASSWORD="PgSecretShouldNeverLog!111",
        INITIAL_ADMIN_PASSWORD="AdminSecretShouldNeverLog!222",
    )

    # Case A: Database engine exists, but seeding fails (e.g., PostgreSQL offline/unmigrated)
    app_seed_fail = create_app(secret_settings)
    with (
        caplog.at_level(logging.WARNING, logger="app.main"),
        patch(
            "app.main.ensure_initial_admin",
            new=AsyncMock(side_effect=OSError("PgSecretShouldNeverLog!111 connection refused")),
        ),
    ):
        async with app_seed_fail.router.lifespan_context(app_seed_fail):
            assert app_seed_fail.state.db_engine is not None
            assert app_seed_fail.state.pihole_adapter is not None

    assert "Skipping initial admin seed during startup" in caplog.text
    assert "PgSecretShouldNeverLog!111" not in caplog.text
    assert "AdminSecretShouldNeverLog!222" not in caplog.text

    # Case B: create_db_resources itself fails; Pi-hole adapter still initializes and cleans up
    caplog.clear()
    app_factory_fail = create_app(secret_settings)
    with (
        caplog.at_level(logging.WARNING, logger="app.main"),
        patch(
            "app.main.create_db_resources",
            side_effect=RuntimeError("PgSecretShouldNeverLog!111 invalid driver"),
        ),
    ):
        async with app_factory_fail.router.lifespan_context(app_factory_fail):
            assert app_factory_fail.state.db_engine is None
            assert app_factory_fail.state.db_session_factory is None
            assert isinstance(app_factory_fail.state.pihole_adapter, PiholeV6Adapter)
            created_adapter = app_factory_fail.state.pihole_adapter

    assert created_adapter._client.is_closed is True
    assert app_factory_fail.state.pihole_adapter is None
    assert "Database resource initialization failed during startup" in caplog.text
    assert "PgSecretShouldNeverLog!111" not in caplog.text


async def test_lifespan_starts_when_pihole_initialization_fails(
    isolated_logging_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Pi-hole adapter construction error logs safely and still disposes DB resources."""
    pihole_secret = "PiholeSecretShouldNeverLog!333"
    settings_obj = _make_app_settings(PIHOLE_API_PASSWORD=pihole_secret)
    application = create_app(settings_obj)
    real_engine, real_factory = db_session_module.create_db_resources(settings_obj.database_url)
    spy_engine = _SpyEngine(real_engine)

    try:
        with (
            caplog.at_level(logging.WARNING, logger="app.main"),
            patch("app.main.create_db_resources", return_value=(spy_engine, real_factory)),
            patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)),
            patch(
                "app.main.PiholeV6Adapter",
                side_effect=ValueError(f"{pihole_secret} bad URL"),
            ),
        ):
            async with application.router.lifespan_context(application):
                assert application.state.db_engine is spy_engine
                assert application.state.pihole_adapter is None
    finally:
        if spy_engine.dispose_calls == 0:
            await real_engine.dispose()

    assert spy_engine.dispose_calls == 1
    assert "Pi-hole adapter initialization failed during startup" in caplog.text
    assert pihole_secret not in caplog.text
    assert application.state.db_engine is None
    assert application.state.db_session_factory is None


async def test_lifespan_shutdown_closes_app_resources_without_touching_globals(
    isolated_logging_state: None,
) -> None:
    """Normal shutdown closes app-scoped adapter/engine, clears state, and leaves globals intact."""
    settings_obj = _make_app_settings()
    application = create_app(settings_obj)
    real_engine, real_factory = db_session_module.create_db_resources(settings_obj.database_url)
    spy_engine = _SpyEngine(real_engine)

    global_sentinel_engine = MagicMock(spec=AsyncEngine)
    global_sentinel_engine.dispose = AsyncMock()

    try:
        with (
            patch("app.main.create_db_resources", return_value=(spy_engine, real_factory)),
            patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)),
            patch.object(db_session_module, "engine", global_sentinel_engine),
            patch.object(
                pihole_client_module.pihole_adapter, "close", new=AsyncMock()
            ) as global_pihole_close,
        ):
            async with application.router.lifespan_context(application):
                scoped_adapter = application.state.pihole_adapter
                assert application.state.db_engine is spy_engine
                assert scoped_adapter is not None
    finally:
        if spy_engine.dispose_calls == 0:
            await real_engine.dispose()

    assert scoped_adapter._client.is_closed is True
    assert spy_engine.dispose_calls == 1
    assert application.state.pihole_adapter is None
    assert application.state.db_session_factory is None
    assert application.state.db_engine is None
    global_pihole_close.assert_not_awaited()
    global_sentinel_engine.dispose.assert_not_awaited()


async def test_lifespan_cleanup_isolates_pihole_close_failure_from_db_disposal(
    isolated_logging_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Pi-hole close() error still allows DB engine disposal and does not mask app errors."""
    settings_obj = _make_app_settings()
    application = create_app(settings_obj)
    real_engine, real_factory = db_session_module.create_db_resources(settings_obj.database_url)
    spy_engine = _SpyEngine(real_engine)

    try:
        with (
            caplog.at_level(logging.ERROR, logger="app.main"),
            patch("app.main.create_db_resources", return_value=(spy_engine, real_factory)),
            patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)),
        ):
            with pytest.raises(RuntimeError, match="primary app error"):
                async with application.router.lifespan_context(application):
                    scoped_adapter = application.state.pihole_adapter
                    assert scoped_adapter is not None
                    original_adapter_close = scoped_adapter.close

                    async def failing_close() -> None:
                        await original_adapter_close()
                        raise OSError("pihole socket teardown error")

                    scoped_adapter.close = failing_close  # type: ignore[method-assign]
                    raise RuntimeError("primary app error")
    finally:
        if spy_engine.dispose_calls == 0:
            await real_engine.dispose()

    assert spy_engine.dispose_calls == 1
    assert application.state.pihole_adapter is None
    assert application.state.db_session_factory is None
    assert application.state.db_engine is None
    assert "Failed to close app-scoped Pi-hole adapter during shutdown" in caplog.text


async def test_lifespan_cleanup_isolates_db_disposal_failure_from_pihole_close(
    isolated_logging_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Database dispose() failure logs cleanly and still allows Pi-hole cleanup."""
    settings_obj = _make_app_settings()
    application = create_app(settings_obj)
    real_engine, real_factory = db_session_module.create_db_resources(settings_obj.database_url)
    spy_engine = _SpyEngine(
        real_engine, fail_dispose=OSError("pg pool dispose failure")
    )

    try:
        with (
            caplog.at_level(logging.ERROR, logger="app.main"),
            patch("app.main.create_db_resources", return_value=(spy_engine, real_factory)),
            patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)),
        ):
            async with application.router.lifespan_context(application):
                scoped_adapter = application.state.pihole_adapter
                assert scoped_adapter is not None
    finally:
        if spy_engine.dispose_calls == 0:
            await real_engine.dispose()

    assert spy_engine.dispose_calls == 1
    assert scoped_adapter._client.is_closed is True
    assert application.state.pihole_adapter is None
    assert application.state.db_session_factory is None
    assert application.state.db_engine is None
    assert "Failed to dispose app-scoped database engine during shutdown" in caplog.text


async def test_lifespan_partial_startup_cleans_up_created_resources_when_interrupted(
    isolated_logging_state: None,
) -> None:
    """If startup is interrupted after DB creation before Pi-hole init, DB engine still disposes."""
    settings_obj = _make_app_settings()
    application = create_app(settings_obj)
    real_engine, real_factory = db_session_module.create_db_resources(settings_obj.database_url)
    spy_engine = _SpyEngine(real_engine)

    try:
        with (
            patch("app.main.create_db_resources", return_value=(spy_engine, real_factory)),
            patch(
                "app.main.ensure_initial_admin",
                new=AsyncMock(side_effect=asyncio.CancelledError()),
            ),
        ):
            with pytest.raises(asyncio.CancelledError):
                async with application.router.lifespan_context(application):
                    pass
    finally:
        if spy_engine.dispose_calls == 0:
            await real_engine.dispose()

    assert spy_engine.dispose_calls == 1
    assert application.state.db_engine is None
    assert application.state.db_session_factory is None
    assert application.state.pihole_adapter is None


async def test_two_app_instances_own_completely_independent_resources(
    isolated_logging_state: None,
) -> None:
    """Two FastAPI apps receive separate engines, session factories, and Pi-hole clients."""
    app_a = create_app(
        _make_app_settings(
            POSTGRES_DB="tenant_a_db",
            PIHOLE_BASE_URL="http://127.0.0.1:18081",
        )
    )
    app_b = create_app(
        _make_app_settings(
            POSTGRES_DB="tenant_b_db",
            PIHOLE_BASE_URL="http://127.0.0.1:18082",
        )
    )

    with patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)):
        async with app_b.router.lifespan_context(app_b):
            async with app_a.router.lifespan_context(app_a):
                assert app_a.state.db_engine is not app_b.state.db_engine
                assert app_a.state.db_session_factory is not app_b.state.db_session_factory
                assert app_a.state.pihole_adapter is not app_b.state.pihole_adapter
                assert app_a.state.pihole_adapter._base_url == "http://127.0.0.1:18081"
                assert app_b.state.pihole_adapter._base_url == "http://127.0.0.1:18082"

            # Exiting app_a must not close app_b's Pi-hole client or clear app_b state
            assert app_a.state.pihole_adapter is None
            assert app_b.state.pihole_adapter is not None
            assert app_b.state.pihole_adapter._client.is_closed is False


async def test_repeated_lifespan_executions_create_fresh_resources(
    isolated_logging_state: None,
) -> None:
    """Re-entering lifespan on the same FastAPI app allocates fresh non-closed resources."""
    application = create_app(_make_app_settings())

    with patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)):
        async with application.router.lifespan_context(application):
            first_engine = application.state.db_engine
            first_factory = application.state.db_session_factory
            first_adapter = application.state.pihole_adapter
            assert first_adapter is not None
            assert first_adapter._client.is_closed is False

        assert first_adapter._client.is_closed is True
        assert application.state.db_engine is None

        async with application.router.lifespan_context(application):
            second_engine = application.state.db_engine
            second_factory = application.state.db_session_factory
            second_adapter = application.state.pihole_adapter

            assert second_engine is not first_engine
            assert second_factory is not first_factory
            assert second_adapter is not first_adapter
            assert second_adapter is not None
            assert second_adapter._client.is_closed is False

        assert second_adapter._client.is_closed is True


async def test_health_check_uses_app_scoped_db_engine_during_lifespan(
    isolated_logging_state: None,
) -> None:
    """`/api/v1/health` passes `app.state.db_engine` to `check_database_connection`."""
    settings_obj = _make_app_settings()
    application = create_app(settings_obj)
    mock_conn_ctx, mock_conn = _make_mock_conn_ctx()
    real_engine, real_factory = db_session_module.create_db_resources(settings_obj.database_url)
    spy_engine = _SpyEngine(real_engine, connect_ctx=mock_conn_ctx)

    global_sentinel_engine = MagicMock(spec=AsyncEngine)
    global_sentinel_engine.connect = MagicMock(
        side_effect=AssertionError("global DB engine must not be queried")
    )

    try:
        with (
            patch("app.main.create_db_resources", return_value=(spy_engine, real_factory)),
            patch("app.main.ensure_initial_admin", new=AsyncMock(return_value=False)),
            patch.object(db_session_module, "engine", global_sentinel_engine),
        ):
            async with application.router.lifespan_context(application):
                scoped_adapter = application.state.pihole_adapter
                assert application.state.db_engine is spy_engine
                assert scoped_adapter is not None

                with patch.object(
                    scoped_adapter, "is_reachable", new=AsyncMock(return_value=True)
                ):
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=application), base_url="http://test"
                    ) as client:
                        response = await client.get("/api/v1/health")
    finally:
        if spy_engine.dispose_calls == 0:
            await real_engine.dispose()

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database"] == "connected"
    assert payload["pihole_integration"] == "connected"
    assert spy_engine.connect_calls == 1
    mock_conn.execute.assert_awaited_once()
    global_sentinel_engine.connect.assert_not_called()


async def test_health_check_retains_global_fallback_when_lifespan_not_entered(
    isolated_logging_state: None,
) -> None:
    """Without lifespan startup, `app.state` stays empty and `/api/v1/health` uses global fallbacks."""
    application = create_app(_make_app_settings())
    assert application.state.db_engine is None
    assert application.state.pihole_adapter is None

    mock_conn_ctx, mock_conn = _make_mock_conn_ctx()
    global_mock_engine = MagicMock(spec=AsyncEngine)
    global_mock_engine.connect = MagicMock(return_value=mock_conn_ctx)

    with (
        patch.object(db_session_module, "engine", global_mock_engine),
        patch(
            "app.api.v1.health.pihole_adapter.is_reachable",
            new=AsyncMock(return_value=True),
        ) as global_pihole_probe,
    ):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application), base_url="http://test"
        ) as client:
            response = await client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    global_mock_engine.connect.assert_called_once_with()
    mock_conn.execute.assert_awaited_once()
    global_pihole_probe.assert_awaited_once_with()
