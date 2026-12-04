"""
Focused unit tests for Step 2 of W2.4:
- Application-scoped database resource factory (`create_db_resources`)
- Request-aware `get_db_session()` with `AsyncSessionLocal` fallback
- `check_database_connection()` with explicit engine and global fallback
- Settings-aware `ensure_initial_admin()` with global `settings` fallback

All tests run without requiring a live PostgreSQL server.
"""

import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi import Depends, FastAPI
import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.requests import Request

from app.core.config import Settings
from app.core.security import verify_password
from app.db import seed as seed_module
from app.db import session as db_session_module
from app.db.seed import ensure_initial_admin
from app.db.session import (
    check_database_connection,
    create_db_resources,
    get_db_session,
)


def _make_session_factory_stub(fake_session: object) -> tuple[MagicMock, dict[str, int]]:
    """Create a callable async session factory tracking context-manager enter/exit."""
    lifecycle = {"entered": 0, "exited": 0}

    class _SessionContext:
        async def __aenter__(self) -> object:
            lifecycle["entered"] += 1
            return fake_session

        async def __aexit__(self, exc_type, exc, tb) -> None:
            lifecycle["exited"] += 1

    factory = MagicMock(side_effect=lambda: _SessionContext())
    return factory, lifecycle


def _make_mock_engine(
    *,
    raise_on_connect: Exception | None = None,
) -> tuple[MagicMock, AsyncMock]:
    """Create a mock AsyncEngine whose `.connect()` runs `SELECT 1` or fails."""
    mock_conn = AsyncMock()
    mock_engine = MagicMock(spec=AsyncEngine)

    class _ConnectContext:
        async def __aenter__(self) -> AsyncMock:
            if raise_on_connect is not None:
                raise raise_on_connect
            return mock_conn

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

    mock_engine.connect = MagicMock(return_value=_ConnectContext())
    return mock_engine, mock_conn


async def test_create_db_resources_uses_explicit_url_and_echo_setting() -> None:
    """Factory creates an AsyncEngine and session factory bound to the supplied URL."""
    explicit_url = "postgresql+asyncpg://app_user:app_pass@db.internal:5433/lanshield_custom"
    custom_engine, custom_factory = create_db_resources(explicit_url, echo=True)

    try:
        assert isinstance(custom_engine, AsyncEngine)
        assert isinstance(custom_factory, async_sessionmaker)
        assert custom_engine.url.render_as_string(hide_password=False) == explicit_url
        assert custom_engine.echo is True
        assert custom_factory.kw["bind"] is custom_engine
        assert custom_factory.kw["expire_on_commit"] is False
    finally:
        await custom_engine.dispose()

    with pytest.raises(ValueError, match="database_url"):
        create_db_resources("   ")


async def test_create_db_resources_returns_independent_instances_per_call() -> None:
    """Separate factory calls yield distinct engines and session factories."""
    engine_a, factory_a = create_db_resources(
        "postgresql+asyncpg://user_a:pass_a@127.0.0.1:5432/db_a"
    )
    engine_b, factory_b = create_db_resources(
        "postgresql+asyncpg://user_b:pass_b@127.0.0.1:5432/db_b"
    )

    try:
        assert engine_a is not engine_b
        assert factory_a is not factory_b
        assert factory_a.kw["bind"] is engine_a
        assert factory_b.kw["bind"] is engine_b
        assert engine_a is not db_session_module.engine
        assert factory_a is not db_session_module.AsyncSessionLocal
    finally:
        await engine_a.dispose()
        await engine_b.dispose()


async def test_get_db_session_prefers_app_state_factory_and_closes_session() -> None:
    """get_db_session uses request.app.state.db_session_factory and exits cleanly."""
    app_session = MagicMock(spec=AsyncSession, name="app_scoped_session")
    app_factory, app_lifecycle = _make_session_factory_stub(app_session)
    fallback_factory, fallback_lifecycle = _make_session_factory_stub(
        MagicMock(spec=AsyncSession)
    )

    test_app = FastAPI()
    test_app.state.db_session_factory = app_factory

    @test_app.get("/probe")
    async def probe_route(session: AsyncSession = Depends(get_db_session)) -> dict[str, bool]:
        assert session is app_session
        return {"ok": True}

    with patch.object(db_session_module, "AsyncSessionLocal", fallback_factory):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=test_app), base_url="http://test"
        ) as client:
            response = await client.get("/probe")

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert app_lifecycle == {"entered": 1, "exited": 1}
    assert fallback_lifecycle == {"entered": 0, "exited": 0}


async def test_get_db_session_falls_back_to_module_factory_and_closes_on_error() -> None:
    """When app.state lacks db_session_factory, AsyncSessionLocal is used and closed."""
    fallback_session = MagicMock(spec=AsyncSession, name="fallback_session")
    fallback_factory, fallback_lifecycle = _make_session_factory_stub(fallback_session)

    test_app = FastAPI()
    request = Request({"type": "http", "app": test_app, "headers": []})

    with patch.object(db_session_module, "AsyncSessionLocal", fallback_factory):
        dep_gen = get_db_session(request)
        try:
            yielded = await anext(dep_gen)
            assert yielded is fallback_session
            assert fallback_lifecycle == {"entered": 1, "exited": 0}

            with pytest.raises(RuntimeError, match="handler failure"):
                await dep_gen.athrow(RuntimeError("handler failure"))
        finally:
            # Always close the async generator even if an assertion fails mid-test
            await dep_gen.aclose()

    assert fallback_lifecycle == {"entered": 1, "exited": 1}


async def test_get_db_session_supports_zero_argument_dependency_overrides() -> None:
    """Zero-argument overrides of get_db_session continue working after adding Request."""
    override_session = MagicMock(spec=AsyncSession, name="override_session")
    override_lifecycle = {"entered": 0, "exited": 0}
    app_state_factory, app_state_lifecycle = _make_session_factory_stub(
        MagicMock(spec=AsyncSession)
    )

    test_app = FastAPI()
    test_app.state.db_session_factory = app_state_factory

    @test_app.get("/override-probe")
    async def override_probe(
        session: AsyncSession = Depends(get_db_session),
    ) -> dict[str, bool]:
        assert session is override_session
        return {"overridden": True}

    async def override_db():
        override_lifecycle["entered"] += 1
        try:
            yield override_session
        finally:
            override_lifecycle["exited"] += 1

    test_app.dependency_overrides[get_db_session] = override_db
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=test_app), base_url="http://test"
        ) as client:
            response = await client.get("/override-probe")
    finally:
        test_app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == {"overridden": True}
    assert override_lifecycle == {"entered": 1, "exited": 1}
    assert app_state_lifecycle == {"entered": 0, "exited": 0}


async def test_check_database_connection_uses_explicit_engine_when_provided() -> None:
    """Explicit db_engine is probed without touching the module-level engine."""
    explicit_ok_engine, explicit_conn = _make_mock_engine()
    global_sentinel_engine, _ = _make_mock_engine()

    with patch.object(db_session_module, "engine", global_sentinel_engine):
        ok, status_msg = await check_database_connection(explicit_ok_engine)

    assert (ok, status_msg) == (True, "connected")
    explicit_ok_engine.connect.assert_called_once_with()
    explicit_conn.execute.assert_awaited_once()
    global_sentinel_engine.connect.assert_not_called()

    failing_engine, _ = _make_mock_engine(
        raise_on_connect=ConnectionRefusedError("db down")
    )
    ok_fail, fail_msg = await check_database_connection(failing_engine)
    assert ok_fail is False
    assert fail_msg == "disconnected (ConnectionRefusedError)"


async def test_check_database_connection_falls_back_to_module_engine() -> None:
    """Calling check_database_connection() with no args uses module-level engine."""
    global_mock_engine, global_conn = _make_mock_engine()

    with patch.object(db_session_module, "engine", global_mock_engine):
        ok, status_msg = await check_database_connection()

    assert (ok, status_msg) == (True, "connected")
    global_mock_engine.connect.assert_called_once_with()
    global_conn.execute.assert_awaited_once()


async def test_ensure_initial_admin_uses_explicit_settings_without_logging_secret(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Explicit settings override module defaults and never expose initial passwords."""
    custom_password = "CustomSeedPassword!987"
    custom_settings = Settings(
        _env_file=None,
        INITIAL_ADMIN_USERNAME="custom_admin",
        INITIAL_ADMIN_PASSWORD=custom_password,
    )
    mock_session = AsyncMock(spec=AsyncSession)

    global_shadow = Settings(
        _env_file=None,
        INITIAL_ADMIN_USERNAME="wrong_global_admin",
        INITIAL_ADMIN_PASSWORD="WrongGlobalPassword!111",
    )

    with (
        caplog.at_level(logging.INFO, logger="app.db.seed"),
        patch.object(seed_module, "settings", global_shadow),
        patch.object(seed_module, "count_users", new=AsyncMock(return_value=0)),
        patch.object(seed_module, "create_user", new=AsyncMock()) as mock_create_user,
    ):
        created = await ensure_initial_admin(mock_session, app_settings=custom_settings)

    assert created is True
    mock_create_user.assert_awaited_once()
    call_kwargs = mock_create_user.await_args.kwargs
    assert call_kwargs["session"] is mock_session
    assert call_kwargs["username"] == "custom_admin"
    assert call_kwargs["email"] is None
    assert call_kwargs["role"] == "admin"
    assert verify_password(custom_password, call_kwargs["password_hash"]) is True
    mock_session.commit.assert_awaited_once()
    assert "custom_admin" in caplog.text
    assert custom_password not in caplog.text


async def test_ensure_initial_admin_uses_real_settings_initial_admin_email(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real Settings loads INITIAL_ADMIN_EMAIL from env/.env and overrides global settings."""
    monkeypatch.delenv("INITIAL_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("INITIAL_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("INITIAL_ADMIN_PASSWORD", raising=False)

    explicit_password = "EmailAdminPassword!321"
    env_file = tmp_path / ".env.seed"
    env_file.write_text(
        "\n".join(
            [
                "INITIAL_ADMIN_USERNAME=email_admin",
                "INITIAL_ADMIN_EMAIL=admin@lanshield.local",
                f"INITIAL_ADMIN_PASSWORD={explicit_password}",
            ]
        ),
        encoding="utf-8",
    )
    explicit_settings = Settings(_env_file=env_file)

    conflicting_global_settings = Settings(
        _env_file=None,
        INITIAL_ADMIN_USERNAME="conflicting_global_admin",
        INITIAL_ADMIN_EMAIL="global-wrong@lanshield.local",
        INITIAL_ADMIN_PASSWORD="ConflictingGlobalPassword!999",
    )
    mock_session = AsyncMock(spec=AsyncSession)

    with (
        patch.object(seed_module, "settings", conflicting_global_settings),
        patch.object(seed_module, "count_users", new=AsyncMock(return_value=0)),
        patch.object(seed_module, "create_user", new=AsyncMock()) as mock_create_user,
    ):
        created = await ensure_initial_admin(mock_session, app_settings=explicit_settings)

    assert created is True
    mock_create_user.assert_awaited_once()
    call_kwargs = mock_create_user.await_args.kwargs
    assert call_kwargs["username"] == "email_admin"
    assert call_kwargs["email"] == "admin@lanshield.local"
    assert call_kwargs["role"] == "admin"
    assert verify_password(explicit_password, call_kwargs["password_hash"]) is True
    assert verify_password("ConflictingGlobalPassword!999", call_kwargs["password_hash"]) is False
    mock_session.commit.assert_awaited_once()


@pytest.mark.parametrize("blank_email", ["", "   ", "\t\n "])
async def test_ensure_initial_admin_normalizes_blank_initial_admin_email_to_none(
    blank_email: str,
) -> None:
    """Blank or whitespace-only INITIAL_ADMIN_EMAIL normalizes to None for create_user."""
    blank_settings = Settings(
        _env_file=None,
        INITIAL_ADMIN_USERNAME="blank_email_admin",
        INITIAL_ADMIN_EMAIL=blank_email,
        INITIAL_ADMIN_PASSWORD="BlankEmailPassword!123",
    )
    assert blank_settings.INITIAL_ADMIN_EMAIL is None

    mock_session = AsyncMock(spec=AsyncSession)

    with (
        patch.object(seed_module, "count_users", new=AsyncMock(return_value=0)),
        patch.object(seed_module, "create_user", new=AsyncMock()) as mock_create_user,
    ):
        created = await ensure_initial_admin(mock_session, app_settings=blank_settings)

    assert created is True
    mock_create_user.assert_awaited_once()
    call_kwargs = mock_create_user.await_args.kwargs
    assert call_kwargs["username"] == "blank_email_admin"
    assert call_kwargs["email"] is None
    mock_session.commit.assert_awaited_once()


async def test_ensure_initial_admin_preserves_legacy_callers_using_global_settings() -> None:
    """Existing callers omitting app_settings continue reading module-level settings."""
    legacy_password = "LegacyAdminPassword!654"
    legacy_settings = Settings(
        _env_file=None,
        INITIAL_ADMIN_USERNAME="legacy_admin",
        INITIAL_ADMIN_PASSWORD=legacy_password,
    )
    mock_session = AsyncMock(spec=AsyncSession)

    with (
        patch.object(seed_module, "settings", legacy_settings),
        patch.object(seed_module, "count_users", new=AsyncMock(return_value=0)),
        patch.object(seed_module, "create_user", new=AsyncMock()) as mock_create_user,
    ):
        created = await ensure_initial_admin(mock_session)

    assert created is True
    call_kwargs = mock_create_user.await_args.kwargs
    assert call_kwargs["username"] == "legacy_admin"
    assert verify_password(legacy_password, call_kwargs["password_hash"]) is True
    mock_session.commit.assert_awaited_once()
