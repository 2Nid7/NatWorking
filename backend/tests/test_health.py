"""
Automated tests for the backend health endpoint and configuration loading.
"""

from unittest.mock import AsyncMock, patch
from fastapi import FastAPI
import httpx

from app.api.v1.dns import get_dns_provider
from app.api.v1.health import router as health_router
from app.core.config import settings
from app.integrations.pihole.exceptions import PiholeConnectionError
from app.main import app


def test_settings_load_defaults() -> None:
    """Verify core settings load cleanly with expected defaults."""
    assert settings.APP_NAME == "LANShield"
    assert "http://localhost:5173" in settings.cors_origins_list
    assert settings.database_url.startswith("postgresql+asyncpg://")


async def test_health_endpoint_returns_ok_when_db_and_pihole_connected() -> None:
    """Verify `/api/v1/health` reports `ok` when both PostgreSQL and Pi-hole respond."""
    with (
        patch(
            "app.api.v1.health.check_database_connection",
            new=AsyncMock(return_value=(True, "connected")),
        ),
        patch(
            "app.api.v1.health.pihole_adapter.is_reachable",
            new=AsyncMock(return_value=True),
        ),
    ):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/api/v1/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "LANShield"
    assert payload["database"] == "connected"
    assert payload["pihole_integration"] == "connected"
    assert "timestamp" in payload


async def test_health_endpoint_returns_degraded_when_db_or_pihole_unreachable() -> None:
    """Verify `/api/v1/health` reports `degraded` if PostgreSQL or Pi-hole is down."""
    with (
        patch(
            "app.api.v1.health.check_database_connection",
            new=AsyncMock(return_value=(False, "disconnected (ConnectionRefusedError)")),
        ),
        patch(
            "app.api.v1.health.pihole_adapter.is_reachable",
            new=AsyncMock(return_value=False),
        ),
    ):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/api/v1/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["database"].startswith("disconnected")
    assert payload["pihole_integration"] == "unreachable"


async def test_health_endpoint_uses_app_state_pihole_adapter_when_available() -> None:
    """`/api/v1/health` resolves `app.state.pihole_adapter` without touching the global singleton."""
    scoped_adapter = AsyncMock()
    scoped_adapter.is_reachable = AsyncMock(return_value=True)

    isolated_app = FastAPI()
    isolated_app.include_router(health_router, prefix="/api/v1")
    isolated_app.state.pihole_adapter = scoped_adapter

    with (
        patch(
            "app.api.v1.health.check_database_connection",
            new=AsyncMock(return_value=(True, "connected")),
        ),
        patch(
            "app.api.v1.health.pihole_adapter.is_reachable",
            new=AsyncMock(side_effect=AssertionError("global singleton should not be called")),
        ) as global_probe,
    ):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=isolated_app), base_url="http://test"
        ) as client:
            response = await client.get("/api/v1/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == settings.APP_NAME
    assert payload["environment"] == settings.APP_ENV
    assert payload["database"] == "connected"
    assert payload["pihole_integration"] == "connected"
    assert "timestamp" in payload
    scoped_adapter.is_reachable.assert_awaited_once_with()
    global_probe.assert_not_awaited()


async def test_health_endpoint_degrades_gracefully_when_injected_provider_raises() -> None:
    """Pi-hole connection exceptions return HTTP 200 degraded rather than breaking /health."""
    failing_provider = AsyncMock()
    failing_provider.is_reachable = AsyncMock(
        side_effect=PiholeConnectionError("Pi-hole container offline")
    )

    isolated_app = FastAPI()
    isolated_app.include_router(health_router, prefix="/api/v1")
    isolated_app.dependency_overrides[get_dns_provider] = lambda: failing_provider

    try:
        with patch(
            "app.api.v1.health.check_database_connection",
            new=AsyncMock(return_value=(True, "connected")),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=isolated_app), base_url="http://test"
            ) as client:
                response = await client.get("/api/v1/health")
    finally:
        isolated_app.dependency_overrides.clear()

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["database"] == "connected"
    assert payload["pihole_integration"] == "unreachable"
    failing_provider.is_reachable.assert_awaited_once_with()
