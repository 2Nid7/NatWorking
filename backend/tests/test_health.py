"""
Automated tests for the backend health endpoint and configuration loading.
"""

from unittest.mock import AsyncMock, patch
import httpx

from app.core.config import settings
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
