"""
Automated API tests for `/api/v1/dns/*` endpoints (including JWT protection).
"""

from datetime import datetime, timezone
from typing import Optional
from unittest.mock import AsyncMock, patch
import uuid
import httpx

from app.api.deps import require_admin
from app.api.v1.dns import get_dns_provider
from app.db.session import get_db_session
from app.integrations.pihole.base import (
    DNSBlockingState,
    DNSProvider,
    DNSSummaryStats,
)
from app.integrations.pihole.exceptions import PiholeConnectionError
from app.main import app
from app.models.user import User


class FakeDNSProvider(DNSProvider):
    """In-memory provider stub used strictly for FastAPI route unit testing."""

    def __init__(self, fail_connection: bool = False) -> None:
        self.enabled = True
        self.timer_seconds: Optional[int] = None
        self.fail_connection = fail_connection

    async def is_reachable(self) -> bool:
        return not self.fail_connection

    async def get_blocking_status(self) -> DNSBlockingState:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        return DNSBlockingState(enabled=self.enabled, timer_seconds=self.timer_seconds)

    async def set_blocking(
        self, enabled: bool, timer_seconds: Optional[int] = None
    ) -> DNSBlockingState:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        self.enabled = enabled
        self.timer_seconds = timer_seconds if not enabled else None
        return DNSBlockingState(enabled=self.enabled, timer_seconds=self.timer_seconds)

    async def get_summary_stats(self) -> DNSSummaryStats:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        return DNSSummaryStats(
            total_queries=250,
            blocked_queries=50,
            percent_blocked=20.0,
            domains_being_blocked=81677,
            active_clients=5,
        )

    async def trigger_gravity_update(self) -> str:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        return "Gravity update finished: 81677 domains."

    async def close(self) -> None:
        return None


def _fake_admin_user() -> User:
    return User(
        id=uuid.uuid4(),
        username="admin",
        password_hash="hashed",
        role="admin",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


async def test_dns_endpoints_require_authentication() -> None:
    """Verify unauthenticated requests to /api/v1/dns/* are rejected with 401."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        status_res = await client.get("/api/v1/dns/status")
        toggle_res = await client.post("/api/v1/dns/toggle", json={"enabled": False})
        gravity_res = await client.post("/api/v1/dns/gravity/refresh")

    assert status_res.status_code == 401
    assert toggle_res.status_code == 401
    assert gravity_res.status_code == 401


async def test_dns_status_toggle_and_gravity_endpoints() -> None:
    """Verify authenticated GET /status, POST /toggle, and POST /gravity/refresh."""
    fake_provider = FakeDNSProvider()
    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: fake_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        with patch("app.api.v1.dns.record_audit_log", new=AsyncMock()):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                status_res = await client.get("/api/v1/dns/status")
                assert status_res.status_code == 200
                assert status_res.json()["enabled"] is True
                assert status_res.json()["domains_being_blocked"] == 81677

                pause_res = await client.post(
                    "/api/v1/dns/toggle",
                    json={"enabled": False, "duration_seconds": 300},
                )
                assert pause_res.status_code == 200
                assert pause_res.json()["enabled"] is False
                assert pause_res.json()["timer_seconds"] == 300

                enable_res = await client.post(
                    "/api/v1/dns/toggle",
                    json={"enabled": True},
                )
                assert enable_res.status_code == 200
                assert enable_res.json()["enabled"] is True
                assert enable_res.json()["timer_seconds"] is None

                gravity_res = await client.post("/api/v1/dns/gravity/refresh")
                assert gravity_res.status_code == 200
                assert gravity_res.json()["status"] == "ok"
    finally:
        app.dependency_overrides.clear()


async def test_dns_status_returns_503_when_pihole_unreachable() -> None:
    """Verify FastAPI maps PiholeConnectionError cleanly to HTTP 503."""
    app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(fail_connection=True)
    app.dependency_overrides[require_admin] = _fake_admin_user

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/api/v1/dns/status")
        assert res.status_code == 503
    finally:
        app.dependency_overrides.clear()
