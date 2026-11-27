"""
Automated API tests for `/api/v1/dns/*` endpoints.
"""

from typing import Optional
import httpx

from app.api.v1.dns import get_dns_provider
from app.integrations.pihole.base import (
    DNSBlockingState,
    DNSProvider,
    DNSSummaryStats,
)
from app.integrations.pihole.exceptions import PiholeConnectionError
from app.main import app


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


async def test_dns_status_toggle_and_gravity_endpoints() -> None:
    """Verify GET /status, POST /toggle, and POST /gravity/refresh work end-to-end."""
    fake_provider = FakeDNSProvider()
    app.dependency_overrides[get_dns_provider] = lambda: fake_provider

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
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

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/api/v1/dns/status")
        assert res.status_code == 503
    finally:
        app.dependency_overrides.clear()
