"""
Unit tests for `PiholeV6Adapter` using `httpx.MockTransport`.

Verifies session authentication caching, automatic 401 session refresh,
error translation, and response mapping without requiring network mocks in app code.
"""

import json
import httpx
import pytest

from app.integrations.pihole.client import PiholeV6Adapter
from app.integrations.pihole.exceptions import PiholeAuthError, PiholeConnectionError


async def test_pihole_adapter_caches_session_and_parses_stats() -> None:
    """Adapter authenticates once, caches SID/CSRF, and parses summary metrics."""
    auth_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls
        if request.url.path == "/api/auth":
            auth_calls += 1
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-123", "csrf": "csrf-456"}},
            )
        if request.url.path == "/api/dns/blocking":
            assert request.headers["X-FTL-SID"] == "sid-123"
            return httpx.Response(200, json={"blocking": "enabled", "timer": None})
        if request.url.path == "/api/stats/summary":
            assert request.headers["X-FTL-SID"] == "sid-123"
            return httpx.Response(
                200,
                json={
                    "queries": {"total": 100, "blocked": 25, "percent_blocked": 25.0},
                    "clients": {"active": 4},
                    "gravity": {"domains_being_blocked": 81000},
                },
            )
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        blocking = await adapter.get_blocking_status()
        summary = await adapter.get_summary_stats()
    finally:
        await adapter.close()

    assert auth_calls == 1
    assert blocking.enabled is True
    assert blocking.timer_seconds is None
    assert summary.total_queries == 100
    assert summary.blocked_queries == 25
    assert summary.domains_being_blocked == 81000
    assert summary.active_clients == 4


async def test_pihole_adapter_refreshes_session_on_401() -> None:
    """Adapter refreshes expired SID automatically once when Pi-hole returns 401."""
    auth_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls
        if request.url.path == "/api/auth":
            auth_calls += 1
            return httpx.Response(
                200,
                json={
                    "session": {
                        "valid": True,
                        "sid": f"sid-{auth_calls}",
                        "csrf": f"csrf-{auth_calls}",
                    }
                },
            )
        if request.url.path == "/api/dns/blocking" and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            assert body == {"blocking": False, "timer": 300}
            if request.headers["X-FTL-SID"] == "sid-expired":
                return httpx.Response(401)
            return httpx.Response(200, json={"blocking": "disabled", "timer": 300})
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        # Pre-seed an expired session ID so the first POST hits 401
        adapter._sid = "sid-expired"
        adapter._csrf = "csrf-expired"
        result = await adapter.set_blocking(enabled=False, timer_seconds=300)
    finally:
        await adapter.close()

    assert auth_calls == 1
    assert result.enabled is False
    assert result.timer_seconds == 300


async def test_pihole_adapter_raises_auth_error_on_invalid_password() -> None:
    """Adapter raises PiholeAuthError when Pi-hole rejects the API password."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"session": {"valid": False}})

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="wrong")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        with pytest.raises(PiholeAuthError):
            await adapter.get_blocking_status()
    finally:
        await adapter.close()


async def test_pihole_adapter_raises_connection_error_on_network_failure() -> None:
    """Adapter translates httpx transport errors into PiholeConnectionError."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        with pytest.raises(PiholeConnectionError):
            await adapter.get_blocking_status()
        assert await adapter.is_reachable() is False
    finally:
        await adapter.close()
