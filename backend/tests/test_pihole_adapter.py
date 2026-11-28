"""
Unit tests for `PiholeV6Adapter` using `httpx.MockTransport`.

Covers all 10 core integration scenarios:
1. Successful Pi-hole authentication & session caching
2. Failed authentication (401)
3. Expired session refresh & retry
4. Clean session termination (`DELETE /api/auth`)
5. DNS statistics retrieval (including allowed/forwarded/cached)
6. Query log retrieval & missing-field safety
7. Blocking status check
8. Enable and disable operations
9. Domain block/allow addition & removal (including 404)
10. Pi-hole unavailable scenarios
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
        if request.url.path == "/api/auth" and request.method == "POST":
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
                    "queries": {
                        "total": 100,
                        "blocked": 25,
                        "forwarded": 45,
                        "cached": 30,
                        "percent_blocked": 25.0,
                        "unique_domains": 18,
                    },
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
    assert summary.allowed_queries == 75
    assert summary.forwarded_queries == 45
    assert summary.cached_queries == 30
    assert summary.unique_domains == 18
    assert summary.domains_being_blocked == 81000
    assert summary.active_clients == 4


async def test_pihole_adapter_refreshes_session_on_401() -> None:
    """Adapter refreshes expired SID automatically once when Pi-hole returns 401."""
    auth_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls
        if request.url.path == "/api/auth" and request.method == "POST":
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
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        adapter._sid = "sid-expired"
        adapter._csrf = "csrf-expired"
        result = await adapter.set_blocking(enabled=False, timer_seconds=300)
    finally:
        await adapter.close()

    assert auth_calls == 1
    assert result.enabled is False
    assert result.timer_seconds == 300


async def test_pihole_adapter_terminates_session_cleanly() -> None:
    """Adapter sends DELETE /api/auth and clears in-memory session tokens."""
    delete_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal delete_called
        if request.url.path == "/api/auth" and request.method == "DELETE":
            assert request.headers["X-FTL-SID"] == "sid-active"
            assert request.headers["X-FTL-CSRF"] == "csrf-active"
            delete_called = True
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )
    adapter._sid = "sid-active"
    adapter._csrf = "csrf-active"

    await adapter.close()

    assert delete_called is True
    assert adapter._sid is None
    assert adapter._csrf is None


async def test_pihole_adapter_queries_handles_missing_fields_safely() -> None:
    """Query parser maps full rows and gracefully handles missing client/reply fields."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "s1", "csrf": "c1"}},
            )
        if request.url.path == "/api/queries":
            assert request.url.params["length"] == "10"
            assert request.url.params["start"] == "5"
            assert request.url.params["domain"] == "example.com"
            return httpx.Response(
                200,
                json={
                    "recordsTotal": 25,
                    "recordsFiltered": 2,
                    "queries": [
                        {
                            "id": 10,
                            "time": 1795883588.16,
                            "type": "A",
                            "status": "FORWARDED",
                            "domain": "example.com",
                            "client": {"ip": "127.0.0.1", "name": "localhost"},
                            "reply": {"type": "IP"},
                        },
                        {
                            # Minimal entry missing client, reply, id, and time
                            "domain": "partial.test",
                        },
                    ],
                },
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        page = await adapter.get_recent_queries(limit=10, offset=5, domain="example.com")
    finally:
        await adapter.close()

    assert page.total_records == 25
    assert page.filtered_records == 2
    assert len(page.queries) == 2
    assert page.queries[0].domain == "example.com"
    assert page.queries[0].client_ip == "127.0.0.1"
    assert page.queries[0].reply_type == "IP"
    assert page.queries[1].domain == "partial.test"
    assert page.queries[1].client_ip is None
    assert page.queries[1].timestamp is None


async def test_pihole_adapter_domain_block_allow_and_remove() -> None:
    """Adapter adds, lists, and deletes exact allow/deny domain rules."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "s1", "csrf": "c1"}},
            )
        if request.url.path == "/api/domains/deny/exact" and request.method == "POST":
            return httpx.Response(
                201,
                json={
                    "domains": [
                        {
                            "domain": "ads.example.test",
                            "type": "deny",
                            "kind": "exact",
                            "comment": "test rule",
                            "enabled": True,
                        }
                    ]
                },
            )
        if request.url.path == "/api/domains/allow/exact" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "domains": [
                        {
                            "domain": "good.example.test",
                            "type": "allow",
                            "kind": "exact",
                            "comment": None,
                            "enabled": True,
                        }
                    ]
                },
            )
        if (
            request.url.path == "/api/domains/deny/exact/ads.example.test"
            and request.method == "DELETE"
        ):
            return httpx.Response(204)
        if (
            request.url.path == "/api/domains/deny/exact/missing.example.test"
            and request.method == "DELETE"
        ):
            return httpx.Response(404)
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        added = await adapter.add_domain_rule("ads.example.test", "deny", "test rule")
        allowed = await adapter.list_domain_rules("allow")
        removed = await adapter.remove_domain_rule("ads.example.test", "deny")
        missing = await adapter.remove_domain_rule("missing.example.test", "deny")
    finally:
        await adapter.close()

    assert added.domain == "ads.example.test"
    assert added.rule_type == "deny"
    assert len(allowed) == 1
    assert allowed[0].domain == "good.example.test"
    assert removed is True
    assert missing is False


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
