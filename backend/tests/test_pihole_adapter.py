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

from datetime import datetime, timedelta, timezone
import json
from unittest.mock import AsyncMock, patch
import httpx
import pytest

from app.integrations.pihole.base import DNSTopClientEntry, DNSTopDomainEntry
from app.integrations.pihole.client import PiholeV6Adapter
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
)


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


async def test_pihole_adapter_queries_forwards_client_ip_time_range_cursor_and_offset() -> None:
    """Adapter forwards client_ip, UTC-normalized from/until, cursor, length, and start."""
    captured_params = {}
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    from_local = datetime(2026, 11, 29, 15, 30, 0, tzinfo=ist_tz)  # 10:00:00 UTC
    until_local = datetime(2026, 11, 29, 16, 30, 0, 500000, tzinfo=ist_tz)  # 11:00:00.5 UTC

    expected_from = int(datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc).timestamp())
    expected_until = datetime(2026, 11, 29, 11, 0, 0, 500000, tzinfo=timezone.utc).timestamp()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "s1", "csrf": "c1"}},
            )
        if request.url.path == "/api/queries" and request.method == "GET":
            captured_params.update(dict(request.url.params))
            return httpx.Response(
                200,
                json={
                    "recordsTotal": 500,
                    "recordsFiltered": 12,
                    "cursor": 145,
                    "earliest_timestamp": 1795797185.25,
                    "queries": [
                        {
                            "id": 146,
                            "time": 1795950000.5,
                            "type": "AAAA",
                            "status": "GRAVITY",
                            "domain": "tracker.example.net",
                            "client": {"ip": "2001:db8::42", "name": "phone.lan"},
                            "reply": {"type": "IP"},
                        }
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
        page = await adapter.get_recent_queries(
            limit=25,
            offset=50,
            domain="tracker.example.net",
            status="GRAVITY",
            client_ip=" 2001:db8::42 ",
            from_ts=from_local,
            until_ts=until_local,
            cursor=140,
        )
    finally:
        await adapter.close()

    assert captured_params["length"] == "25"
    assert captured_params["start"] == "50"
    assert captured_params["domain"] == "tracker.example.net"
    assert captured_params["status"] == "GRAVITY"
    assert captured_params["client_ip"] == "2001:db8::42"
    assert captured_params["from"] == str(expected_from)
    assert float(captured_params["until"]) == pytest.approx(expected_until)
    assert captured_params["cursor"] == "140"

    assert page.total_records == 500
    assert page.filtered_records == 12
    assert page.cursor == 145
    assert page.earliest_timestamp == datetime.fromtimestamp(
        1795797185.25, tz=timezone.utc
    )
    assert len(page.queries) == 1
    assert page.queries[0].query_id == 146
    assert page.queries[0].client_ip == "2001:db8::42"
    assert page.queries[0].timestamp == datetime.fromtimestamp(
        1795950000.5, tz=timezone.utc
    )


async def test_pihole_adapter_queries_rejects_naive_or_inverted_datetimes() -> None:
    """Naive datetimes and inverted bounds are rejected before sending any HTTP request."""
    http_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(500)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    aware_now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    naive_dt = datetime(2026, 11, 29, 12, 0, 0)

    try:
        with pytest.raises(ValueError, match="from_ts must be timezone-aware"):
            await adapter.get_recent_queries(from_ts=naive_dt)

        with pytest.raises(ValueError, match="until_ts must be timezone-aware"):
            await adapter.get_recent_queries(until_ts=naive_dt)

        with pytest.raises(ValueError, match="from_ts must be earlier than or equal"):
            await adapter.get_recent_queries(
                from_ts=aware_now,
                until_ts=aware_now - timedelta(minutes=5),
            )
    finally:
        await adapter.close()

    assert http_called is False


async def test_pihole_adapter_queries_handles_missing_and_malformed_metadata() -> None:
    """Malformed timestamps, booleans, and missing metadata fields never crash query parsing."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "s1", "csrf": "c1"}},
            )
        if request.url.path == "/api/queries" and request.method == "GET":
            assert "client_ip" not in request.url.params
            assert "cursor" not in request.url.params
            return httpx.Response(
                200,
                json={
                    "recordsTotal": None,
                    "recordsFiltered": "not-an-int",
                    "cursor": True,
                    "earliest_timestamp": "bad-epoch",
                    "queries": [
                        {
                            "id": "bad-id",
                            "time": "not-a-timestamp",
                            "type": "A",
                            "status": "FORWARDED",
                            "domain": "badtime.example",
                        },
                        {
                            "id": 77,
                            "time": True,
                            "type": "A",
                            "status": "CACHE",
                            "domain": "booltime.example",
                        },
                        {
                            "id": 78,
                            "time": 1e30,
                            "type": "A",
                            "status": "CACHE",
                            "domain": "overflow.example",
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
        # Also checks blank whitespace client_ip is omitted cleanly
        page = await adapter.get_recent_queries(client_ip="   ")
    finally:
        await adapter.close()

    assert page.cursor is None
    assert page.earliest_timestamp is None
    assert page.total_records == 3
    assert page.filtered_records == 3
    assert [q.timestamp for q in page.queries] == [None, None, None]
    assert [q.query_id for q in page.queries] == [None, 77, 78]


async def test_pihole_adapter_queries_legacy_caller_signature_compatible() -> None:
    """Legacy positional/keyword callers keep working with defaults for new fields."""
    captured_params = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "s1", "csrf": "c1"}},
            )
        if request.url.path == "/api/queries" and request.method == "GET":
            captured_params.update(dict(request.url.params))
            return httpx.Response(
                200,
                json={
                    "recordsTotal": 1,
                    "recordsFiltered": 1,
                    "queries": [
                        {
                            "id": 1,
                            "time": 1795883588,
                            "type": "A",
                            "status": "FORWARDED",
                            "domain": "legacy.example",
                        }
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
        page = await adapter.get_recent_queries(15, 30, "legacy.example", "FORWARDED")
    finally:
        await adapter.close()

    assert captured_params == {
        "length": "15",
        "start": "30",
        "domain": "legacy.example",
        "status": "FORWARDED",
    }
    assert page.cursor is None
    assert page.earliest_timestamp is None
    assert page.total_records == 1
    assert page.filtered_records == 1
    assert page.queries[0].timestamp == datetime.fromtimestamp(
        1795883588, tz=timezone.utc
    )


async def test_pihole_adapter_close_terminates_session_and_closes_http_client() -> None:
    """Normal close sends DELETE /api/auth, clears tokens, and awaits client.aclose()."""
    delete_called = False
    aclose_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal delete_called
        if request.url.path == "/api/auth" and request.method == "DELETE":
            assert request.headers["X-FTL-SID"] == "sid-normal"
            assert request.headers["X-FTL-CSRF"] == "csrf-normal"
            delete_called = True
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )
    adapter._sid = "sid-normal"
    adapter._csrf = "csrf-normal"

    original_aclose = adapter._client.aclose

    async def spy_aclose() -> None:
        nonlocal aclose_calls
        aclose_calls += 1
        await original_aclose()

    with patch.object(adapter._client, "aclose", side_effect=spy_aclose):
        await adapter.close()

    assert delete_called is True
    assert aclose_calls == 1
    assert adapter._client.is_closed is True
    assert adapter._sid is None
    assert adapter._csrf is None


async def test_pihole_adapter_close_runs_aclose_when_terminate_session_raises() -> None:
    """Unexpected RuntimeError in terminate_session still closes client and propagates."""
    aclose_calls = 0

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(lambda _request: httpx.Response(204)),
    )
    adapter._sid = "sid-err"
    adapter._csrf = "csrf-err"

    original_aclose = adapter._client.aclose

    async def spy_aclose() -> None:
        nonlocal aclose_calls
        aclose_calls += 1
        await original_aclose()

    with (
        patch.object(
            adapter,
            "terminate_session",
            new=AsyncMock(side_effect=RuntimeError("unexpected logout crash")),
        ),
        patch.object(adapter._client, "aclose", side_effect=spy_aclose),
        pytest.raises(RuntimeError, match="unexpected logout crash"),
    ):
        await adapter.close()

    assert aclose_calls == 1
    assert adapter._client.is_closed is True
    assert adapter._sid is None
    assert adapter._csrf is None


async def test_pihole_adapter_terminate_session_skips_http_when_client_closed() -> None:
    """Already-closed HTTP client skips DELETE /api/auth and clears auth state."""
    delete_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal delete_called
        if request.url.path == "/api/auth" and request.method == "DELETE":
            delete_called = True
        return httpx.Response(204)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )
    adapter._sid = "sid-stale"
    adapter._csrf = "csrf-stale"

    await adapter._client.aclose()
    assert adapter._client.is_closed is True

    await adapter.terminate_session()

    assert delete_called is False
    assert adapter._sid is None
    assert adapter._csrf is None


async def test_pihole_adapter_close_is_safe_when_called_repeatedly() -> None:
    """Calling close() twice never raises, logs out once, and keeps aclose() safe."""
    delete_calls = 0
    aclose_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal delete_calls
        if request.url.path == "/api/auth" and request.method == "DELETE":
            delete_calls += 1
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )
    adapter._sid = "sid-repeat"
    adapter._csrf = "csrf-repeat"

    original_aclose = adapter._client.aclose

    async def spy_aclose() -> None:
        nonlocal aclose_calls
        aclose_calls += 1
        await original_aclose()

    with patch.object(adapter._client, "aclose", side_effect=spy_aclose):
        await adapter.close()
        await adapter.close()

    assert delete_calls == 1
    assert aclose_calls == 2
    assert adapter._client.is_closed is True
    assert adapter._sid is None
    assert adapter._csrf is None


async def test_pihole_adapter_close_propagates_aclose_failure_without_stale_tokens() -> None:
    """If client.aclose() raises, the error propagates and auth tokens are cleared."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    mock_client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )
    adapter._client = mock_client
    adapter._sid = "sid-close-err"
    adapter._csrf = "csrf-close-err"

    try:
        with (
            patch.object(
                mock_client,
                "aclose",
                new=AsyncMock(side_effect=OSError("transport close failure")),
            ),
            pytest.raises(OSError, match="transport close failure"),
        ):
            await adapter.close()

        assert adapter._sid is None
        assert adapter._csrf is None
    finally:
        await mock_client.aclose()


async def test_pihole_adapter_get_top_domains_permitted_and_blocked() -> None:
    """Adapter queries /api/stats/top_domains with exact blocked/count params and parses items."""
    recorded_params: list[tuple[str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-top", "csrf": "csrf-top"}},
            )
        if request.url.path == "/api/stats/top_domains" and request.method == "GET":
            blocked_param = request.url.params.get("blocked")
            count_param = request.url.params.get("count")
            recorded_params.append((blocked_param, count_param))
            if blocked_param == "true":
                return httpx.Response(
                    200,
                    json={
                        "domains": [
                            {"domain": "ads.tracker.test", "count": 42},
                            {"domain": "metrics.example", "count": 15},
                        ]
                    },
                )
            return httpx.Response(
                200,
                json={
                    "domains": [
                        {"domain": "api.github.com", "count": 120},
                        {"domain": "docs.python.org", "count": 80},
                    ]
                },
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        permitted = await adapter.get_top_domains(blocked=False, count=5)
        blocked = await adapter.get_top_domains(blocked=True, count=15)
    finally:
        await adapter.close()

    assert recorded_params == [("false", "5"), ("true", "15")]
    assert permitted == [
        DNSTopDomainEntry(domain="api.github.com", count=120),
        DNSTopDomainEntry(domain="docs.python.org", count=80),
    ]
    assert blocked == [
        DNSTopDomainEntry(domain="ads.tracker.test", count=42),
        DNSTopDomainEntry(domain="metrics.example", count=15),
    ]


async def test_pihole_adapter_get_top_domains_handles_missing_and_malformed_entries() -> None:
    """Missing domains key returns [], while malformed individual items are skipped safely."""
    responses = iter(
        [
            httpx.Response(200, json={"took": 0.002}),
            httpx.Response(
                200,
                json={
                    "domains": [
                        "not-a-dict",
                        {"domain": "", "count": 5},
                        {"domain": "   ", "count": 5},
                        {"domain": 12345, "count": 5},
                        {"domain": "bool-count.example", "count": True},
                        {"domain": "negative-count.example", "count": -1},
                        {"domain": "bad-count.example", "count": "nan"},
                        {"domain": "missing-count.example"},
                        {"domain": "valid.example", "count": 7},
                        {"domain": "zero.example", "count": 0},
                    ]
                },
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-m", "csrf": "csrf-m"}},
            )
        if request.url.path == "/api/stats/top_domains":
            return next(responses)
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        missing_result = await adapter.get_top_domains()
        filtered_result = await adapter.get_top_domains()
    finally:
        await adapter.close()

    assert missing_result == []
    assert filtered_result == [
        DNSTopDomainEntry(domain="valid.example", count=7),
        DNSTopDomainEntry(domain="zero.example", count=0),
    ]


@pytest.mark.parametrize(
    "bad_response",
    [
        httpx.Response(200, content=b"<html>not json</html>"),
        httpx.Response(200, json=["not", "a", "dict"]),
        httpx.Response(200, json={"domains": "not-a-list"}),
        httpx.Response(200, json={"domains": None}),
    ],
)
async def test_pihole_adapter_get_top_domains_rejects_malformed_payloads(
    bad_response: httpx.Response,
) -> None:
    """Malformed JSON, non-dict payloads, or non-list domains fields raise PiholeError."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-bad", "csrf": "csrf-bad"}},
            )
        if request.url.path == "/api/stats/top_domains":
            return bad_response
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        with pytest.raises(PiholeError):
            await adapter.get_top_domains()
    finally:
        await adapter.close()


@pytest.mark.parametrize(
    "invalid_count",
    [0, -1, 101, True, False, "10", 2.5, None],
)
async def test_pihole_adapter_get_top_domains_rejects_invalid_count_before_http(
    invalid_count: object,
) -> None:
    """Out-of-range, bool, float, string, or None count values fail locally with ValueError."""
    http_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(500)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        with pytest.raises(ValueError, match="count"):
            await adapter.get_top_domains(count=invalid_count)  # type: ignore[arg-type]
    finally:
        await adapter.close()

    assert http_called is False


async def test_pihole_adapter_get_top_domains_propagates_auth_and_connection_errors() -> None:
    """Auth 401 and network transport failures map cleanly to PiholeAuthError/PiholeConnectionError."""
    auth_adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="wrong")
    await auth_adapter._client.aclose()
    auth_adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(lambda _req: httpx.Response(401)),
    )

    try:
        with pytest.raises(PiholeAuthError):
            await auth_adapter.get_top_domains()
    finally:
        await auth_adapter.close()

    def conn_fail_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    conn_adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await conn_adapter._client.aclose()
    conn_adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(conn_fail_handler),
    )

    try:
        with pytest.raises(PiholeConnectionError):
            await conn_adapter.get_top_domains()
    finally:
        await conn_adapter.close()


async def test_pihole_adapter_get_top_clients_total_and_blocked() -> None:
    """Adapter queries /api/stats/top_clients and normalizes IPv4/IPv6, hostnames, and counts."""
    recorded_params: list[tuple[str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-tc", "csrf": "csrf-tc"}},
            )
        if request.url.path == "/api/stats/top_clients" and request.method == "GET":
            blocked_param = request.url.params.get("blocked")
            count_param = request.url.params.get("count")
            recorded_params.append((blocked_param, count_param))
            if blocked_param == "true":
                return httpx.Response(
                    200,
                    json={
                        "clients": [
                            {"ip": "2001:0db8:0000::0044", "name": None, "count": 900},
                            {"ip": "192.168.0.50", "name": "   ", "count": 0},
                        ],
                        "total_queries": 29160,
                        "blocked_queries": 6379,
                    },
                )
            return httpx.Response(
                200,
                json={
                    "clients": [
                        {"ip": "192.168.0.44", "name": " raspberrypi.lan ", "count": 5896},
                        {"ip": "192.168.0.10", "count": 412},
                    ],
                    "total_queries": 29160,
                    "blocked_queries": 6379,
                },
            )
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        total_clients = await adapter.get_top_clients(blocked=False, count=5)
        blocked_clients = await adapter.get_top_clients(blocked=True, count=15)
    finally:
        await adapter.close()

    assert recorded_params == [("false", "5"), ("true", "15")]
    assert total_clients == [
        DNSTopClientEntry(ip="192.168.0.44", name="raspberrypi.lan", count=5896),
        DNSTopClientEntry(ip="192.168.0.10", name=None, count=412),
    ]
    assert blocked_clients == [
        DNSTopClientEntry(ip="2001:db8::44", name=None, count=900),
        DNSTopClientEntry(ip="192.168.0.50", name=None, count=0),
    ]


async def test_pihole_adapter_get_top_clients_handles_missing_and_malformed_entries() -> None:
    """Missing clients key returns [], while invalid IPs and bad entries are skipped safely."""
    responses = iter(
        [
            httpx.Response(200, json={"total_queries": 100}),
            httpx.Response(
                200,
                json={
                    "clients": [
                        "not-a-dict",
                        {"ip": "", "name": "empty", "count": 10},
                        {"ip": 12345, "name": "non-str-ip", "count": 10},
                        {"ip": "999.999.1.1", "name": "bad-ip", "count": 10},
                        {"ip": "not-an-ip", "name": "bad-ip2", "count": 10},
                        {"ip": "192.168.1.20", "name": "bool-count", "count": True},
                        {"ip": "192.168.1.21", "name": "neg-count", "count": -1},
                        {"ip": "192.168.1.22", "name": "bad-count", "count": "abc"},
                        {"ip": "192.168.1.23", "name": "missing-count"},
                        {"ip": "192.168.1.30", "name": "valid.lan", "count": 77},
                    ]
                },
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-cm", "csrf": "csrf-cm"}},
            )
        if request.url.path == "/api/stats/top_clients":
            return next(responses)
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        missing_result = await adapter.get_top_clients()
        filtered_result = await adapter.get_top_clients()
    finally:
        await adapter.close()

    assert missing_result == []
    assert filtered_result == [
        DNSTopClientEntry(ip="192.168.1.30", name="valid.lan", count=77),
    ]


@pytest.mark.parametrize(
    "bad_response",
    [
        httpx.Response(200, content=b"not-json"),
        httpx.Response(200, json=["not", "a", "dict"]),
        httpx.Response(200, json={"clients": "not-a-list"}),
        httpx.Response(200, json={"clients": None}),
        httpx.Response(200, json={"clients": 123}),
    ],
)
async def test_pihole_adapter_get_top_clients_rejects_malformed_payloads(
    bad_response: httpx.Response,
) -> None:
    """Malformed JSON, non-dict bodies, or non-list clients fields raise PiholeError."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": "sid-cb", "csrf": "csrf-cb"}},
            )
        if request.url.path == "/api/stats/top_clients":
            return bad_response
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        with pytest.raises(PiholeError):
            await adapter.get_top_clients()
    finally:
        await adapter.close()


@pytest.mark.parametrize(
    "invalid_count",
    [0, -1, 101, True, False, "10", 2.5, None],
)
async def test_pihole_adapter_get_top_clients_rejects_invalid_count_before_http(
    invalid_count: object,
) -> None:
    """Out-of-range, bool, string, float, or None count values fail locally with ValueError."""
    http_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(500)

    adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(handler),
    )

    try:
        with pytest.raises(ValueError, match="count"):
            await adapter.get_top_clients(count=invalid_count)  # type: ignore[arg-type]
    finally:
        await adapter.close()

    assert http_called is False


async def test_pihole_adapter_get_top_clients_propagates_auth_and_connection_errors() -> None:
    """Auth 401 and network transport failures map cleanly to PiholeAuthError/PiholeConnectionError."""
    auth_adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="wrong")
    await auth_adapter._client.aclose()
    auth_adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(lambda _req: httpx.Response(401)),
    )

    try:
        with pytest.raises(PiholeAuthError):
            await auth_adapter.get_top_clients()
    finally:
        await auth_adapter.close()

    def conn_fail_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    conn_adapter = PiholeV6Adapter(base_url="http://pihole.local", api_password="secret")
    await conn_adapter._client.aclose()
    conn_adapter._client = httpx.AsyncClient(
        base_url="http://pihole.local",
        transport=httpx.MockTransport(conn_fail_handler),
    )

    try:
        with pytest.raises(PiholeConnectionError):
            await conn_adapter.get_top_clients()
    finally:
        await conn_adapter.close()
