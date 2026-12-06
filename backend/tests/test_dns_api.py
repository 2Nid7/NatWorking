"""
Automated API tests for `/api/v1/dns/*` endpoints (including JWT protection).
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional
from unittest.mock import AsyncMock, patch
import uuid
from fastapi import FastAPI
import httpx
from starlette.requests import Request

from app.api.deps import get_current_user, require_admin
from app.api.v1 import dns as dns_module
from app.api.v1.dns import get_dns_provider
from app.db.session import get_db_session
from app.integrations.pihole.base import (
    DNSBlockingState,
    DNSDomainRule,
    DNSProvider,
    DNSQueryPage,
    DNSQueryRecord,
    DNSSummaryStats,
    DNSTopClientEntry,
    DNSTopDomainEntry,
)
from app.integrations.pihole.exceptions import PiholeConnectionError
from app.main import app
from app.models.user import User
from app.services.dns_service import DNSService


class FakeDNSProvider(DNSProvider):
    """In-memory provider stub used strictly for FastAPI route unit testing."""

    def __init__(self, fail_connection: bool = False) -> None:
        self.enabled = True
        self.timer_seconds: Optional[int] = None
        self.fail_connection = fail_connection
        self.rules: Dict[str, DNSDomainRule] = {}
        self.top_domains_calls: List[tuple[bool, int]] = []
        self.top_clients_calls: List[tuple[bool, int]] = []
        self.queries_calls: List[Dict[str, Any]] = []
        self.query_cursor: Optional[int] = None
        self.query_earliest_timestamp: Optional[datetime] = None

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
            allowed_queries=200,
            forwarded_queries=120,
            cached_queries=80,
            percent_blocked=20.0,
            unique_domains=35,
            domains_being_blocked=81677,
            active_clients=5,
        )

    async def get_top_domains(
        self, blocked: bool = False, count: int = 10
    ) -> List[DNSTopDomainEntry]:
        self.top_domains_calls.append((blocked, count))
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if blocked:
            return [DNSTopDomainEntry(domain="ads.example.test", count=42)][:count]
        return [DNSTopDomainEntry(domain="api.example.test", count=100)][:count]

    async def get_top_clients(
        self, blocked: bool = False, count: int = 10
    ) -> List[DNSTopClientEntry]:
        self.top_clients_calls.append((blocked, count))
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if blocked:
            return [
                DNSTopClientEntry(ip="192.168.0.44", name="raspberrypi.lan", count=315)
            ][:count]
        return [
            DNSTopClientEntry(ip="192.168.0.44", name="raspberrypi.lan", count=5896),
            DNSTopClientEntry(ip="192.168.0.10", name=None, count=412),
        ][:count]

    async def get_recent_queries(
        self,
        limit: int = 50,
        offset: int = 0,
        domain: Optional[str] = None,
        status: Optional[str] = None,
        client_ip: Optional[str] = None,
        from_ts: Optional[datetime] = None,
        until_ts: Optional[datetime] = None,
        cursor: Optional[int] = None,
    ) -> DNSQueryPage:
        self.queries_calls.append(
            {
                "limit": limit,
                "offset": offset,
                "domain": domain,
                "status": status,
                "client_ip": client_ip,
                "from_ts": from_ts,
                "until_ts": until_ts,
                "cursor": cursor,
            }
        )
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        row = DNSQueryRecord(
            query_id=1,
            timestamp=datetime.now(timezone.utc),
            domain=domain or "example.com",
            query_type="A",
            status=status or "FORWARDED",
            client_ip=client_ip or "127.0.0.1",
            client_name="localhost",
            reply_type="IP",
        )
        return DNSQueryPage(
            queries=[row],
            total_records=1,
            filtered_records=1,
            cursor=self.query_cursor,
            earliest_timestamp=self.query_earliest_timestamp,
        )

    async def list_domain_rules(
        self, rule_type: Literal["allow", "deny"]
    ) -> List[DNSDomainRule]:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        return [r for r in self.rules.values() if r.rule_type == rule_type]

    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
    ) -> DNSDomainRule:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        rule = DNSDomainRule(
            domain=domain,
            rule_type=rule_type,
            kind="exact",
            comment=comment,
            enabled=True,
        )
        self.rules[f"{rule_type}:{domain}"] = rule
        return rule

    async def remove_domain_rule(
        self, domain: str, rule_type: Literal["allow", "deny"]
    ) -> bool:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        return self.rules.pop(f"{rule_type}:{domain}", None) is not None

    async def trigger_gravity_update(self) -> str:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        return "Gravity update finished: 81677 domains."

    async def terminate_session(self) -> None:
        return None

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
        for method, path in [
            ("GET", "/api/v1/dns/health"),
            ("GET", "/api/v1/dns/status"),
            ("GET", "/api/v1/dns/stats"),
            ("GET", "/api/v1/dns/top-domains"),
            ("GET", "/api/v1/dns/top-clients"),
            ("GET", "/api/v1/dns/queries"),
            ("POST", "/api/v1/dns/enable"),
            ("POST", "/api/v1/dns/disable"),
            ("POST", "/api/v1/dns/toggle"),
            ("POST", "/api/v1/dns/domains/block"),
            ("DELETE", "/api/v1/dns/domains/block/example.com"),
        ]:
            res = await client.request(method, path)
            assert res.status_code == 401


async def test_dns_health_stats_queries_and_enable_disable_endpoints() -> None:
    """Verify health, stats, queries, enable, disable, toggle, and gravity endpoints."""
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
                health_res = await client.get("/api/v1/dns/health")
                assert health_res.status_code == 200
                assert health_res.json() == {"status": "connected", "engine": "pihole_v6"}

                stats_res = await client.get("/api/v1/dns/stats")
                assert stats_res.status_code == 200
                assert stats_res.json()["allowed_queries"] == 200
                assert stats_res.json()["blocked_queries"] == 50

                queries_res = await client.get("/api/v1/dns/queries?limit=10&offset=0")
                assert queries_res.status_code == 200
                assert queries_res.json()["queries"][0]["domain"] == "example.com"

                disable_res = await client.post(
                    "/api/v1/dns/disable", json={"duration_seconds": 120}
                )
                assert disable_res.status_code == 200
                assert disable_res.json()["enabled"] is False
                assert disable_res.json()["timer_seconds"] == 120

                enable_res = await client.post("/api/v1/dns/enable")
                assert enable_res.status_code == 200
                assert enable_res.json()["enabled"] is True
                assert enable_res.json()["timer_seconds"] is None

                gravity_res = await client.post("/api/v1/dns/gravity/refresh")
                assert gravity_res.status_code == 200
                assert gravity_res.json()["status"] == "ok"
    finally:
        app.dependency_overrides.clear()


async def test_dns_domain_block_and_allow_endpoints() -> None:
    """Verify domain block/allow add, list, remove, 404, and 422 validation."""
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
                bad_res = await client.post(
                    "/api/v1/dns/domains/block",
                    json={"domain": "not a valid domain!"},
                )
                assert bad_res.status_code == 422

                add_block = await client.post(
                    "/api/v1/dns/domains/block",
                    json={"domain": "AdTest.Example.Test", "comment": "block test"},
                )
                assert add_block.status_code == 201
                assert add_block.json()["domain"] == "adtest.example.test"

                list_block = await client.get("/api/v1/dns/domains/block")
                assert list_block.status_code == 200
                assert len(list_block.json()["rules"]) == 1

                del_block = await client.delete(
                    "/api/v1/dns/domains/block/adtest.example.test"
                )
                assert del_block.status_code == 204

                del_missing = await client.delete(
                    "/api/v1/dns/domains/block/adtest.example.test"
                )
                assert del_missing.status_code == 404

                add_allow = await client.post(
                    "/api/v1/dns/domains/allow",
                    json={"domain": "safe.example.test"},
                )
                assert add_allow.status_code == 201
                assert add_allow.json()["rule_type"] == "allow"

                del_allow = await client.delete(
                    "/api/v1/dns/domains/allow/safe.example.test"
                )
                assert del_allow.status_code == 204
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
            health_res = await client.get("/api/v1/dns/health")
        assert res.status_code == 503
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "unreachable"
    finally:
        app.dependency_overrides.clear()


async def test_get_dns_provider_resolves_app_state_and_falls_back_to_module_singleton() -> None:
    """`get_dns_provider` prefers `app.state.pihole_adapter` and falls back cleanly."""
    scoped_provider = FakeDNSProvider()
    global_sentinel = FakeDNSProvider()

    app_with_state = FastAPI()
    app_with_state.state.pihole_adapter = scoped_provider
    scoped_request = Request({"type": "http", "app": app_with_state, "headers": []})

    app_without_state = FastAPI()
    fallback_request = Request({"type": "http", "app": app_without_state, "headers": []})

    with patch.object(dns_module, "pihole_adapter", global_sentinel):
        assert get_dns_provider(scoped_request) is scoped_provider
        assert get_dns_provider(fallback_request) is global_sentinel

        app_with_state.state.pihole_adapter = None
        assert get_dns_provider(scoped_request) is global_sentinel


async def test_dns_routes_and_overrides_work_with_isolated_app_state() -> None:
    """Isolated apps use `app.state.pihole_adapter` while zero-arg overrides still win."""
    scoped_provider = FakeDNSProvider()
    override_provider = FakeDNSProvider(fail_connection=True)

    isolated_app = FastAPI()
    isolated_app.include_router(dns_module.router, prefix="/api/v1")
    isolated_app.state.pihole_adapter = scoped_provider
    isolated_app.dependency_overrides[require_admin] = _fake_admin_user

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=isolated_app), base_url="http://test"
    ) as client:
        scoped_res = await client.get("/api/v1/dns/health")
        assert scoped_res.status_code == 200
        assert scoped_res.json() == {"status": "connected", "engine": "pihole_v6"}

        isolated_app.dependency_overrides[get_dns_provider] = lambda: override_provider
        try:
            override_res = await client.get("/api/v1/dns/health")
            assert override_res.status_code == 200
            assert override_res.json() == {"status": "unreachable", "engine": "pihole_v6"}
        finally:
            isolated_app.dependency_overrides.clear()


async def test_dns_top_domains_endpoint_defaults_validation_and_error_mapping() -> None:
    """`GET /api/v1/dns/top-domains` returns permitted/blocked lists, enforces bounds, and maps 503."""
    fake_provider = FakeDNSProvider()
    app.dependency_overrides[get_dns_provider] = lambda: fake_provider
    app.dependency_overrides[require_admin] = _fake_admin_user

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            default_res = await client.get("/api/v1/dns/top-domains")
            assert default_res.status_code == 200
            assert default_res.json() == {
                "permitted": [{"domain": "api.example.test", "count": 100}],
                "blocked": [{"domain": "ads.example.test", "count": 42}],
                "limit": 10,
            }
            assert set(fake_provider.top_domains_calls) == {(False, 10), (True, 10)}

            custom_res = await client.get("/api/v1/dns/top-domains?count=25")
            assert custom_res.status_code == 200
            assert custom_res.json()["limit"] == 25

            low_res = await client.get("/api/v1/dns/top-domains?count=0")
            high_res = await client.get("/api/v1/dns/top-domains?count=101")
            assert low_res.status_code == 422
            assert high_res.status_code == 422

            app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                fail_connection=True
            )
            err_res = await client.get("/api/v1/dns/top-domains")
            assert err_res.status_code == 503
            assert "Simulated offline Pi-hole" not in err_res.text
    finally:
        app.dependency_overrides.clear()


async def test_dns_service_get_top_clients_fetches_both_rankings() -> None:
    """`DNSService.get_top_clients` fetches total and blocked rankings and returns limit."""
    fake_provider = FakeDNSProvider()
    service = DNSService(provider=fake_provider)

    result = await service.get_top_clients(count=5)

    assert set(fake_provider.top_clients_calls) == {(False, 5), (True, 5)}
    assert result.limit == 5
    assert [item.model_dump() for item in result.total_clients] == [
        {"ip": "192.168.0.44", "name": "raspberrypi.lan", "count": 5896},
        {"ip": "192.168.0.10", "name": None, "count": 412},
    ]
    assert [item.model_dump() for item in result.blocked_clients] == [
        {"ip": "192.168.0.44", "name": "raspberrypi.lan", "count": 315},
    ]


async def test_dns_top_clients_endpoint_defaults_validation_and_error_mapping() -> None:
    """`GET /api/v1/dns/top-clients` returns both rankings, enforces bounds, and maps 503."""
    fake_provider = FakeDNSProvider()
    app.dependency_overrides[get_dns_provider] = lambda: fake_provider
    app.dependency_overrides[require_admin] = _fake_admin_user

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            default_res = await client.get("/api/v1/dns/top-clients")
            assert default_res.status_code == 200
            assert default_res.json() == {
                "total_clients": [
                    {"ip": "192.168.0.44", "name": "raspberrypi.lan", "count": 5896},
                    {"ip": "192.168.0.10", "name": None, "count": 412},
                ],
                "blocked_clients": [
                    {"ip": "192.168.0.44", "name": "raspberrypi.lan", "count": 315},
                ],
                "limit": 10,
            }
            assert set(fake_provider.top_clients_calls) == {(False, 10), (True, 10)}

            custom_res = await client.get("/api/v1/dns/top-clients?count=25")
            assert custom_res.status_code == 200
            assert custom_res.json()["limit"] == 25

            low_res = await client.get("/api/v1/dns/top-clients?count=0")
            high_res = await client.get("/api/v1/dns/top-clients?count=101")
            assert low_res.status_code == 422
            assert high_res.status_code == 422

            app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                fail_connection=True
            )
            err_res = await client.get("/api/v1/dns/top-clients")
            assert err_res.status_code == 503
            assert "Simulated offline Pi-hole" not in err_res.text
    finally:
        app.dependency_overrides.clear()


async def test_dns_service_get_recent_queries_forwards_filters_and_metadata() -> None:
    """`DNSService.get_recent_queries` forwards filters and maps cursor metadata."""
    fake_provider = FakeDNSProvider()
    earliest = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    fake_provider.query_cursor = 240
    fake_provider.query_earliest_timestamp = earliest
    service = DNSService(provider=fake_provider)

    ist_tz = timezone(timedelta(hours=5, minutes=30))
    from_local = datetime(2026, 12, 1, 14, 0, 0, tzinfo=ist_tz)
    until_utc = datetime(2026, 12, 1, 10, 30, 0, tzinfo=timezone.utc)

    result = await service.get_recent_queries(
        limit=25,
        offset=50,
        domain="tracker.example.test",
        status="GRAVITY",
        client_ip="192.168.1.44",
        from_ts=from_local,
        until_ts=until_utc,
        cursor=235,
    )

    assert fake_provider.queries_calls == [
        {
            "limit": 25,
            "offset": 50,
            "domain": "tracker.example.test",
            "status": "GRAVITY",
            "client_ip": "192.168.1.44",
            "from_ts": from_local,
            "until_ts": until_utc,
            "cursor": 235,
        }
    ]
    assert result.cursor == 240
    assert result.earliest_timestamp == earliest
    assert result.limit == 25
    assert result.offset == 50

    fake_provider.query_cursor = None
    fake_provider.query_earliest_timestamp = None
    default_result = await service.get_recent_queries()
    assert default_result.cursor is None
    assert default_result.earliest_timestamp is None


async def test_dns_queries_endpoint_filters_cursor_validation_and_error_mapping() -> None:
    """`GET /api/v1/dns/queries` validates/forwards filters, preserves metadata, and enforces RBAC."""
    fake_provider = FakeDNSProvider()
    earliest = datetime(2026, 12, 1, 8, 15, 30, tzinfo=timezone.utc)
    app.dependency_overrides[get_dns_provider] = lambda: fake_provider
    app.dependency_overrides[require_admin] = _fake_admin_user

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Backward-compatible defaults: null cursor & earliest_timestamp
            default_res = await client.get("/api/v1/dns/queries")
            assert default_res.status_code == 200
            default_body = default_res.json()
            assert default_body["limit"] == 50
            assert default_body["offset"] == 0
            assert default_body["cursor"] is None
            assert default_body["earliest_timestamp"] is None
            assert fake_provider.queries_calls[-1] == {
                "limit": 50,
                "offset": 0,
                "domain": None,
                "status": None,
                "client_ip": None,
                "from_ts": None,
                "until_ts": None,
                "cursor": None,
            }

            # 2. Forward normalized IPv4 (whitespace stripped), aware datetimes, cursor, domain, status
            fake_provider.query_cursor = 145
            fake_provider.query_earliest_timestamp = earliest
            ist_tz = timezone(timedelta(hours=5, minutes=30))
            from_local = datetime(2026, 12, 1, 15, 30, 0, tzinfo=ist_tz)
            until_utc = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)

            filtered_res = await client.get(
                "/api/v1/dns/queries",
                params={
                    "limit": 25,
                    "offset": 50,
                    "domain": "tracker.example.test",
                    "status": "GRAVITY",
                    "client_ip": "  192.168.1.44  ",
                    "from_ts": from_local.isoformat(),
                    "until_ts": until_utc.isoformat(),
                    "cursor": 140,
                },
            )
            assert filtered_res.status_code == 200
            filtered_body = filtered_res.json()
            assert filtered_body["cursor"] == 145
            assert filtered_body["earliest_timestamp"] == "2026-12-01T08:15:30Z"
            assert filtered_body["limit"] == 25
            assert filtered_body["offset"] == 50

            forwarded = fake_provider.queries_calls[-1]
            assert forwarded["limit"] == 25
            assert forwarded["offset"] == 50
            assert forwarded["domain"] == "tracker.example.test"
            assert forwarded["status"] == "GRAVITY"
            assert forwarded["client_ip"] == "192.168.1.44"
            assert forwarded["from_ts"] == from_local
            assert forwarded["from_ts"].utcoffset() == timedelta(hours=5, minutes=30)
            assert forwarded["until_ts"] == until_utc
            assert forwarded["until_ts"].utcoffset() == timedelta(0)
            assert forwarded["cursor"] == 140

            # 3. IPv6 whitespace stripping and canonical compression
            ipv6_res = await client.get(
                "/api/v1/dns/queries",
                params={"client_ip": " 2001:0db8:0000:0000::0042 "},
            )
            assert ipv6_res.status_code == 200
            assert fake_provider.queries_calls[-1]["client_ip"] == "2001:db8::42"

            # 4. Explicit 422 validation errors without calling provider
            calls_before_invalid = len(fake_provider.queries_calls)
            invalid_requests = [
                {"client_ip": "999.999.1.1"},
                {"client_ip": "not-an-ip"},
                {"client_ip": "2001:db8:::1"},
                {"client_ip": "192.168.1.0/24"},
                {"client_ip": ""},
                {"client_ip": "   "},
                {"from_ts": "2026-12-01T10:00:00"},
                {"until_ts": "2026-12-01T11:00:00"},
                {
                    "from_ts": "2026-12-01T12:00:00Z",
                    "until_ts": "2026-12-01T11:00:00Z",
                },
                {
                    # 16:30+05:30 is 11:00 UTC > 10:30 UTC
                    "from_ts": "2026-12-01T16:30:00+05:30",
                    "until_ts": "2026-12-01T10:30:00Z",
                },
                {"cursor": -1},
            ]
            for bad_params in invalid_requests:
                bad_res = await client.get("/api/v1/dns/queries", params=bad_params)
                assert bad_res.status_code == 422, f"Expected 422 for {bad_params}"
            assert len(fake_provider.queries_calls) == calls_before_invalid

            # 5. Non-admin role is rejected with 403
            app.dependency_overrides.pop(require_admin, None)
            app.dependency_overrides[get_current_user] = lambda: User(
                id=uuid.uuid4(),
                username="viewer",
                password_hash="hashed",
                role="viewer",
                is_active=True,
                created_at=datetime.now(timezone.utc),
            )
            forbidden_res = await client.get("/api/v1/dns/queries")
            assert forbidden_res.status_code == 403

            # 6. Offline Pi-hole maps cleanly to 503 without leaking internal detail
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides[require_admin] = _fake_admin_user
            app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                fail_connection=True
            )
            err_res = await client.get("/api/v1/dns/queries")
            assert err_res.status_code == 503
            assert "Simulated offline Pi-hole" not in err_res.text
    finally:
        app.dependency_overrides.clear()
