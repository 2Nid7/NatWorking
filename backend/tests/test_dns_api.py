"""
Automated API tests for `/api/v1/dns/*` endpoints (including JWT protection).
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence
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
    _UNSET,
    DNSBlockingState,
    DNSDomainRule,
    DNSProvider,
    DNSQueryPage,
    DNSQueryRecord,
    DNSSummaryStats,
    DNSTopClientEntry,
    DNSTopDomainEntry,
    PiholeFilterList,
)
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeNotFoundError,
)
from app.main import app
from app.models.user import User
from app.services.dns_service import DNSService


class FakeDNSProvider(DNSProvider):
    """In-memory provider stub used strictly for FastAPI route unit testing."""

    def __init__(
        self, fail_connection: bool = False, fail_auth: bool = False
    ) -> None:
        self.enabled = True
        self.timer_seconds: Optional[int] = None
        self.fail_connection = fail_connection
        self.fail_auth = fail_auth
        self.rules: Dict[str, DNSDomainRule] = {}
        self.filter_lists: Dict[str, PiholeFilterList] = {}
        self._next_filter_list_id = 1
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

    async def update_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
        new_rule_type: Optional[Literal["allow", "deny"]] = None,
        new_kind: Optional[Literal["exact", "regex"]] = None,
    ) -> DNSDomainRule:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if self.fail_auth:
            raise PiholeAuthError("Simulated bad Pi-hole password")

        key = f"{rule_type}:{domain}"
        existing = self.rules.get(key)
        if existing is None:
            raise PiholeNotFoundError(
                f"Pi-hole domain rule '{domain}' ({rule_type}/{kind}) was not found."
            )

        updated = DNSDomainRule(
            domain=existing.domain,
            rule_type=new_rule_type if new_rule_type is not None else existing.rule_type,
            kind=new_kind if new_kind is not None else existing.kind,
            comment=existing.comment if comment is _UNSET else comment,
            enabled=bool(enabled) if enabled is not None else existing.enabled,
            groups=list(groups) if groups is not None else list(existing.groups),
        )
        self.rules[key] = updated
        return updated

    async def list_filter_lists(
        self, list_type: Optional[Literal["allow", "block"]] = None
    ) -> List[PiholeFilterList]:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if self.fail_auth:
            raise PiholeAuthError("Simulated bad Pi-hole password")
        items = list(self.filter_lists.values())
        if list_type is not None:
            return [item for item in items if item.list_type == list_type]
        return items

    async def create_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> PiholeFilterList:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if self.fail_auth:
            raise PiholeAuthError("Simulated bad Pi-hole password")
        list_id = self._next_filter_list_id
        self._next_filter_list_id += 1
        created = PiholeFilterList(
            id=list_id,
            address=address,
            list_type=list_type,
            comment=comment,
            groups=list(groups) if groups is not None else [0],
            enabled=bool(enabled),
        )
        self.filter_lists[f"{list_type}:{address}"] = created
        return created

    async def update_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> PiholeFilterList:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if self.fail_auth:
            raise PiholeAuthError("Simulated bad Pi-hole password")
        key = f"{list_type}:{address}"
        existing = self.filter_lists.get(key)
        if existing is None:
            raise PiholeNotFoundError(
                f"Pi-hole {list_type} list '{address}' was not found."
            )
        updated = PiholeFilterList(
            id=existing.id,
            address=existing.address,
            list_type=existing.list_type,
            comment=existing.comment if comment is _UNSET else comment,
            groups=list(groups) if groups is not None else list(existing.groups),
            enabled=bool(enabled) if enabled is not None else existing.enabled,
        )
        self.filter_lists[key] = updated
        return updated

    async def delete_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
    ) -> bool:
        if self.fail_connection:
            raise PiholeConnectionError("Simulated offline Pi-hole")
        if self.fail_auth:
            raise PiholeAuthError("Simulated bad Pi-hole password")
        return self.filter_lists.pop(f"{list_type}:{address}", None) is not None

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


async def test_dns_domain_rule_update_endpoint_preservation_validation_auth_and_errors() -> None:
    """Verify `PATCH /api/v1/dns/domains/{rule_type}/{domain}` behavior, preservation, and errors."""
    fake_provider = FakeDNSProvider()
    fake_provider.rules["deny:ads.example.test"] = DNSDomainRule(
        domain="ads.example.test",
        rule_type="deny",
        kind="exact",
        comment="Initial block comment",
        enabled=True,
        groups=[0],
    )
    fake_provider.rules["allow:trusted.example.test"] = DNSDomainRule(
        domain="trusted.example.test",
        rule_type="allow",
        kind="exact",
        comment="Keep this comment",
        enabled=False,
        groups=[2],
    )
    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    audit_mock = AsyncMock()
    transport = httpx.ASGITransport(app=app)

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Unauthenticated -> 401
            unauth = await client.patch(
                "/api/v1/dns/domains/block/ads.example.test",
                json={"enabled": False},
            )
            assert unauth.status_code == 401

            # 2. Non-admin viewer -> 403
            app.dependency_overrides[get_current_user] = lambda: User(
                id=uuid.uuid4(),
                username="viewer",
                password_hash="hashed",
                role="viewer",
                is_active=True,
                created_at=datetime.now(timezone.utc),
            )
            forbidden = await client.patch(
                "/api/v1/dns/domains/block/ads.example.test",
                json={"enabled": False},
            )
            assert forbidden.status_code == 403

            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides[get_dns_provider] = lambda: fake_provider
            app.dependency_overrides[require_admin] = _fake_admin_user
            app.dependency_overrides[get_db_session] = override_db

            with patch("app.api.v1.dns.record_audit_log", new=audit_mock):
                # 3. Empty payload or explicit enabled=null -> 422
                empty_res = await client.patch(
                    "/api/v1/dns/domains/block/ads.example.test",
                    json={},
                )
                assert empty_res.status_code == 422

                null_enabled_res = await client.patch(
                    "/api/v1/dns/domains/block/ads.example.test",
                    json={"enabled": None},
                )
                assert null_enabled_res.status_code == 422

                # 4. Invalid domain or rule_type -> 422
                bad_domain = await client.patch(
                    "/api/v1/dns/domains/block/not%20valid!",
                    json={"enabled": False},
                )
                assert bad_domain.status_code == 422

                bad_type = await client.patch(
                    "/api/v1/dns/domains/regex/ads.example.test",
                    json={"enabled": False},
                )
                assert bad_type.status_code == 422

                # 5. Missing rule -> 404
                missing = await client.patch(
                    "/api/v1/dns/domains/block/missing.example.test",
                    json={"enabled": False},
                )
                assert missing.status_code == 404

                # 6. Update `enabled` only -> preserves existing comment and groups
                toggle_only = await client.patch(
                    "/api/v1/dns/domains/block/AdS.Example.Test",
                    json={"enabled": False},
                )
                assert toggle_only.status_code == 200
                assert toggle_only.json() == {
                    "domain": "ads.example.test",
                    "rule_type": "deny",
                    "kind": "exact",
                    "comment": "Initial block comment",
                    "enabled": False,
                }
                assert fake_provider.rules["deny:ads.example.test"].groups == [0]

                # 7. Update `comment` only -> preserves existing `enabled` state (False)
                comment_only = await client.patch(
                    "/api/v1/dns/domains/allow/trusted.example.test",
                    json={"comment": "  Updated allow comment  "},
                )
                assert comment_only.status_code == 200
                assert comment_only.json() == {
                    "domain": "trusted.example.test",
                    "rule_type": "allow",
                    "kind": "exact",
                    "comment": "Updated allow comment",
                    "enabled": False,
                }
                assert fake_provider.rules["allow:trusted.example.test"].groups == [2]

                # 8. Update both fields together (and clear comment explicitly later)
                both_res = await client.patch(
                    "/api/v1/dns/domains/block/ads.example.test",
                    json={"enabled": True, "comment": "Re-enabled tracker block"},
                )
                assert both_res.status_code == 200
                assert both_res.json() == {
                    "domain": "ads.example.test",
                    "rule_type": "deny",
                    "kind": "exact",
                    "comment": "Re-enabled tracker block",
                    "enabled": True,
                }

                # 9. Intent + outcome audit logging recorded for missing 404 (2) + 3 updates (6) = 8
                assert audit_mock.await_count == 8
                assert mock_session.commit.await_count == 8

                # 10. Pi-hole connection failure -> 503 without leaking internal detail
                app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                    fail_connection=True
                )
                conn_err = await client.patch(
                    "/api/v1/dns/domains/block/ads.example.test",
                    json={"enabled": False},
                )
                assert conn_err.status_code == 503
                assert "Simulated offline Pi-hole" not in conn_err.text

                # 11. Pi-hole auth failure -> 502 without leaking password or internals
                app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                    fail_auth=True
                )
                auth_err = await client.patch(
                    "/api/v1/dns/domains/block/ads.example.test",
                    json={"enabled": False},
                )
                assert auth_err.status_code == 502
                assert "Simulated bad Pi-hole password" not in auth_err.text
    finally:
        app.dependency_overrides.clear()


async def test_dns_filter_lists_endpoints_crud_validation_auth_audit_and_errors() -> None:
    """Verify `/api/v1/dns/lists` GET/POST/PATCH/DELETE, preservation, validation, auth, and audit."""
    fake_provider = FakeDNSProvider()
    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    audit_mock = AsyncMock()
    transport = httpx.ASGITransport(app=app)
    block_url = "https://example.org/lists/blocklist.txt"
    allow_url = "https://example.org/lists/allowlist.txt"

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Unauthenticated requests -> 401
            for method, body in [
                ("GET", None),
                ("POST", {"address": block_url, "type": "block"}),
                ("PATCH", {"address": block_url, "type": "block", "enabled": False}),
                ("DELETE", {"address": block_url, "type": "block"}),
            ]:
                unauth = await client.request(method, "/api/v1/dns/lists", json=body)
                assert unauth.status_code == 401

            # 2. Non-admin viewer requests -> 403
            app.dependency_overrides[get_current_user] = lambda: User(
                id=uuid.uuid4(),
                username="viewer",
                password_hash="hashed",
                role="viewer",
                is_active=True,
                created_at=datetime.now(timezone.utc),
            )
            for method, body in [
                ("GET", None),
                ("POST", {"address": block_url, "type": "block"}),
                ("PATCH", {"address": block_url, "type": "block", "enabled": False}),
                ("DELETE", {"address": block_url, "type": "block"}),
            ]:
                forbidden = await client.request(method, "/api/v1/dns/lists", json=body)
                assert forbidden.status_code == 403

            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides[get_dns_provider] = lambda: fake_provider
            app.dependency_overrides[require_admin] = _fake_admin_user
            app.dependency_overrides[get_db_session] = override_db

            with patch("app.api.v1.dns.record_audit_log", new=audit_mock):
                # 3. Validation failures -> 422 (invalid URL, unsupported type, empty update)
                bad_url = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": "ftp://invalid.example/list.txt", "type": "block"},
                )
                assert bad_url.status_code == 422

                bad_type_get = await client.get("/api/v1/dns/lists?type=whitelist")
                assert bad_type_get.status_code == 422

                bad_type_post = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "whitelist"},
                )
                assert bad_type_post.status_code == 422

                empty_patch = await client.patch(
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "block"},
                )
                assert empty_patch.status_code == 422

                null_enabled_patch = await client.patch(
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "block", "enabled": None},
                )
                assert null_enabled_patch.status_code == 422

                # 4. Create block and allow subscriptions -> 201
                create_block = await client.post(
                    "/api/v1/dns/lists",
                    json={
                        "address": f" {block_url} ",
                        "type": "block",
                        "comment": " Primary blocklist ",
                        "groups": [0, 3],
                        "enabled": True,
                    },
                )
                assert create_block.status_code == 201
                assert create_block.json() == {
                    "id": 1,
                    "address": block_url,
                    "type": "block",
                    "comment": "Primary blocklist",
                    "groups": [0, 3],
                    "enabled": True,
                }

                create_allow = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": allow_url, "type": "allow"},
                )
                assert create_allow.status_code == 201
                assert create_allow.json() == {
                    "id": 2,
                    "address": allow_url,
                    "type": "allow",
                    "comment": None,
                    "groups": [0],
                    "enabled": True,
                }

                # 5. List all and filtered by type
                list_all = await client.get("/api/v1/dns/lists")
                assert list_all.status_code == 200
                assert len(list_all.json()["lists"]) == 2

                list_allow = await client.get("/api/v1/dns/lists?type=allow")
                assert list_allow.status_code == 200
                assert [item["address"] for item in list_allow.json()["lists"]] == [
                    allow_url
                ]

                # 6. Update comment only -> preserves enabled=True and groups=[0, 3]
                patch_comment = await client.patch(
                    "/api/v1/dns/lists",
                    json={
                        "address": block_url,
                        "type": "block",
                        "comment": "  Updated comment  ",
                    },
                )
                assert patch_comment.status_code == 200
                assert patch_comment.json() == {
                    "id": 1,
                    "address": block_url,
                    "type": "block",
                    "comment": "Updated comment",
                    "groups": [0, 3],
                    "enabled": True,
                }

                # 7. Update enabled only -> preserves comment and groups=[0, 3]
                patch_enabled = await client.patch(
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "block", "enabled": False},
                )
                assert patch_enabled.status_code == 200
                assert patch_enabled.json()["enabled"] is False
                assert patch_enabled.json()["comment"] == "Updated comment"
                assert patch_enabled.json()["groups"] == [0, 3]

                # 8. Missing subscription on PATCH and DELETE -> 404
                missing_patch = await client.patch(
                    "/api/v1/dns/lists",
                    json={
                        "address": "https://missing.example/list.txt",
                        "type": "block",
                        "enabled": False,
                    },
                )
                assert missing_patch.status_code == 404

                # 9. Delete existing subscription -> 204, deleting again -> 404
                del_res = await client.request(
                    "DELETE",
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "block"},
                )
                assert del_res.status_code == 204

                del_missing = await client.request(
                    "DELETE",
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "block"},
                )
                assert del_missing.status_code == 404

                # 10. Intent + outcome audit logging for POST(2) + PATCH(2) + missing PATCH(1)
                #     + DELETE(1) + missing DELETE(1) = 7 requests * 2 phases = 14
                assert audit_mock.await_count == 14
                assert mock_session.commit.await_count == 14

                # 11. Pi-hole connection (503) and auth (502) errors mapped safely
                app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                    fail_connection=True
                )
                conn_err = await client.get("/api/v1/dns/lists")
                assert conn_err.status_code == 503
                assert "Simulated offline Pi-hole" not in conn_err.text

                app.dependency_overrides[get_dns_provider] = lambda: FakeDNSProvider(
                    fail_auth=True
                )
                auth_err = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": block_url, "type": "block"},
                )
                assert auth_err.status_code == 502
                assert "Simulated bad Pi-hole password" not in auth_err.text
    finally:
        app.dependency_overrides.clear()


def _make_all_dns_mutation_cases(
    provider: FakeDNSProvider,
) -> List[tuple[str, str, Optional[Dict[str, Any]], int, str]]:
    """Seed provider state so all 12 mutation routes can succeed in unit checks."""
    provider.rules["deny:existing-block.example.test"] = DNSDomainRule(
        domain="existing-block.example.test",
        rule_type="deny",
        kind="exact",
        comment="seed block",
        enabled=True,
        groups=[0],
    )
    provider.rules["allow:existing-allow.example.test"] = DNSDomainRule(
        domain="existing-allow.example.test",
        rule_type="allow",
        kind="exact",
        comment="seed allow",
        enabled=True,
        groups=[0],
    )
    provider.filter_lists["block:https://example.org/seed-update.txt"] = PiholeFilterList(
        id=10,
        address="https://example.org/seed-update.txt",
        list_type="block",
        comment="seed update",
        groups=[0],
        enabled=True,
    )
    provider.filter_lists["block:https://example.org/seed-delete.txt"] = PiholeFilterList(
        id=11,
        address="https://example.org/seed-delete.txt",
        list_type="block",
        comment="seed delete",
        groups=[0],
        enabled=True,
    )
    return [
        ("POST", "/api/v1/dns/enable", None, 200, "dns.enable"),
        ("POST", "/api/v1/dns/disable", {"duration_seconds": 60}, 200, "dns.disable"),
        ("POST", "/api/v1/dns/toggle", {"enabled": False, "duration_seconds": 120}, 200, "dns.toggle"),
        ("POST", "/api/v1/dns/gravity/refresh", None, 200, "dns.gravity_refresh"),
        ("POST", "/api/v1/dns/domains/block", {"domain": "new-block.example.test"}, 201, "dns.domain_block"),
        ("DELETE", "/api/v1/dns/domains/block/existing-block.example.test", None, 204, "dns.domain_unblock"),
        ("POST", "/api/v1/dns/domains/allow", {"domain": "new-allow.example.test"}, 201, "dns.domain_allow"),
        ("DELETE", "/api/v1/dns/domains/allow/existing-allow.example.test", None, 204, "dns.domain_unallow"),
        ("PATCH", "/api/v1/dns/domains/block/new-block.example.test", {"enabled": False}, 200, "dns.domain_update"),
        (
            "POST",
            "/api/v1/dns/lists",
            {"address": "https://example.org/new-list.txt", "type": "block"},
            201,
            "dns.list_create",
        ),
        (
            "PATCH",
            "/api/v1/dns/lists",
            {"address": "https://example.org/seed-update.txt", "type": "block", "enabled": False},
            200,
            "dns.list_update",
        ),
        (
            "DELETE",
            "/api/v1/dns/lists",
            {"address": "https://example.org/seed-delete.txt", "type": "block"},
            204,
            "dns.list_delete",
        ),
    ]


class _SpyDNSProvider(FakeDNSProvider):
    """Spy subclass recording external Pi-hole mutation invocations and order."""

    def __init__(self, events: List[str], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.events = events
        self.mutation_calls: List[str] = []

    async def set_blocking(
        self, enabled: bool, timer_seconds: Optional[int] = None
    ) -> DNSBlockingState:
        self.events.append("pihole:set_blocking")
        self.mutation_calls.append("set_blocking")
        return await super().set_blocking(enabled=enabled, timer_seconds=timer_seconds)

    async def trigger_gravity_update(self) -> str:
        self.events.append("pihole:trigger_gravity_update")
        self.mutation_calls.append("trigger_gravity_update")
        return await super().trigger_gravity_update()

    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
    ) -> DNSDomainRule:
        self.events.append("pihole:add_domain_rule")
        self.mutation_calls.append("add_domain_rule")
        return await super().add_domain_rule(
            domain=domain, rule_type=rule_type, comment=comment
        )

    async def update_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
        groups: Optional[Sequence[int]] = None,
    ) -> DNSDomainRule:
        self.events.append("pihole:update_domain_rule")
        self.mutation_calls.append("update_domain_rule")
        return await super().update_domain_rule(
            domain=domain,
            rule_type=rule_type,
            kind=kind,
            comment=comment,
            enabled=enabled,
            groups=groups,
        )

    async def remove_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
    ) -> bool:
        self.events.append("pihole:remove_domain_rule")
        self.mutation_calls.append("remove_domain_rule")
        return await super().remove_domain_rule(
            domain=domain, rule_type=rule_type
        )

    async def create_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> PiholeFilterList:
        self.events.append("pihole:create_filter_list")
        self.mutation_calls.append("create_filter_list")
        return await super().create_filter_list(
            address=address,
            list_type=list_type,
            groups=groups,
            comment=comment,
            enabled=enabled,
        )

    async def update_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> PiholeFilterList:
        self.events.append("pihole:update_filter_list")
        self.mutation_calls.append("update_filter_list")
        return await super().update_filter_list(
            address=address,
            list_type=list_type,
            groups=groups,
            comment=comment,
            enabled=enabled,
        )

    async def delete_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
    ) -> bool:
        self.events.append("pihole:delete_filter_list")
        self.mutation_calls.append("delete_filter_list")
        return await super().delete_filter_list(address=address, list_type=list_type)


async def test_dns_audit_intent_failure_prevents_all_12_pihole_mutations() -> None:
    """Case A: `record_audit_log` or intent `commit()` failure prevents any Pi-hole call."""
    events: List[str] = []
    spy_provider = _SpyDNSProvider(events)
    cases = _make_all_dns_mutation_cases(spy_provider)

    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: spy_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. `record_audit_log` raises before Pi-hole is ever called
            for method, path, body, _status, _action in cases:
                mock_session.reset_mock()
                spy_provider.mutation_calls.clear()
                with patch(
                    "app.api.v1.dns.record_audit_log",
                    new=AsyncMock(side_effect=RuntimeError("Intent DB insert error")),
                ):
                    res = await client.request(method, path, json=body)
                assert res.status_code == 500
                assert res.json()["detail"] == "Failed to persist audit record."
                assert spy_provider.mutation_calls == []
                assert mock_session.rollback.await_count == 1
                assert mock_session.commit.await_count == 0

            # 2. Intent `session.commit()` raises before Pi-hole is ever called
            mock_session.commit.side_effect = RuntimeError("Intent commit failed")
            for method, path, body, _status, _action in cases:
                mock_session.rollback.reset_mock()
                mock_session.commit.reset_mock()
                spy_provider.mutation_calls.clear()
                fake_intent = type("IntentEntry", (), {"id": uuid.uuid4()})()
                with patch(
                    "app.api.v1.dns.record_audit_log",
                    new=AsyncMock(return_value=fake_intent),
                ):
                    res = await client.request(method, path, json=body)
                assert res.status_code == 500
                assert res.json()["detail"] == "Failed to persist audit record."
                assert spy_provider.mutation_calls == []
                assert mock_session.rollback.await_count == 1
    finally:
        app.dependency_overrides.clear()


async def test_dns_audit_intent_commits_before_all_12_pihole_mutations() -> None:
    """Case B: All 12 endpoints commit intent before Pi-hole, then record `.outcome`."""
    events: List[str] = []
    spy_provider = _SpyDNSProvider(events)
    cases = _make_all_dns_mutation_cases(spy_provider)
    recorded_audits: List[Dict[str, Any]] = []

    mock_session = AsyncMock()

    async def tracked_record_audit_log(**kwargs: Any) -> Any:
        entry_id = uuid.uuid4()
        recorded_audits.append({"id": entry_id, **kwargs})
        phase = kwargs["details"].get("phase")
        events.append(f"audit:{phase}")
        return type("AuditEntry", (), {"id": entry_id})()

    async def tracked_commit() -> None:
        last_phase = recorded_audits[-1]["details"]["phase"]
        events.append(f"commit:{last_phase}")

    mock_session.commit.side_effect = tracked_commit

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: spy_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with patch(
                "app.api.v1.dns.record_audit_log", side_effect=tracked_record_audit_log
            ):
                for method, path, body, expected_status, expected_action in cases:
                    events.clear()
                    recorded_audits.clear()
                    res = await client.request(method, path, json=body)
                    assert res.status_code == expected_status

                    assert len(recorded_audits) == 2
                    intent_row, outcome_row = recorded_audits
                    assert intent_row["action"] == expected_action
                    assert intent_row["details"]["phase"] == "intent"
                    assert outcome_row["action"] == f"{expected_action}.outcome"
                    assert outcome_row["details"]["phase"] == "outcome"
                    assert outcome_row["details"]["outcome"] == "succeeded"
                    assert outcome_row["details"]["intent_id"] == str(intent_row["id"])

                    assert events[0] == "audit:intent"
                    assert events[1] == "commit:intent"
                    assert events[2].startswith("pihole:")
                    assert events[-2] == "audit:outcome"
                    assert events[-1] == "commit:outcome"
    finally:
        app.dependency_overrides.clear()


async def test_dns_target_id_clamping_preserves_full_url_and_domain_in_details() -> None:
    """Long valid URLs (>120 chars) clamp `target_id` to 120 chars while keeping full URL in `details`."""
    events: List[str] = []
    spy_provider = _SpyDNSProvider(events)
    recorded_audits: List[Dict[str, Any]] = []
    long_url = "https://example.org/" + ("segment/" * 16) + "blocklist.txt"
    assert len(long_url) > 120

    mock_session = AsyncMock()

    async def tracked_record_audit_log(**kwargs: Any) -> Any:
        entry_id = uuid.uuid4()
        recorded_audits.append({"id": entry_id, **kwargs})
        return type("AuditEntry", (), {"id": entry_id})()

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: spy_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with patch(
                "app.api.v1.dns.record_audit_log", side_effect=tracked_record_audit_log
            ):
                res = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": long_url, "type": "block"},
                )
        assert res.status_code == 201
        intent_row, outcome_row = recorded_audits
        assert len(intent_row["target_id"]) == 120
        assert intent_row["target_id"] == long_url[:120]
        assert intent_row["details"]["address"] == long_url
        assert len(outcome_row["target_id"]) == 120
        assert outcome_row["details"]["address"] == long_url
    finally:
        app.dependency_overrides.clear()


async def test_dns_missing_and_error_branches_preserve_intent_and_record_outcome(
    caplog: Any,
) -> None:
    """Cases C & E: Missing resources (404) and provider errors (502/503) record outcome after committed intent."""
    caplog.set_level(logging.INFO)
    events: List[str] = []
    recorded_audits: List[Dict[str, Any]] = []
    mock_session = AsyncMock()

    async def tracked_record_audit_log(**kwargs: Any) -> Any:
        entry_id = uuid.uuid4()
        recorded_audits.append({"id": entry_id, **kwargs})
        events.append(f"audit:{kwargs['details']['phase']}")
        return type("AuditEntry", (), {"id": entry_id})()

    async def tracked_commit() -> None:
        events.append(f"commit:{recorded_audits[-1]['details']['phase']}")

    mock_session.commit.side_effect = tracked_commit

    async def override_db():
        yield mock_session

    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with patch(
                "app.api.v1.dns.record_audit_log", side_effect=tracked_record_audit_log
            ):
                # 1. Missing domain on DELETE -> commits intent before Pi-hole, returns 404, logs not_found
                app.dependency_overrides[get_dns_provider] = lambda: _SpyDNSProvider(
                    events
                )
                events.clear()
                recorded_audits.clear()
                del_missing = await client.delete(
                    "/api/v1/dns/domains/block/missing.example.test"
                )
                assert del_missing.status_code == 404
                assert events == [
                    "audit:intent",
                    "commit:intent",
                    "pihole:remove_domain_rule",
                    "audit:outcome",
                    "commit:outcome",
                ]
                assert recorded_audits[1]["details"]["outcome"] == "not_found"
                assert recorded_audits[1]["details"]["http_status"] == 404

                # 2. Missing filter list on DELETE -> returns 404, logs not_found outcome
                events.clear()
                recorded_audits.clear()
                del_list_missing = await client.request(
                    "DELETE",
                    "/api/v1/dns/lists",
                    json={"address": "https://missing.example/list.txt", "type": "block"},
                )
                assert del_list_missing.status_code == 404
                assert recorded_audits[1]["details"]["outcome"] == "not_found"

                # 3. Missing rule on PATCH (PiholeNotFoundError) -> returns 404, logs not_found outcome
                events.clear()
                recorded_audits.clear()
                patch_missing = await client.patch(
                    "/api/v1/dns/domains/block/missing.example.test",
                    json={"enabled": False},
                )
                assert patch_missing.status_code == 404
                assert recorded_audits[1]["details"]["outcome"] == "not_found"
                assert recorded_audits[1]["details"]["error_type"] == "PiholeNotFoundError"

                # 4. Offline Pi-hole -> 503, safe failed outcome without secret leakage
                app.dependency_overrides[get_dns_provider] = lambda: _SpyDNSProvider(
                    events, fail_connection=True
                )
                events.clear()
                recorded_audits.clear()
                conn_res = await client.post("/api/v1/dns/enable")
                assert conn_res.status_code == 503
                assert "Simulated offline Pi-hole" not in conn_res.text
                assert recorded_audits[1]["details"]["outcome"] == "failed"
                assert recorded_audits[1]["details"]["http_status"] == 503

                # 5. Auth failure -> 502, safe failed outcome without secret leakage
                app.dependency_overrides[get_dns_provider] = lambda: _SpyDNSProvider(
                    events, fail_auth=True
                )
                events.clear()
                recorded_audits.clear()
                auth_res = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": "https://example.org/a.txt", "type": "block"},
                )
                assert auth_res.status_code == 502
                assert "Simulated bad Pi-hole password" not in auth_res.text
                assert "Simulated bad Pi-hole password" not in caplog.text
                assert recorded_audits[1]["details"]["outcome"] == "failed"
                assert recorded_audits[1]["details"]["http_status"] == 502
    finally:
        app.dependency_overrides.clear()


async def test_dns_outcome_audit_failure_preserves_response_and_rolls_back_only_outcome(
    caplog: Any,
) -> None:
    """Case D: Outcome logging failure rolls back only outcome and preserves response & intent."""
    caplog.set_level(logging.ERROR)
    events: List[str] = []
    spy_provider = _SpyDNSProvider(events)
    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: spy_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Intent succeeds, Pi-hole succeeds, outcome commit fails -> 200 preserved, outcome rolled back
            intent_id = uuid.uuid4()
            call_counter = {"commits": 0}

            async def commit_fail_second() -> None:
                call_counter["commits"] += 1
                if call_counter["commits"] == 1:
                    events.append("commit:intent")
                    return None
                events.append("commit:outcome_fail")
                raise RuntimeError("Outcome commit failed")

            mock_session.commit.side_effect = commit_fail_second
            fake_entries = [
                type("IntentEntry", (), {"id": intent_id})(),
                type("OutcomeEntry", (), {"id": uuid.uuid4()})(),
            ]
            with patch(
                "app.api.v1.dns.record_audit_log",
                new=AsyncMock(side_effect=fake_entries),
            ):
                res = await client.post("/api/v1/dns/enable")

            assert res.status_code == 200
            assert res.json()["enabled"] is True
            assert events == ["commit:intent", "pihole:set_blocking", "commit:outcome_fail"]
            assert mock_session.rollback.await_count == 1
            assert "Failed to commit DNS audit outcome" in caplog.text

            # 2. Intent succeeds, Pi-hole fails (503), outcome commit ALSO fails -> 503 preserved
            mock_session.reset_mock()
            events.clear()
            app.dependency_overrides[get_dns_provider] = lambda: _SpyDNSProvider(
                events, fail_connection=True
            )
            call_counter["commits"] = 0
            mock_session.commit.side_effect = commit_fail_second
            with patch(
                "app.api.v1.dns.record_audit_log",
                new=AsyncMock(
                    side_effect=[
                        type("IntentEntry", (), {"id": uuid.uuid4()})(),
                        RuntimeError("Outcome write failed too"),
                    ]
                ),
            ):
                err_res = await client.post("/api/v1/dns/enable")

            assert err_res.status_code == 503
            assert mock_session.rollback.await_count == 1
            assert "Simulated offline Pi-hole" not in err_res.text

            # 3. Intent succeeds, HTTP 204 DELETE succeeds, AND outcome + rollback BOTH fail -> 204 preserved
            mock_session.reset_mock()
            events.clear()
            spy_delete_provider = _SpyDNSProvider(events)
            spy_delete_provider.rules["deny:outcome-fail-204.example.test"] = DNSDomainRule(
                domain="outcome-fail-204.example.test",
                rule_type="deny",
                kind="exact",
                comment=None,
                enabled=True,
                groups=[0],
            )
            app.dependency_overrides[get_dns_provider] = lambda: spy_delete_provider
            call_counter["commits"] = 0
            mock_session.commit.side_effect = commit_fail_second
            mock_session.rollback.side_effect = RuntimeError("Outcome rollback also failed")
            with patch(
                "app.api.v1.dns.record_audit_log",
                new=AsyncMock(
                    side_effect=[
                        type("IntentEntry", (), {"id": uuid.uuid4()})(),
                        type("OutcomeEntry", (), {"id": uuid.uuid4()})(),
                    ]
                ),
            ):
                del_204_res = await client.delete(
                    "/api/v1/dns/domains/block/outcome-fail-204.example.test"
                )

            assert del_204_res.status_code == 204
            assert "Failed to roll back DNS audit outcome" in caplog.text

            # 4. Intent succeeds, Pi-hole fails (502 auth error), AND outcome + rollback BOTH fail -> 502 preserved
            mock_session.reset_mock()
            events.clear()
            app.dependency_overrides[get_dns_provider] = lambda: _SpyDNSProvider(
                events, fail_auth=True
            )
            call_counter["commits"] = 0
            mock_session.commit.side_effect = commit_fail_second
            mock_session.rollback.side_effect = RuntimeError("Outcome rollback also failed")
            with patch(
                "app.api.v1.dns.record_audit_log",
                new=AsyncMock(
                    side_effect=[
                        type("IntentEntry", (), {"id": uuid.uuid4()})(),
                        RuntimeError("Outcome write failed too"),
                    ]
                ),
            ):
                auth_502_res = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": "https://example.org/rollback-fail.txt", "type": "block"},
                )

            assert auth_502_res.status_code == 502
            assert "Simulated bad Pi-hole password" not in auth_502_res.text
    finally:
        app.dependency_overrides.clear()


async def test_filter_list_url_validation_hardening_and_all_crud_routes() -> None:
    """Authoritative HTTPS/SSRF hardening accepts valid public URLs and rejects unsafe inputs."""
    import pytest
    from app.schemas.dns import MAX_FILTER_LIST_URL_LENGTH, validate_list_address

    # 1. Valid public HTTPS subscription URLs & safe normalization
    assert (
        validate_list_address("  HTTPS://Example.ORG/StevenBlack/Hosts.txt?raw=1  ")
        == "https://example.org/StevenBlack/Hosts.txt?raw=1"
    )
    assert (
        validate_list_address("https://1.1.1.1:8443/hosts.txt")
        == "https://1.1.1.1:8443/hosts.txt"
    )
    assert (
        validate_list_address("https://[2606:4700:4700:0000::1111]/hosts.txt")
        == "https://[2606:4700:4700::1111]/hosts.txt"
    )
    assert (
        validate_list_address("https://xn--bcher-kva.example/list.txt")
        == "https://xn--bcher-kva.example/list.txt"
    )

    # 2. Unsafe/malformed URLs rejected by `validate_list_address`
    too_long_url = "https://example.org/" + ("a" * MAX_FILTER_LIST_URL_LENGTH)
    invalid_urls = [
        "",
        "   ",
        "http://example.org/hosts.txt",
        "ftp://example.org/hosts.txt",
        "file:///etc/hosts",
        "javascript:alert(1)",
        "https://example.org/my list.txt",
        "https://example.org/list\n.txt",
        "https://example.org/list\x00.txt",
        "https://example.org/list\x7f.txt",
        too_long_url,
        "https://user:pass@example.org/hosts.txt",
        "https://token@example.org/hosts.txt",
        "https://@example.org/hosts.txt",
        "https:///hosts.txt",
        "https://localhost/hosts.txt",
        "https://localhost./hosts.txt",
        "https://sub.localhost/hosts.txt",
        "https://pihole/hosts.txt",
        "https://router.local/hosts.txt",
        "https://api.internal/hosts.txt",
        "https://nas.lan/hosts.txt",
        "https://device.home.arpa/hosts.txt",
        "https://127.0.0.1/hosts.txt",
        "https://10.0.0.1/hosts.txt",
        "https://172.16.0.10/hosts.txt",
        "https://192.168.1.50/hosts.txt",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/hosts.txt",
        "https://0.0.0.0/hosts.txt",
        "https://224.0.0.1/hosts.txt",
        "https://240.0.0.1/hosts.txt",
        "https://2130706433/hosts.txt",
        "https://0x7f.0.0.1/hosts.txt",
        "https://0177.0.0.1/hosts.txt",
        "https://[::1]/hosts.txt",
        "https://[::]/hosts.txt",
        "https://[fe80::1]/hosts.txt",
        "https://[fe80::1%eth0]/hosts.txt",
        "https://[fc00::1]/hosts.txt",
        "https://[fd12:3456:789a::1]/hosts.txt",
        "https://[ff02::1]/hosts.txt",
        "https://[::ffff:127.0.0.1]/hosts.txt",
        "https://[::ffff:192.168.1.10]/hosts.txt",
        "https://[::ffff:169.254.169.254]/hosts.txt",
        "https://[2002:7f00:0001::1]/hosts.txt",
        "https://example.org:/hosts.txt",
        "https://example.org:0/hosts.txt",
        "https://example.org:65536/hosts.txt",
        "https://example.org:abc/hosts.txt",
        "https://bad_host.example/hosts.txt",
        "https://-bad.example/hosts.txt",
        "https://example.123/hosts.txt",
    ]
    for bad_url in invalid_urls:
        with pytest.raises(ValueError):
            validate_list_address(bad_url)

    # 3. Create (POST) rejects ALL unsafe/HTTP URLs before auditing or calling Pi-hole,
    #    while PATCH/DELETE reject malformed/credential/non-HTTP(S) URLs at schema time.
    events: List[str] = []
    spy_provider = _SpyDNSProvider(events)
    audit_mock = AsyncMock()
    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: spy_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with patch("app.api.v1.dns.record_audit_log", new=audit_mock):
                for bad_url in (
                    "http://example.org/hosts.txt",
                    "https://127.0.0.1/hosts.txt",
                    "https://localhost/hosts.txt",
                    "https://[::1]/hosts.txt",
                    "https://user:pass@example.org/hosts.txt",
                    "https://169.254.169.254/latest/meta-data",
                ):
                    post_res = await client.post(
                        "/api/v1/dns/lists",
                        json={"address": bad_url, "type": "block"},
                    )
                    assert post_res.status_code == 422

                # Malformed/credential/non-HTTP URLs rejected on PATCH & DELETE at schema time
                for syntax_bad in (
                    "ftp://example.org/hosts.txt",
                    "https://user:pass@example.org/hosts.txt",
                    "https://example.org:0/hosts.txt",
                    "https://example.org/bad list.txt",
                ):
                    patch_res = await client.patch(
                        "/api/v1/dns/lists",
                        json={"address": syntax_bad, "type": "block", "enabled": False},
                    )
                    delete_res = await client.request(
                        "DELETE",
                        "/api/v1/dns/lists",
                        json={"address": syntax_bad, "type": "block"},
                    )
                    assert patch_res.status_code == 422
                    assert delete_res.status_code == 422

                assert audit_mock.await_count == 0
                assert spy_provider.mutation_calls == []
    finally:
        app.dependency_overrides.clear()


async def test_legacy_http_filter_list_update_delete_and_existence_checks() -> None:
    """
    Verify operation-specific validation and Pi-hole existence matching for
    legacy HTTP subscriptions vs unsubscribed arbitrary URLs.
    """
    events: List[str] = []
    spy_provider = _SpyDNSProvider(events)
    legacy_addr = "http://Legacy.Example.ORG/Path/Hosts.txt?V=1#Frag"
    spy_provider.filter_lists[f"block:{legacy_addr}"] = PiholeFilterList(
        id=99,
        address=legacy_addr,
        list_type="block",
        comment="Legacy HTTP list",
        groups=[0, 2],
        enabled=True,
    )

    recorded_audits: List[Dict[str, Any]] = []
    mock_session = AsyncMock()

    async def tracked_record_audit_log(**kwargs: Any) -> Any:
        entry_id = uuid.uuid4()
        recorded_audits.append({"id": entry_id, **kwargs})
        events.append(f"audit:{kwargs['details']['phase']}")
        return type("AuditEntry", (), {"id": entry_id})()

    async def tracked_commit() -> None:
        events.append(f"commit:{recorded_audits[-1]['details']['phase']}")

    mock_session.commit.side_effect = tracked_commit

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_dns_provider] = lambda: spy_provider
    app.dependency_overrides[require_admin] = _fake_admin_user
    app.dependency_overrides[get_db_session] = override_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with patch(
                "app.api.v1.dns.record_audit_log",
                side_effect=tracked_record_audit_log,
            ):
                # 1. Creating an HTTP subscription remains rejected (422), zero Pi-hole/audit calls
                create_http = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": "http://example.org/new.txt", "type": "block"},
                )
                assert create_http.status_code == 422
                assert spy_provider.mutation_calls == []
                assert recorded_audits == []

                # 2. Creating a valid public HTTPS subscription succeeds (201)
                create_https = await client.post(
                    "/api/v1/dns/lists",
                    json={"address": "https://example.org/NewList.txt", "type": "block"},
                )
                assert create_https.status_code == 201
                assert create_https.json()["address"] == "https://example.org/NewList.txt"

                # 3. Updating metadata on existing legacy HTTP list via host-normalized lookup succeeds,
                #    preserving Pi-hole's exact identifier, case-sensitive path/query/fragment, and groups
                events.clear()
                recorded_audits.clear()
                spy_provider.mutation_calls.clear()
                patch_legacy = await client.patch(
                    "/api/v1/dns/lists",
                    json={
                        "address": "http://legacy.example.org/Path/Hosts.txt?V=1#Frag",
                        "type": "block",
                        "comment": "Updated legacy note",
                    },
                )
                assert patch_legacy.status_code == 200
                assert patch_legacy.json()["address"] == legacy_addr
                assert patch_legacy.json()["comment"] == "Updated legacy note"
                assert patch_legacy.json()["enabled"] is True
                assert patch_legacy.json()["groups"] == [0, 2]

                # 4. Path, query, and fragment remain case/value-sensitive (wrong casing does not match)
                spy_provider.mutation_calls.clear()
                wrong_path_case = await client.patch(
                    "/api/v1/dns/lists",
                    json={
                        "address": "http://legacy.example.org/path/hosts.txt?V=1#Frag",
                        "type": "block",
                        "enabled": False,
                    },
                )
                wrong_fragment = await client.request(
                    "DELETE",
                    "/api/v1/dns/lists",
                    json={
                        "address": "http://legacy.example.org/Path/Hosts.txt?V=1",
                        "type": "block",
                    },
                )
                assert wrong_path_case.status_code == 422
                assert wrong_fragment.status_code == 422
                assert spy_provider.mutation_calls == []

                # 5. Deleting an arbitrary unsubscribed URL (HTTP or private IP) is rejected (422)
                #    and never calls provider.delete_filter_list
                for unsubscribed_bad in (
                    "http://arbitrary.example.org/not-in-pihole.txt",
                    "https://127.0.0.1/not-in-pihole.txt",
                    "http://192.168.1.50/not-in-pihole.txt",
                ):
                    spy_provider.mutation_calls.clear()
                    bad_del = await client.request(
                        "DELETE",
                        "/api/v1/dns/lists",
                        json={"address": unsubscribed_bad, "type": "block"},
                    )
                    assert bad_del.status_code == 422
                    assert spy_provider.mutation_calls == []

                # 6. Deleting a nonexistent valid public HTTPS subscription returns 404
                #    and never calls provider.delete_filter_list
                spy_provider.mutation_calls.clear()
                missing_https = await client.request(
                    "DELETE",
                    "/api/v1/dns/lists",
                    json={"address": "https://missing.example.org/hosts.txt", "type": "block"},
                )
                assert missing_https.status_code == 404
                assert spy_provider.mutation_calls == []

                # 7. Deleting the existing legacy HTTP subscription succeeds (204)
                #    and commits audit intent strictly before calling Pi-hole delete
                events.clear()
                recorded_audits.clear()
                spy_provider.mutation_calls.clear()
                del_legacy = await client.request(
                    "DELETE",
                    "/api/v1/dns/lists",
                    json={
                        "address": "http://legacy.example.org/Path/Hosts.txt?V=1#Frag",
                        "type": "block",
                    },
                )
                assert del_legacy.status_code == 204
                assert events == [
                    "audit:intent",
                    "commit:intent",
                    "pihole:delete_filter_list",
                    "audit:outcome",
                    "commit:outcome",
                ]
                assert f"block:{legacy_addr}" not in spy_provider.filter_lists
    finally:
        app.dependency_overrides.clear()
