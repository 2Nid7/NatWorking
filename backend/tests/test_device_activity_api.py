"""
Isolated REST API tests for Step 9.5.4:
- `GET /api/v1/devices/{device_id}/queries`
- `GET /api/v1/devices/{device_id}/stats`
- `GET /api/v1/dns/queries?include_attribution=false|true`

Uses FastAPI dependency overrides and mocks so tests run completely isolated
without requiring live Pi-hole or PostgreSQL connections.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
from unittest.mock import AsyncMock, MagicMock, patch
import uuid
import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_admin
from app.api.v1.devices import get_device_activity_service
from app.api.v1.dns import get_dns_activity_service, get_dns_provider
from app.db.session import get_db_session
from app.integrations.pihole.base import DNSQueryPage, DNSQueryRecord
from app.integrations.pihole.exceptions import PiholeConnectionError
from app.main import app
from app.models.enums import AttributionStatus, DeviceStatus, DeviceType
from app.models.user import User
from app.schemas.device_activity import (
    AttributedDeviceSummary,
    AttributedDNSQuery,
    DeviceDNSQueryListResponse,
    DeviceDNSStatsResponse,
)
from app.services.device_activity_service import DeviceActivityService
from app.services.device_exceptions import DeviceNotFoundError, DeviceValidationError
from tests.test_dns_api import FakeDNSProvider


def _make_user(role: str = "admin") -> User:
    """Create an in-memory user object for auth/role dependency testing."""
    return User(
        id=uuid.uuid4(),
        username=f"test_{role}",
        password_hash="hashed",
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


async def _override_mock_db():
    """Provide a lightweight mock async DB session without opening PostgreSQL."""
    yield AsyncMock(spec=AsyncSession)


# ---------------------------------------------------------------------------
# 1. GET /api/v1/devices/{device_id}/queries
# ---------------------------------------------------------------------------


async def test_device_queries_endpoint_requires_auth_and_admin_role() -> None:
    """Unauthenticated requests return 401 and non-admin viewers return 403."""
    app.dependency_overrides[get_db_session] = _override_mock_db
    device_id = uuid.uuid4()
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            unauth = await client.get(f"/api/v1/devices/{device_id}/queries")
            assert unauth.status_code == 401

            app.dependency_overrides[get_current_user] = lambda: _make_user("viewer")
            forbidden = await client.get(f"/api/v1/devices/{device_id}/queries")
            assert forbidden.status_code == 403
    finally:
        app.dependency_overrides.clear()


async def test_device_queries_endpoint_success_filters_pagination_and_truncation() -> None:
    """Verify success response, forwarded filters/pagination, truncation, and zero audit logs."""
    device_id = uuid.uuid4()
    ts = datetime(2026, 11, 30, 9, 30, 0, tzinfo=timezone.utc)
    mock_activity = MagicMock(spec=DeviceActivityService)
    mock_activity.get_device_queries = AsyncMock(
        return_value=DeviceDNSQueryListResponse(
            device_id=device_id,
            device_name="Office Laptop",
            queries=[
                AttributedDNSQuery(
                    query_id=42,
                    timestamp=ts,
                    domain="metrics.example.com",
                    query_type="A",
                    status="GRAVITY",
                    client_ip="192.168.1.42",
                    client_name="office-laptop.lan",
                    reply_type="NULL",
                    attribution_status=AttributionStatus.ATTRIBUTED,
                    attribution_reason="matched_ip_ownership_window",
                    matched_ip="192.168.1.42",
                    device=AttributedDeviceSummary(
                        id=device_id,
                        name="Office Laptop",
                        hostname="office-laptop.lan",
                        device_type=DeviceType.BROWSER_PC,
                        status=DeviceStatus.ACTIVE,
                    ),
                    candidate_device_ids=[],
                )
            ],
            total_records=25,
            limit=10,
            offset=5,
            scanned_ip_windows=2,
            total_ip_windows=3,
            is_truncated=True,
            truncation_reason="IP window scan cap reached (2 of 3 windows scanned).",
        )
    )

    app.dependency_overrides[require_admin] = lambda: _make_user("admin")
    app.dependency_overrides[get_device_activity_service] = lambda: mock_activity

    try:
        with patch("app.api.v1.devices.record_audit_log", new=AsyncMock()) as audit_mock:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                from_iso = "2026-11-29T00:00:00Z"
                until_iso = "2026-11-30T10:00:00Z"
                res = await client.get(
                    f"/api/v1/devices/{device_id}/queries",
                    params={
                        "limit": 10,
                        "offset": 5,
                        "from_ts": from_iso,
                        "until_ts": until_iso,
                        "domain": "metrics.example.com",
                        "status": "GRAVITY",
                    },
                )
            audit_mock.assert_not_awaited()

        assert res.status_code == 200
        body = res.json()
        assert body["device_id"] == str(device_id)
        assert body["total_records"] == 25
        assert body["limit"] == 10
        assert body["offset"] == 5
        assert body["is_truncated"] is True
        assert body["truncation_reason"] == "IP window scan cap reached (2 of 3 windows scanned)."
        assert body["queries"][0]["attribution_status"] == "attributed"
        assert body["queries"][0]["device"]["name"] == "Office Laptop"

        mock_activity.get_device_queries.assert_awaited_once_with(
            device_id=device_id,
            limit=10,
            offset=5,
            from_ts=datetime(2026, 11, 29, 0, 0, tzinfo=timezone.utc),
            until_ts=datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc),
            domain="metrics.example.com",
            status="GRAVITY",
        )
    finally:
        app.dependency_overrides.clear()


async def test_device_queries_endpoint_error_mapping_and_validation() -> None:
    """Verify 404 unknown device, 422 invalid params/date range, 503 Pi-hole down, and sanitized 500."""
    device_id = uuid.uuid4()
    mock_activity = MagicMock(spec=DeviceActivityService)
    app.dependency_overrides[require_admin] = lambda: _make_user("admin")
    app.dependency_overrides[get_device_activity_service] = lambda: mock_activity

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Invalid query parameters caught by FastAPI (422)
            assert (await client.get(f"/api/v1/devices/{device_id}/queries?limit=0")).status_code == 422
            assert (await client.get(f"/api/v1/devices/{device_id}/queries?limit=201")).status_code == 422
            assert (await client.get(f"/api/v1/devices/{device_id}/queries?offset=-1")).status_code == 422

            # Invalid date range / naive date raised by DeviceActivityService -> 422
            mock_activity.get_device_queries = AsyncMock(
                side_effect=DeviceValidationError("from_ts must be timezone-aware")
            )
            bad_dates = await client.get(
                f"/api/v1/devices/{device_id}/queries?from_ts=2026-11-30T10:00:00"
            )
            assert bad_dates.status_code == 422

            # Unknown device -> 404
            mock_activity.get_device_queries = AsyncMock(
                side_effect=DeviceNotFoundError(f"Device '{device_id}' was not found.")
            )
            not_found = await client.get(f"/api/v1/devices/{device_id}/queries")
            assert not_found.status_code == 404

            # Pi-hole unreachable -> 503
            mock_activity.get_device_queries = AsyncMock(
                side_effect=PiholeConnectionError("unreachable")
            )
            pihole_down = await client.get(f"/api/v1/devices/{device_id}/queries")
            assert pihole_down.status_code == 503

            # Unexpected exception -> sanitized 500 (never leaks secret internal detail)
            mock_activity.get_device_queries = AsyncMock(
                side_effect=RuntimeError("sensitive-dsn-password-leak")
            )
            internal_err = await client.get(f"/api/v1/devices/{device_id}/queries")
            assert internal_err.status_code == 500
            assert "sensitive-dsn-password-leak" not in internal_err.text
    finally:
        app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 2. GET /api/v1/devices/{device_id}/stats
# ---------------------------------------------------------------------------


async def test_device_stats_endpoint_auth_defaults_custom_window_and_errors() -> None:
    """Verify stats endpoint covers 401/403, default 24h, custom window, 422, 404, truncation, and 500."""
    device_id = uuid.uuid4()
    now = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    transport = httpx.ASGITransport(app=app)

    try:
        # 401 & 403 checks
        app.dependency_overrides[get_db_session] = _override_mock_db
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get(f"/api/v1/devices/{device_id}/stats")).status_code == 401
            app.dependency_overrides[get_current_user] = lambda: _make_user("viewer")
            assert (await client.get(f"/api/v1/devices/{device_id}/stats")).status_code == 403

        # Admin success & parameter forwarding
        mock_activity = MagicMock(spec=DeviceActivityService)
        mock_activity.get_device_stats = AsyncMock(
            return_value=DeviceDNSStatsResponse(
                device_id=device_id,
                device_name="Smart TV",
                window_hours=24,
                window_start=now - timedelta(hours=24),
                window_end=now,
                total_queries=120,
                blocked_queries=30,
                allowed_queries=85,
                other_queries=5,
                unique_queried_domains=18,
                last_activity_time=now,
                block_percentage=25.0,
                scanned_ip_windows=1,
                total_ip_windows=1,
                max_queries_scanned_limit=5000,
                is_truncated=False,
                truncation_reason=None,
            )
        )
        app.dependency_overrides[require_admin] = lambda: _make_user("admin")
        app.dependency_overrides[get_device_activity_service] = lambda: mock_activity

        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Default 24h window
            default_res = await client.get(f"/api/v1/devices/{device_id}/stats")
            assert default_res.status_code == 200
            assert default_res.json()["total_queries"] == 120
            assert default_res.json()["block_percentage"] == 25.0
            assert default_res.json()["max_queries_scanned_limit"] == 5000
            mock_activity.get_device_stats.assert_awaited_with(
                device_id=device_id, window_hours=24
            )

            # Custom window with truncation preserved
            mock_activity.get_device_stats = AsyncMock(
                return_value=DeviceDNSStatsResponse(
                    device_id=device_id,
                    device_name="Smart TV",
                    window_hours=168,
                    window_start=now - timedelta(hours=168),
                    window_end=now,
                    total_queries=5000,
                    blocked_queries=1000,
                    allowed_queries=3900,
                    other_queries=100,
                    unique_queried_domains=300,
                    last_activity_time=now,
                    block_percentage=20.0,
                    scanned_ip_windows=2,
                    total_ip_windows=2,
                    max_queries_scanned_limit=5000,
                    is_truncated=True,
                    truncation_reason="Maximum total query scan cap (5000) reached.",
                )
            )
            custom_res = await client.get(f"/api/v1/devices/{device_id}/stats?window_hours=168")
            assert custom_res.status_code == 200
            assert custom_res.json()["window_hours"] == 168
            assert custom_res.json()["is_truncated"] is True
            mock_activity.get_device_stats.assert_awaited_with(
                device_id=device_id, window_hours=168
            )

            # Invalid window_hours bounds -> 422
            assert (await client.get(f"/api/v1/devices/{device_id}/stats?window_hours=0")).status_code == 422
            assert (await client.get(f"/api/v1/devices/{device_id}/stats?window_hours=169")).status_code == 422

            # Unknown device -> 404
            mock_activity.get_device_stats = AsyncMock(
                side_effect=DeviceNotFoundError("not found")
            )
            assert (await client.get(f"/api/v1/devices/{device_id}/stats")).status_code == 404

            # Sanitized 500
            mock_activity.get_device_stats = AsyncMock(
                side_effect=RuntimeError("internal-db-token-123")
            )
            err_res = await client.get(f"/api/v1/devices/{device_id}/stats")
            assert err_res.status_code == 500
            assert "internal-db-token-123" not in err_res.text
    finally:
        app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 3. GET /api/v1/dns/queries?include_attribution=false|true
# ---------------------------------------------------------------------------


class _MultiClientFakeDNSProvider(FakeDNSProvider):
    """Test provider yielding attributed, infrastructure, unregistered, and ambiguous queries."""

    def __init__(
        self,
        records: List[DNSQueryRecord],
        cursor: Optional[int] = None,
        earliest_timestamp: Optional[datetime] = None,
    ) -> None:
        super().__init__()
        self._records = records
        self._cursor = cursor
        self._earliest_timestamp = earliest_timestamp
        self.recorded_calls: List[dict] = []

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
        self.recorded_calls.append(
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
        return DNSQueryPage(
            queries=self._records,
            total_records=len(self._records),
            filtered_records=len(self._records),
            cursor=self._cursor,
            earliest_timestamp=self._earliest_timestamp,
        )


async def test_global_dns_queries_optional_attribution_backward_compatible() -> None:
    """
    Verify:
    - Default & include_attribution=false preserve legacy JSON contract without attribution keys.
    - include_attribution=true returns attributed, infrastructure_shared, unregistered,
      and ambiguous classifications while preserving original query fields.
    """
    t_now = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    records = [
        DNSQueryRecord(1, t_now, "app.example", "A", "FORWARDED", "192.168.1.50", "tv.lan", "IP"),
        DNSQueryRecord(2, t_now, "gw.example", "PTR", "CACHE", "172.18.0.1", "gateway", "DOMAIN"),
        DNSQueryRecord(3, t_now, "rogue.example", "A", "GRAVITY", "192.168.1.99", "unknown-iot", "NULL"),
        DNSQueryRecord(4, t_now, "shared.example", "A", "FORWARDED", "192.168.1.75", None, "IP"),
    ]
    fake_provider = _MultiClientFakeDNSProvider(records)

    dev_tv = uuid.uuid4()
    dev_alt1 = uuid.uuid4()
    dev_alt2 = uuid.uuid4()

    mock_activity = MagicMock(spec=DeviceActivityService)
    mock_activity.attribute_queries = AsyncMock(
        return_value=[
            AttributedDNSQuery(
                query_id=1,
                timestamp=t_now,
                domain="app.example",
                query_type="A",
                status="FORWARDED",
                client_ip="192.168.1.50",
                client_name="tv.lan",
                reply_type="IP",
                attribution_status=AttributionStatus.ATTRIBUTED,
                attribution_reason="matched_ip_ownership_window",
                matched_ip="192.168.1.50",
                device=AttributedDeviceSummary(
                    id=dev_tv,
                    name="Living Room TV",
                    hostname="tv.lan",
                    device_type=DeviceType.SMART_TV,
                    status=DeviceStatus.ACTIVE,
                ),
            ),
            AttributedDNSQuery(
                query_id=2,
                timestamp=t_now,
                domain="gw.example",
                query_type="PTR",
                status="CACHE",
                client_ip="172.18.0.1",
                client_name="gateway",
                reply_type="DOMAIN",
                attribution_status=AttributionStatus.INFRASTRUCTURE_SHARED,
                attribution_reason="shared_infrastructure_ip",
                matched_ip="172.18.0.1",
                device=None,
            ),
            AttributedDNSQuery(
                query_id=3,
                timestamp=t_now,
                domain="rogue.example",
                query_type="A",
                status="GRAVITY",
                client_ip="192.168.1.99",
                client_name="unknown-iot",
                reply_type="NULL",
                attribution_status=AttributionStatus.UNREGISTERED,
                attribution_reason="unregistered_ip",
                matched_ip=None,
                device=None,
            ),
            AttributedDNSQuery(
                query_id=4,
                timestamp=t_now,
                domain="shared.example",
                query_type="A",
                status="FORWARDED",
                client_ip="192.168.1.75",
                client_name=None,
                reply_type="IP",
                attribution_status=AttributionStatus.AMBIGUOUS,
                attribution_reason="overlapping_ip_ownership_windows",
                matched_ip="192.168.1.75",
                device=None,
                candidate_device_ids=[dev_alt1, dev_alt2],
            ),
        ]
    )

    app.dependency_overrides[require_admin] = lambda: _make_user("admin")
    app.dependency_overrides[get_dns_provider] = lambda: fake_provider
    app.dependency_overrides[get_dns_activity_service] = lambda: mock_activity

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Default: no attribution enrichment
            default_res = await client.get("/api/v1/dns/queries?limit=10&offset=0")
            assert default_res.status_code == 200
            default_body = default_res.json()
            assert default_body["cursor"] is None
            assert default_body["earliest_timestamp"] is None
            assert "attribution_status" not in default_body["queries"][0]
            assert set(default_body["queries"][0].keys()) == {
                "query_id",
                "timestamp",
                "domain",
                "query_type",
                "status",
                "client_ip",
                "client_name",
                "reply_type",
            }
            mock_activity.attribute_queries.assert_not_awaited()

            # Explicit false: exact same legacy contract
            explicit_false = await client.get("/api/v1/dns/queries?include_attribution=false")
            assert explicit_false.status_code == 200
            assert "attribution_status" not in explicit_false.json()["queries"][0]
            mock_activity.attribute_queries.assert_not_awaited()

            # True: enriched attribution with nullable devices and preserved original fields
            enriched_res = await client.get("/api/v1/dns/queries?include_attribution=true")
            assert enriched_res.status_code == 200
            enriched_body = enriched_res.json()
            assert enriched_body["cursor"] is None
            assert enriched_body["earliest_timestamp"] is None
            mock_activity.attribute_queries.assert_awaited_once()

            items = enriched_body["queries"]
            assert len(items) == 4

            # Row 0: attributed
            assert items[0]["domain"] == "app.example"
            assert items[0]["client_ip"] == "192.168.1.50"
            assert items[0]["attribution_status"] == "attributed"
            assert items[0]["device"]["id"] == str(dev_tv)

            # Row 1: shared infrastructure -> device=None
            assert items[1]["attribution_status"] == "infrastructure_shared"
            assert items[1]["device"] is None
            assert items[1]["client_name"] == "gateway"

            # Row 2: unregistered -> device=None, original query fields intact
            assert items[2]["attribution_status"] == "unregistered"
            assert items[2]["device"] is None
            assert items[2]["client_ip"] == "192.168.1.99"
            assert items[2]["status"] == "GRAVITY"

            # Row 3: ambiguous -> device=None, candidate_device_ids present
            assert items[3]["attribution_status"] == "ambiguous"
            assert items[3]["device"] is None
            assert items[3]["candidate_device_ids"] == [str(dev_alt1), str(dev_alt2)]

            # Sanitized 500 when attribute_queries raises unexpected exception
            mock_activity.attribute_queries = AsyncMock(
                side_effect=RuntimeError("db-secret-connection-failed")
            )
            err_res = await client.get("/api/v1/dns/queries?include_attribution=true")
            assert err_res.status_code == 500
            assert "db-secret-connection-failed" not in err_res.text
    finally:
        app.dependency_overrides.clear()


async def test_global_dns_queries_attribution_preserves_cursor_metadata_and_filters() -> None:
    """`include_attribution=true` preserves filters, `cursor`, and `earliest_timestamp`."""
    t_now = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    t_earliest = datetime(2026, 11, 29, 4, 0, tzinfo=timezone.utc)
    records = [
        DNSQueryRecord(10, t_now, "app.example", "A", "FORWARDED", "192.168.1.50", "tv.lan", "IP"),
    ]
    fake_provider = _MultiClientFakeDNSProvider(
        records=records,
        cursor=88,
        earliest_timestamp=t_earliest,
    )
    dev_tv = uuid.uuid4()
    mock_activity = MagicMock(spec=DeviceActivityService)
    mock_activity.attribute_queries = AsyncMock(
        return_value=[
            AttributedDNSQuery(
                query_id=10,
                timestamp=t_now,
                domain="app.example",
                query_type="A",
                status="FORWARDED",
                client_ip="192.168.1.50",
                client_name="tv.lan",
                reply_type="IP",
                attribution_status=AttributionStatus.ATTRIBUTED,
                attribution_reason="matched_ip_ownership_window",
                matched_ip="192.168.1.50",
                device=AttributedDeviceSummary(
                    id=dev_tv,
                    name="Living Room TV",
                    hostname="tv.lan",
                    device_type=DeviceType.SMART_TV,
                    status=DeviceStatus.ACTIVE,
                ),
            )
        ]
    )

    app.dependency_overrides[require_admin] = lambda: _make_user("admin")
    app.dependency_overrides[get_dns_provider] = lambda: fake_provider
    app.dependency_overrides[get_dns_activity_service] = lambda: mock_activity

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get(
                "/api/v1/dns/queries",
                params={
                    "include_attribution": "true",
                    "client_ip": " 192.168.1.50 ",
                    "from_ts": "2026-11-30T09:00:00Z",
                    "until_ts": "2026-11-30T11:00:00Z",
                    "cursor": 80,
                },
            )
            assert res.status_code == 200
            body = res.json()
            assert body["cursor"] == 88
            assert body["earliest_timestamp"] == "2026-11-29T04:00:00Z"
            assert body["total_records"] == 1
            assert body["filtered_records"] == 1
            assert body["queries"][0]["attribution_status"] == "attributed"
            assert body["queries"][0]["device"]["id"] == str(dev_tv)

            assert fake_provider.recorded_calls[-1]["client_ip"] == "192.168.1.50"
            assert fake_provider.recorded_calls[-1]["cursor"] == 80
            assert fake_provider.recorded_calls[-1]["from_ts"] == datetime(
                2026, 11, 30, 9, 0, tzinfo=timezone.utc
            )
            assert fake_provider.recorded_calls[-1]["until_ts"] == datetime(
                2026, 11, 30, 11, 0, tzinfo=timezone.utc
            )
    finally:
        app.dependency_overrides.clear()
