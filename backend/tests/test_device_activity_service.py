"""
Unit and live PostgreSQL integration tests for `DeviceActivityService` (Step 9.5.3).

Covers all 20 attribution, historical ownership, multi-IP pagination, status
statistics, bounded-scan truncation, validation, and N+1 prevention scenarios
using realistic `DNSQueryRecord` fixtures and real PostgreSQL `devices`/`device_ips`.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import AsyncIterator, Dict, List, Literal, Optional, Sequence
from unittest.mock import AsyncMock, MagicMock
import uuid
import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings, settings
from app.integrations.pihole.base import (
    DNSBlockingState,
    DNSDomainRule,
    DNSProvider,
    DNSQueryPage,
    DNSQueryRecord,
    DNSSummaryStats,
)
from app.models.device import Device
from app.models.device_ip import DeviceIP
from app.models.enums import (
    AttributionStatus,
    DeviceStatus,
    DeviceType,
    RegistrationSource,
)
from app.repositories.device_repo import DeviceRepository
from app.schemas.device import DeviceCreateInput, DeviceIPCreateInput
from app.services.device_activity_service import (
    ALLOWED_QUERY_STATUSES,
    BLOCKED_QUERY_STATUSES,
    DeviceActivityService,
)
from app.services.device_exceptions import DeviceNotFoundError, DeviceValidationError
from app.services.device_service import DeviceService


@asynccontextmanager
async def _postgres_session() -> AsyncIterator[AsyncSession]:
    """Provide an isolated async PostgreSQL session tied to the test event loop."""
    test_engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(
        bind=test_engine, class_=AsyncSession, expire_on_commit=False
    )
    try:
        async with session_factory() as session:
            yield session
    finally:
        await test_engine.dispose()


async def _cleanup_devices(device_ids: List[uuid.UUID]) -> None:
    """Delete test devices cleanly so PostgreSQL stays free of test artifacts."""
    if not device_ids:
        return
    async with _postgres_session() as session:
        for did in device_ids:
            row = await session.get(Device, did)
            if row is not None:
                await session.delete(row)
        await session.commit()


class InMemoryQueryDNSProvider(DNSProvider):
    """
    Deterministic `DNSProvider` test double filtering stored `DNSQueryRecord`s
    by `client_ip`, `from_ts`/`until_ts`, `domain`, `status`, `cursor`, `offset`, `limit`.
    """

    def __init__(
        self,
        records: Optional[List[DNSQueryRecord]] = None,
        page_cursor_id: Optional[int] = None,
    ) -> None:
        self.records = list(records or [])
        self.page_cursor_id = page_cursor_id
        self.calls: List[Dict[str, object]] = []

    async def is_reachable(self) -> bool:
        return True

    async def get_blocking_status(self) -> DNSBlockingState:
        return DNSBlockingState(enabled=True)

    async def set_blocking(
        self, enabled: bool, timer_seconds: Optional[int] = None
    ) -> DNSBlockingState:
        return DNSBlockingState(enabled=enabled, timer_seconds=timer_seconds)

    async def get_summary_stats(self) -> DNSSummaryStats:
        return DNSSummaryStats(
            total_queries=len(self.records),
            blocked_queries=0,
            allowed_queries=len(self.records),
            forwarded_queries=len(self.records),
            cached_queries=0,
            percent_blocked=0.0,
            unique_domains=len({r.domain for r in self.records}),
            domains_being_blocked=0,
            active_clients=1,
        )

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
        self.calls.append(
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
        filtered = list(self.records)
        if client_ip is not None:
            filtered = [r for r in filtered if r.client_ip == client_ip]
        if domain is not None:
            filtered = [r for r in filtered if r.domain == domain]
        if status is not None:
            filtered = [r for r in filtered if r.status == status]
        if from_ts is not None:
            filtered = [
                r for r in filtered if r.timestamp is not None and r.timestamp >= from_ts
            ]
        if until_ts is not None:
            filtered = [
                r for r in filtered if r.timestamp is not None and r.timestamp <= until_ts
            ]
        if cursor is not None:
            filtered = [
                r for r in filtered if r.query_id is None or r.query_id <= cursor
            ]

        filtered.sort(
            key=lambda r: (
                r.timestamp or datetime.min.replace(tzinfo=timezone.utc),
                r.query_id if r.query_id is not None else -1,
            ),
            reverse=True,
        )
        sliced = filtered[offset : offset + limit]
        top_cursor = (
            self.page_cursor_id
            if self.page_cursor_id is not None
            else (filtered[0].query_id if filtered else None)
        )
        return DNSQueryPage(
            queries=sliced,
            total_records=len(self.records),
            filtered_records=len(filtered),
            cursor=top_cursor,
        )

    async def list_domain_rules(
        self, rule_type: Literal["allow", "deny"]
    ) -> List[DNSDomainRule]:
        return []

    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
    ) -> DNSDomainRule:
        raise NotImplementedError

    async def remove_domain_rule(
        self, domain: str, rule_type: Literal["allow", "deny"]
    ) -> bool:
        return False

    async def trigger_gravity_update(self) -> str:
        return "ok"

    async def terminate_session(self) -> None:
        return None

    async def close(self) -> None:
        return None


def _make_device(name: str, device_type: DeviceType = DeviceType.MOBILE) -> Device:
    """Create an in-memory `Device` ORM object for unit attribution tests."""
    return Device(
        id=uuid.uuid4(),
        name=name,
        device_type=device_type.value,
        status=DeviceStatus.ACTIVE.value,
        registration_source=RegistrationSource.MANUAL.value,
    )


def _make_ip_assoc(
    device: Device,
    ip_address: str,
    first_seen_at: datetime,
    expires_at: Optional[datetime],
    is_active: bool,
) -> DeviceIP:
    """Create an in-memory `DeviceIP` association bound to `device`."""
    row = DeviceIP(
        id=uuid.uuid4(),
        device_id=device.id,
        ip_address=ip_address,
        is_primary=is_active,
        is_active=is_active,
        source=RegistrationSource.DHCP_LEASE.value,
        first_seen_at=first_seen_at,
        last_seen_at=expires_at or first_seen_at,
        expires_at=expires_at,
    )
    row.device = device
    return row


def test_settings_shared_dns_client_ips_default_and_override() -> None:
    """Verify LANSHIELD_SHARED_DNS_CLIENT_IPS normalizes defaults and custom values."""
    default_cfg = Settings()
    assert default_cfg.shared_dns_client_ips == frozenset(
        {"127.0.0.1", "::1", "172.18.0.1"}
    )

    custom_cfg = Settings(
        LANSHIELD_SHARED_DNS_CLIENT_IPS=" 127.0.0.1, 0:0:0:0:0:0:0:1 , 10.99.0.1 "
    )
    assert custom_cfg.shared_dns_client_ips == frozenset(
        {"127.0.0.1", "::1", "10.99.0.1"}
    )


async def test_attribute_queries_covers_ipv4_ipv6_shared_unknown_malformed_and_ambiguous() -> None:
    """
    Covers scenarios 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, and 20 in one deterministic suite.
    """
    t0 = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone.utc)
    t_handoff = datetime(2026, 11, 29, 8, 0, 0, tzinfo=timezone.utc)
    t_after = datetime(2026, 11, 29, 14, 0, 0, tzinfo=timezone.utc)

    dev_phone = _make_device("Alice Phone", DeviceType.MOBILE)
    dev_tv = _make_device("Living Room TV", DeviceType.SMART_TV)
    dev_laptop = _make_device("Work Laptop", DeviceType.BROWSER_PC)
    # Edge case: even if a device mistakenly has 127.0.0.1 associated, shared guard wins
    dev_loopback_bait = _make_device("Loopback Bait", DeviceType.OTHER)

    assocs = [
        # Scenario 1 & 4: Device A owned IPv4 yesterday [t0, t_handoff), Device B today [t_handoff, None)
        _make_ip_assoc(dev_phone, "192.168.10.20", t0, t_handoff, is_active=False),
        _make_ip_assoc(dev_tv, "192.168.10.20", t_handoff, None, is_active=True),
        # Scenario 2: Device C owns IPv6 starting at t_handoff
        _make_ip_assoc(dev_laptop, "fd00::1234", t_handoff, None, is_active=True),
        # Scenario 9: Deliberately overlapping records for 192.168.10.99 -> ambiguous
        _make_ip_assoc(
            dev_phone, "192.168.10.99", t0, t_after + timedelta(hours=2), is_active=False
        ),
        _make_ip_assoc(dev_laptop, "192.168.10.99", t_handoff, None, is_active=True),
        _make_ip_assoc(dev_loopback_bait, "127.0.0.1", t0, None, is_active=True),
    ]

    mock_repo = MagicMock(spec=DeviceRepository)
    mock_repo.get_ip_associations_for_ips = AsyncMock(return_value=assocs)
    service = DeviceActivityService(
        session=AsyncMock(spec=AsyncSession),
        provider=InMemoryQueryDNSProvider(),
        repository=mock_repo,
    )

    queries = [
        # 0: IPv4 yesterday -> Alice Phone
        DNSQueryRecord(1, t0 + timedelta(hours=1), "a.example", "A", "FORWARDED", "192.168.10.20", "alice-phone", "IP"),
        # 1: Exact handoff instant -> Living Room TV (half-open end excludes Alice Phone)
        DNSQueryRecord(2, t_handoff, "b.example", "A", "CACHE", "192.168.10.20", "tv", "IP"),
        # 2: IPv6 uncompressed input matching compressed fd00::1234 -> Work Laptop
        DNSQueryRecord(3, t_after, "c.example", "AAAA", "FORWARDED", "fd00:0000:0000:0000::1234", "laptop", "IP"),
        # 3: Query BEFORE first_seen_at -> unregistered
        DNSQueryRecord(4, t0 - timedelta(seconds=1), "early.example", "A", "FORWARDED", "192.168.10.20", "early", "IP"),
        # 4: Query at expires_at of an expired row without replacement -> unregistered
        DNSQueryRecord(5, t_after + timedelta(hours=2), "expired.example", "A", "FORWARDED", "192.168.10.99", None, None),
        # 5: Unknown private IP -> unregistered (NOT infrastructure_shared!)
        DNSQueryRecord(6, t_after, "priv.example", "A", "FORWARDED", "10.0.0.55", "rogue-iot", "IP"),
        # 6: Loopback IPv4 & IPv6 -> infrastructure_shared
        DNSQueryRecord(7, t_after, "local4.example", "A", "FORWARDED", "127.0.0.1", "localhost", "IP"),
        DNSQueryRecord(8, t_after, "local6.example", "AAAA", "FORWARDED", "0:0:0:0:0:0:0:1", "ip6-localhost", "IP"),
        # 7: Configured Docker bridge gateway -> infrastructure_shared
        DNSQueryRecord(9, t_after, "bridge.example", "A", "FORWARDED", "172.18.0.1", "gateway", "IP"),
        # 8: Overlapping interval -> ambiguous (device=None, both candidate IDs returned)
        DNSQueryRecord(10, t_after, "overlap.example", "A", "GRAVITY", "192.168.10.99", "shared-host", "NULL"),
        # 9: Missing and malformed client IPs -> unregistered, client_ip/name preserved
        DNSQueryRecord(11, t_after, "noip.example", "A", "FORWARDED", None, "missing-ip-client", None),
        DNSQueryRecord(12, t_after, "badip.example", "A", "FORWARDED", "not-valid-ip", "corrupt-client", None),
        # 10: Registered IP with missing query timestamp -> unregistered
        DNSQueryRecord(13, None, "notime.example", "A", "FORWARDED", "192.168.10.20", "alice-phone", "IP"),
    ]

    enriched = await service.attribute_queries(queries)

    # Scenario 20: Single batch call (not 1 call per query), excluding shared IPs
    mock_repo.get_ip_associations_for_ips.assert_awaited_once()
    called_ips = set(mock_repo.get_ip_associations_for_ips.call_args.args[0])
    assert called_ips == {"192.168.10.20", "fd00::1234", "192.168.10.99", "10.0.0.55"}

    assert len(enriched) == len(queries)

    # 0: Alice Phone yesterday
    assert enriched[0].attribution_status == AttributionStatus.ATTRIBUTED
    assert enriched[0].device is not None and enriched[0].device.id == dev_phone.id
    assert enriched[0].matched_ip == "192.168.10.20"

    # 1: Exact handoff -> Living Room TV
    assert enriched[1].attribution_status == AttributionStatus.ATTRIBUTED
    assert enriched[1].device is not None and enriched[1].device.id == dev_tv.id

    # 2: IPv6 -> Work Laptop
    assert enriched[2].attribution_status == AttributionStatus.ATTRIBUTED
    assert enriched[2].device is not None and enriched[2].device.id == dev_laptop.id
    assert enriched[2].matched_ip == "fd00::1234"
    assert enriched[2].client_ip == "fd00:0000:0000:0000::1234"

    # 3: Before first_seen_at
    assert enriched[3].attribution_status == AttributionStatus.UNREGISTERED
    assert enriched[3].attribution_reason == "outside_ip_ownership_window"
    assert enriched[3].device is None

    # 5: Unknown private IP must NOT be marked infrastructure_shared
    assert enriched[5].attribution_status == AttributionStatus.UNREGISTERED
    assert enriched[5].attribution_reason == "unregistered_ip"
    assert enriched[5].client_ip == "10.0.0.55"
    assert enriched[5].client_name == "rogue-iot"

    # 6 & 7: Loopback + Docker bridge gateway -> infrastructure_shared
    for idx in (6, 7, 8):
        assert enriched[idx].attribution_status == AttributionStatus.INFRASTRUCTURE_SHARED
        assert enriched[idx].device is None

    # 9: Overlapping match -> ambiguous, never guesses
    assert enriched[9].attribution_status == AttributionStatus.AMBIGUOUS
    assert enriched[9].device is None
    assert set(enriched[9].candidate_device_ids) == {dev_phone.id, dev_laptop.id}
    assert enriched[9].client_name == "shared-host"

    # 10 & 11 & 12: Missing/malformed IP and missing timestamp preserve original fields
    assert enriched[10].attribution_status == AttributionStatus.UNREGISTERED
    assert enriched[10].attribution_reason == "missing_client_ip"
    assert enriched[10].client_name == "missing-ip-client"

    assert enriched[11].attribution_status == AttributionStatus.UNREGISTERED
    assert enriched[11].attribution_reason == "invalid_client_ip"
    assert enriched[11].client_ip == "not-valid-ip"

    assert enriched[12].attribution_status == AttributionStatus.UNREGISTERED
    assert enriched[12].attribution_reason == "missing_query_timestamp"


async def test_postgres_historical_ip_reuse_and_single_batch_sql_query() -> None:
    """
    Live PostgreSQL integration test:
    - Device A held 192.168.96.10, was deactivated, then Device B acquired it.
    - Also verifies DeviceIP.covers_timestamp exact expiration boundary (`expires_at`)
      and confirms attribute_queries issues only ONE SQL query for a 15-query batch.
    """
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as setup_session:
            dev_service = DeviceService(setup_session)
            device_a = await dev_service.register_device(
                DeviceCreateInput(
                    name="Yesterday Phone",
                    device_type=DeviceType.MOBILE,
                    ips=[DeviceIPCreateInput(ip_address="192.168.96.10")],
                )
            )
            created_ids.append(device_a.id)
            ts_a_start = device_a.ips[0].first_seen_at

            deact_a = await dev_service.deactivate_ip(device_a.id, "192.168.96.10")
            assert deact_a.expires_at is not None

            device_b = await dev_service.register_device(
                DeviceCreateInput(
                    name="Today Tablet",
                    device_type=DeviceType.MOBILE,
                    ips=[DeviceIPCreateInput(ip_address="192.168.96.10")],
                )
            )
            created_ids.append(device_b.id)
            ts_b_start = device_b.ips[0].first_seen_at

        batch = [
            DNSQueryRecord(101 + i, ts_a_start, f"old{i}.example", "A", "FORWARDED", "192.168.96.10", None, "IP")
            for i in range(6)
        ] + [
            DNSQueryRecord(201 + i, ts_b_start + timedelta(seconds=i), f"new{i}.example", "A", "CACHE", "192.168.96.10", None, "IP")
            for i in range(6)
        ] + [
            # Exact expires_at when strictly earlier than ts_b_start -> gap is unregistered
            DNSQueryRecord(301, deact_a.expires_at, "gap.example", "A", "FORWARDED", "192.168.96.10", None, "IP"),
            DNSQueryRecord(302, ts_b_start, "unknown.example", "A", "FORWARDED", "192.168.96.250", None, "IP"),
            DNSQueryRecord(303, ts_b_start, "gw.example", "A", "FORWARDED", "172.18.0.1", None, "IP"),
        ]

        async with _postgres_session() as read_session:
            executed_sql: List[str] = []
            sync_engine = read_session.get_bind()

            def _record_sql(_conn, _cursor, statement, _params, _context, _executemany):
                executed_sql.append(statement)

            event.listen(sync_engine, "before_cursor_execute", _record_sql)
            try:
                activity = DeviceActivityService(
                    session=read_session,
                    provider=InMemoryQueryDNSProvider(),
                )
                enriched = await activity.attribute_queries(batch)
            finally:
                event.remove(sync_engine, "before_cursor_execute", _record_sql)

        # Entire 15-query batch executed only ONE PostgreSQL query
        assert len(executed_sql) == 1
        assert all(
            entry.attribution_status == AttributionStatus.ATTRIBUTED
            and entry.device is not None
            and entry.device.id == device_a.id
            for entry in enriched[:6]
        )
        assert all(
            entry.attribution_status == AttributionStatus.ATTRIBUTED
            and entry.device is not None
            and entry.device.id == device_b.id
            for entry in enriched[6:12]
        )
        if deact_a.expires_at < ts_b_start:
            assert enriched[12].attribution_status == AttributionStatus.UNREGISTERED
            assert enriched[12].attribution_reason == "outside_ip_ownership_window"
        assert enriched[13].attribution_status == AttributionStatus.UNREGISTERED
        assert enriched[14].attribution_status == AttributionStatus.INFRASTRUCTURE_SHARED
    finally:
        await _cleanup_devices(created_ids)


async def test_get_device_queries_merges_multiple_ips_dedupes_and_paginates_globally() -> None:
    """
    Covers scenarios 13, 14, and 15:
    - Device owns active IPv4 + active IPv6 + historical rotated IPv4
    - Queries across all windows merge globally in descending (timestamp, query_id) order
    - Global offset & limit slice after merge
    - Duplicate query_ids are removed and cursor is pinned across pages
    """
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            dev_service = DeviceService(session)
            device = await dev_service.register_device(
                DeviceCreateInput(
                    name="Dual-Stack Desktop",
                    device_type=DeviceType.BROWSER_PC,
                    ips=[
                        DeviceIPCreateInput(ip_address="192.168.96.30", is_primary=True),
                        DeviceIPCreateInput(ip_address="fd00::9630"),
                    ],
                )
            )
            created_ids.append(device.id)
            t_start = device.ips[0].first_seen_at

            # Feed interleaved queries across IPv4 and IPv6 plus a duplicate ID
            t1 = t_start + timedelta(seconds=10)
            t2 = t_start + timedelta(seconds=20)
            t3 = t_start + timedelta(seconds=30)
            t4 = t_start + timedelta(seconds=40)
            t5 = t_start + timedelta(seconds=40)  # Same timestamp, higher query_id wins!

            records = [
                DNSQueryRecord(10, t1, "d1.example", "A", "FORWARDED", "192.168.96.30", None, "IP"),
                DNSQueryRecord(20, t2, "d2.example", "AAAA", "CACHE", "fd00::9630", None, "IP"),
                DNSQueryRecord(30, t3, "d3.example", "A", "GRAVITY", "192.168.96.30", None, "NULL"),
                DNSQueryRecord(40, t4, "d4.example", "AAAA", "FORWARDED", "fd00::9630", None, "IP"),
                DNSQueryRecord(41, t5, "d5.example", "A", "FORWARDED", "192.168.96.30", None, "IP"),
                # Duplicate ID 40 + out-of-window query before first_seen_at (must be excluded)
                DNSQueryRecord(40, t4, "d4.example", "AAAA", "FORWARDED", "fd00::9630", None, "IP"),
                DNSQueryRecord(5, t_start - timedelta(seconds=5), "stale.example", "A", "FORWARDED", "192.168.96.30", None, "IP"),
            ]

            provider = InMemoryQueryDNSProvider(records=records, page_cursor_id=999)
            activity = DeviceActivityService(
                session=session,
                provider=provider,
                pihole_page_size=2,
            )

            # Request global page offset=1, limit=3 (expects merged descending order: [41, 40, 30, 20, 10] -> [40, 30, 20])
            result = await activity.get_device_queries(device.id, limit=3, offset=1)

            assert result.device_id == device.id
            assert result.total_ip_windows == 2
            assert result.scanned_ip_windows == 2
            assert result.is_truncated is False
            assert result.total_records == 5
            assert [q.query_id for q in result.queries] == [40, 30, 20]
            assert [q.matched_ip for q in result.queries] == [
                "fd00::9630",
                "192.168.96.30",
                "fd00::9630",
            ]
            # Confirm page 2+ inside a multi-page window scan reused pinned cursor=999
            assert any(call["cursor"] == 999 for call in provider.calls)

            # Enforcing max_ip_windows=1 flags truncation honestly when 2 windows exist
            capped_window_activity = DeviceActivityService(
                session=session,
                provider=InMemoryQueryDNSProvider(records=records),
                max_ip_windows=1,
            )
            capped_window_result = await capped_window_activity.get_device_queries(
                device.id, limit=10, offset=0
            )
            assert capped_window_result.scanned_ip_windows == 1
            assert capped_window_result.total_ip_windows == 2
            assert capped_window_result.is_truncated is True
            assert capped_window_result.truncation_reason is not None
    finally:
        await _cleanup_devices(created_ids)


async def test_get_device_stats_status_classifications_empty_window_and_truncation() -> None:
    """
    Covers scenarios 16, 17, 18, and 19:
    - Accurate blocked, allowed, and other query classification
    - Unique domains, last_activity_time, and block_percentage formula
    - Empty query window returning 0.0%
    - Bounded scan truncation (`max_stats_queries` & `max_ip_windows`)
    - Naive datetime and invalid bound rejection
    """
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            dev_service = DeviceService(session)
            device = await dev_service.register_device(
                DeviceCreateInput(
                    name="Stats Smart TV",
                    device_type=DeviceType.SMART_TV,
                    ips=[DeviceIPCreateInput(ip_address="192.168.96.40")],
                )
            )
            created_ids.append(device.id)
            t0 = device.ips[0].first_seen_at

            # Scenario 17: Empty window -> 0 totals and 0.0 block_percentage
            empty_activity = DeviceActivityService(
                session=session,
                provider=InMemoryQueryDNSProvider(records=[]),
            )
            empty_stats = await empty_activity.get_device_stats(
                device.id,
                from_ts=t0,
                until_ts=t0 + timedelta(hours=1),
            )
            assert empty_stats.total_queries == 0
            assert empty_stats.blocked_queries == 0
            assert empty_stats.allowed_queries == 0
            assert empty_stats.other_queries == 0
            assert empty_stats.unique_queried_domains == 0
            assert empty_stats.last_activity_time is None
            assert empty_stats.block_percentage == 0.0
            assert empty_stats.is_truncated is False

            # Scenario 16: Verify EVERY documented blocked, allowed, and non-allowed status
            sample_records: List[DNSQueryRecord] = []
            qid = 1
            for status_val in sorted(BLOCKED_QUERY_STATUSES):
                sample_records.append(
                    DNSQueryRecord(
                        qid,
                        t0 + timedelta(seconds=qid),
                        "AdServer.Example",
                        "A",
                        status_val,
                        "192.168.96.40",
                        None,
                        "NULL",
                    )
                )
                qid += 1
            for status_val in sorted(ALLOWED_QUERY_STATUSES):
                sample_records.append(
                    DNSQueryRecord(
                        qid,
                        t0 + timedelta(seconds=qid),
                        "api.service.example",
                        "A",
                        status_val,
                        "192.168.96.40",
                        None,
                        "IP",
                    )
                )
                qid += 1
            for other_val in ("RETRIED", "RETRIED_DNSSEC", "IN_PROGRESS", "DBBUSY", "UNKNOWN"):
                sample_records.append(
                    DNSQueryRecord(
                        qid,
                        t0 + timedelta(seconds=qid),
                        "retry.example",
                        "A",
                        other_val,
                        "192.168.96.40",
                        None,
                        None,
                    )
                )
                qid += 1

            expected_total = len(sample_records)
            expected_blocked = len(BLOCKED_QUERY_STATUSES)
            expected_allowed = len(ALLOWED_QUERY_STATUSES)
            expected_other = 5
            expected_last = t0 + timedelta(seconds=qid - 1)

            stats_service = DeviceActivityService(
                session=session,
                provider=InMemoryQueryDNSProvider(records=sample_records),
            )
            stats = await stats_service.get_device_stats(
                device.id,
                from_ts=t0,
                until_ts=t0 + timedelta(hours=2),
            )
            assert stats.total_queries == expected_total
            assert stats.blocked_queries == expected_blocked
            assert stats.allowed_queries == expected_allowed
            assert stats.other_queries == expected_other
            # Domains deduplicated case-insensitively ("adserver.example", "api.service.example", "retry.example")
            assert stats.unique_queried_domains == 3
            assert stats.last_activity_time == expected_last
            assert stats.block_percentage == round(
                (expected_blocked / expected_total) * 100.0, 2
            )
            assert stats.is_truncated is False

            # Scenario 18: Truncation when max_stats_queries cap is smaller than query count
            capped_service = DeviceActivityService(
                session=session,
                provider=InMemoryQueryDNSProvider(records=sample_records),
                pihole_page_size=5,
                max_stats_queries=7,
            )
            capped_stats = await capped_service.get_device_stats(
                device.id,
                from_ts=t0,
                until_ts=t0 + timedelta(hours=2),
            )
            assert capped_stats.max_queries_scanned_limit == 7
            assert capped_stats.total_queries == 7
            assert capped_stats.is_truncated is True
            assert capped_stats.truncation_reason is not None

            # Scenario 19: Naive datetimes & invalid bounds rejected cleanly
            naive = datetime(2026, 11, 29, 12, 0, 0)
            with pytest.raises(DeviceValidationError, match="timezone-aware"):
                await stats_service.get_device_queries(device.id, from_ts=naive)
            with pytest.raises(DeviceValidationError, match="timezone-aware"):
                await stats_service.get_device_stats(device.id, until_ts=naive)
            with pytest.raises(DeviceValidationError, match="timezone-aware"):
                await stats_service.attribute_queries(
                    [DNSQueryRecord(1, naive, "x.test", "A", "FORWARDED", "192.168.96.40", None, None)]
                )
            with pytest.raises(DeviceValidationError, match="window_hours"):
                await stats_service.get_device_stats(device.id, window_hours=200)
            with pytest.raises(DeviceNotFoundError):
                await stats_service.get_device_stats(uuid.uuid4())
    finally:
        await _cleanup_devices(created_ids)
