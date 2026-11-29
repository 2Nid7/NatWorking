"""
Integration and boundary tests for Step 9.5.2:
- Manual IP deactivation expiry clamping (NULL, future, and past `expires_at`)
- Historical `DeviceIP` retention and conflict-free IP reassignment
- Batch lookup (`DeviceRepository.get_ip_associations_for_ips`) for IPv4 & IPv6
- Single-query / N+1 prevention and eager `Device` metadata loading
- Half-open `[first_seen_at, expires_at)` ownership window boundary semantics
"""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import AsyncIterator, List
import uuid
import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.models.device import Device
from app.models.device_ip import DeviceIP
from app.models.enums import DeviceType, RegistrationSource
from app.repositories.device_repo import DeviceRepository
from app.schemas.device import DeviceCreateInput, DeviceIPCreateInput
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


async def test_deactivation_sets_null_clamps_future_and_preserves_past_expiry() -> None:
    """
    Verify deactivate_device_ip handles NULL, future, and past `expires_at` values
    while retaining historical DeviceIP rows in PostgreSQL.
    """
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            service = DeviceService(session)
            repo = DeviceRepository(session)
            device = await service.register_device(
                DeviceCreateInput(name="Expiry Clamp Device", device_type=DeviceType.MOBILE)
            )
            created_ids.append(device.id)

            now = datetime.now(timezone.utc)
            future_expiry = now + timedelta(hours=3)
            past_expiry = now - timedelta(hours=3)

            # 1. NULL expires_at -> stamped with current UTC time upon deactivation
            ip_null = await service.associate_ip(
                device.id,
                DeviceIPCreateInput(ip_address="192.168.95.11", expires_at=None),
            )
            before_null_deact = datetime.now(timezone.utc)
            deact_null = await service.deactivate_ip(device.id, ip_null.ip_address)
            after_null_deact = datetime.now(timezone.utc)

            assert deact_null.is_active is False
            assert deact_null.is_primary is False
            assert deact_null.expires_at is not None
            assert before_null_deact <= deact_null.expires_at <= after_null_deact
            assert before_null_deact <= deact_null.last_seen_at <= after_null_deact

            # 2. Future expires_at -> clamped down to current UTC time (`now`)
            ip_future = await service.associate_ip(
                device.id,
                DeviceIPCreateInput(ip_address="192.168.95.12", expires_at=future_expiry),
            )
            before_future_deact = datetime.now(timezone.utc)
            deact_future = await service.deactivate_ip(device.id, ip_future.ip_address)
            after_future_deact = datetime.now(timezone.utc)

            assert deact_future.is_active is False
            assert deact_future.expires_at is not None
            assert before_future_deact <= deact_future.expires_at <= after_future_deact
            assert deact_future.expires_at < future_expiry

            # 3. Past expires_at -> never extended forward to `now`
            ip_past = await service.associate_ip(
                device.id,
                DeviceIPCreateInput(ip_address="192.168.95.13", expires_at=past_expiry),
            )
            deact_past = await service.deactivate_ip(device.id, ip_past.ip_address)

            assert deact_past.is_active is False
            assert deact_past.expires_at == past_expiry

            # 4. All three historical DeviceIP rows remain preserved in PostgreSQL
            persisted_history = await repo.get_device_ips(device.id, active_only=False)
            assert len(persisted_history) == 3
            assert all(row.is_active is False for row in persisted_history)
    finally:
        await _cleanup_devices(created_ids)


async def test_batch_ip_lookup_returns_history_avoids_n_plus_one_and_loads_devices() -> None:
    """
    Verify get_ip_associations_for_ips:
    - returns [] on empty input without issuing SQL queries
    - normalizes/deduplicates IPv4 & IPv6 inputs
    - returns both active and historical inactive rows
    - loads parent Device metadata in one SQL query without N+1 queries
    """
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as setup_session:
            service = DeviceService(setup_session)
            device_a = await service.register_device(
                DeviceCreateInput(
                    name="Alpha Phone",
                    device_type=DeviceType.MOBILE,
                    ips=[
                        DeviceIPCreateInput(
                            ip_address="192.168.95.50",
                            source=RegistrationSource.DHCP_LEASE,
                        ),
                        DeviceIPCreateInput(
                            ip_address="fd00:0000:0000:0000::9550",
                            source=RegistrationSource.DHCP_LEASE,
                        ),
                    ],
                )
            )
            created_ids.append(device_a.id)

            # Deactivate IPv4 on Device A and reassign same IPv4 to Device B
            await service.deactivate_ip(device_a.id, "192.168.95.50")

            device_b = await service.register_device(
                DeviceCreateInput(
                    name="Beta Laptop",
                    device_type=DeviceType.BROWSER_PC,
                    ips=[
                        DeviceIPCreateInput(
                            ip_address="192.168.95.50",
                            source=RegistrationSource.DHCP_LEASE,
                        )
                    ],
                )
            )
            created_ids.append(device_b.id)

        # Fresh session with SQL statement counter attached to sync_engine
        async with _postgres_session() as query_session:
            repo = DeviceRepository(query_session)
            executed_sql: List[str] = []
            sync_engine = query_session.get_bind()

            def count_sql(_conn, _cursor, statement, _params, _context, _executemany):
                executed_sql.append(statement)

            event.listen(sync_engine, "before_cursor_execute", count_sql)
            try:
                # Empty input executes 0 queries and returns []
                empty_rows = await repo.get_ip_associations_for_ips([])
                assert empty_rows == []
                assert len(executed_sql) == 0

                # Invalid IP strings are rejected before hitting PostgreSQL
                with pytest.raises(ValueError, match="Invalid IPv4/IPv6"):
                    await repo.get_ip_associations_for_ips(["not-an-ip"])
                assert len(executed_sql) == 0

                # Batch lookup across IPv4, uncompressed duplicate IPv6, and missing IP
                rows = await repo.get_ip_associations_for_ips(
                    [
                        "192.168.95.50",
                        " 192.168.95.50 ",
                        "fd00:0000:0000:0000::9550",
                        "fd00::9550",
                        "192.168.95.254",
                    ]
                )
                # Access associated Device metadata to confirm zero lazy N+1 queries
                loaded_summary = [
                    (
                        str(row.ip_address),
                        row.is_active,
                        row.device.id,
                        row.device.name,
                        row.device.device_type,
                    )
                    for row in rows
                ]
            finally:
                event.remove(sync_engine, "before_cursor_execute", count_sql)

            # Only ONE SQL query should have run for the entire batch + Device metadata
            assert len(executed_sql) == 1
            # Expect 3 unique rows: Alpha IPv4 (inactive), Alpha IPv6 (active), Beta IPv4 (active)
            assert len(rows) == 3
            assert len({row.id for row in rows}) == 3
            assert ("192.168.95.50", False, device_a.id, "Alpha Phone", "mobile") in loaded_summary
            assert ("fd00::9550", True, device_a.id, "Alpha Phone", "mobile") in loaded_summary
            assert ("192.168.95.50", True, device_b.id, "Beta Laptop", "browser_pc") in loaded_summary
    finally:
        await _cleanup_devices(created_ids)


async def test_reassigned_ip_has_non_overlapping_half_open_windows_in_postgres() -> None:
    """
    Verify reassigning an IP from Device A to Device B after deactivation creates
    strictly non-overlapping half-open ownership intervals in PostgreSQL.
    """
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            service = DeviceService(session)
            repo = DeviceRepository(session)

            device_a = await service.register_device(
                DeviceCreateInput(
                    name="Old Owner",
                    ips=[
                        DeviceIPCreateInput(
                            ip_address="192.168.95.77",
                            expires_at=datetime.now(timezone.utc) + timedelta(hours=12),
                        )
                    ],
                )
            )
            created_ids.append(device_a.id)

            deactivated_a = await service.deactivate_ip(device_a.id, "192.168.95.77")
            reassigned_b = await service.associate_ip(
                (
                    await service.register_device(DeviceCreateInput(name="New Owner"))
                ).id,
                DeviceIPCreateInput(ip_address="192.168.95.77"),
            )
            created_ids.append(reassigned_b.device_id)

            associations = await repo.get_ip_associations_for_ips(["192.168.95.77"])
            assoc_a = next(r for r in associations if r.device_id == device_a.id)
            assoc_b = next(r for r in associations if r.device_id == reassigned_b.device_id)

            assert assoc_a.expires_at is not None
            assert assoc_a.expires_at <= assoc_b.first_seen_at

            # Before deactivation: only Device A owns the IP
            ts_during_a = assoc_a.first_seen_at
            assert assoc_a.covers_timestamp(ts_during_a) is True
            assert assoc_b.covers_timestamp(ts_during_a) is False

            # Exactly at Device A's expiry: Device A does NOT match (half-open end)
            assert assoc_a.covers_timestamp(assoc_a.expires_at) is False

            # At or after Device B's first_seen_at: only Device B owns the IP
            assert assoc_a.covers_timestamp(assoc_b.first_seen_at) is False
            assert assoc_b.covers_timestamp(assoc_b.first_seen_at) is True
    finally:
        await _cleanup_devices(created_ids)


def test_ownership_interval_half_open_boundaries_and_legacy_fallback() -> None:
    """
    Verify strict [first_seen_at, expires_at) boundaries without grace periods,
    naive datetime rejection, and legacy inactive fallback to last_seen_at.
    """
    t0 = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    ist = timezone(timedelta(hours=5, minutes=30))

    # Inactive row with explicit [t0, t1)
    inactive_row = DeviceIP(
        device_id=uuid.uuid4(),
        ip_address="192.168.95.88",
        is_primary=False,
        is_active=False,
        source=RegistrationSource.DHCP_LEASE.value,
        first_seen_at=t0,
        last_seen_at=t1,
        expires_at=t1,
    )

    assert inactive_row.covers_timestamp(t0 - timedelta(microseconds=1)) is False
    assert inactive_row.covers_timestamp(t0) is True
    assert inactive_row.covers_timestamp(t1 - timedelta(microseconds=1)) is True
    assert inactive_row.covers_timestamp(t1) is False

    # Same instant expressed in +05:30 offset normalizes cleanly to UTC
    t0_ist = t0.astimezone(ist)
    t1_ist = t1.astimezone(ist)
    assert inactive_row.covers_timestamp(t0_ist) is True
    assert inactive_row.covers_timestamp(t1_ist) is False

    # Boundary handoff when Device B starts at the exact instant Device A ends (t1)
    next_active_row = DeviceIP(
        device_id=uuid.uuid4(),
        ip_address="192.168.95.88",
        is_primary=True,
        is_active=True,
        source=RegistrationSource.DHCP_LEASE.value,
        first_seen_at=t1,
        last_seen_at=t1,
        expires_at=None,
    )
    assert inactive_row.covers_timestamp(t1) is False
    assert next_active_row.covers_timestamp(t1) is True

    # Legacy inactive row with NULL expires_at uses last_seen_at conservatively
    legacy_inactive = DeviceIP(
        device_id=uuid.uuid4(),
        ip_address="192.168.95.89",
        is_primary=False,
        is_active=False,
        source=RegistrationSource.MANUAL.value,
        first_seen_at=t0,
        last_seen_at=t1,
        expires_at=None,
    )
    assert legacy_inactive.covers_timestamp(t0) is True
    assert legacy_inactive.covers_timestamp(t1 - timedelta(microseconds=1)) is True
    assert legacy_inactive.covers_timestamp(t1) is False

    # Naive query datetimes are explicitly rejected
    with pytest.raises(ValueError, match="timezone-aware"):
        inactive_row.covers_timestamp(datetime(2026, 11, 29, 11, 0, 0))

    # Active row with explicit future lease expiry also enforces exclusive upper bound
    active_bounded = DeviceIP(
        device_id=uuid.uuid4(),
        ip_address="192.168.95.90",
        is_primary=True,
        is_active=True,
        source=RegistrationSource.DHCP_LEASE.value,
        first_seen_at=t0,
        last_seen_at=t0,
        expires_at=t1,
    )
    assert active_bounded.covers_timestamp(t0) is True
    assert active_bounded.covers_timestamp(t1 - timedelta(microseconds=1)) is True
    assert active_bounded.covers_timestamp(t1) is False
