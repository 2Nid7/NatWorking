"""
Integration and unit tests for `DeviceRepository` and `DeviceService`.

Runs live against PostgreSQL for CRUD, search, pagination, IP history,
duplicate active IP protection, and cascade deletion, plus unit tests for
input validation and database `IntegrityError` rollback handling.
"""

from contextlib import asynccontextmanager
from typing import AsyncIterator, List
from unittest.mock import AsyncMock, MagicMock
import uuid
import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.models.device import Device
from app.models.device_ip import DeviceIP
from app.models.enums import (
    DeviceStatus,
    DeviceType,
    FilteringMode,
    RegistrationSource,
)
from app.repositories.device_repo import DeviceRepository
from app.schemas.device import (
    DeviceCreateInput,
    DeviceIPCreateInput,
    DeviceUpdateInput,
)
from app.services.device_exceptions import (
    DeviceNotFoundError,
    DeviceValidationError,
    DuplicateDeviceConflictError,
)
from app.services.device_service import DeviceService


@asynccontextmanager
async def _postgres_session() -> AsyncIterator[AsyncSession]:
    """Provide an isolated async PostgreSQL session tied to the current event loop."""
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


async def test_register_get_update_delete_and_cascade_cleanup() -> None:
    """Verify full lifecycle: register -> retrieve -> update -> delete + IP cascade."""
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            service = DeviceService(session)
            created = await service.register_device(
                DeviceCreateInput(
                    name="  Office Workstation  ",
                    hostname="Workstation-PC.LAN",
                    mac_address="00-1A-2B-3C-4D-5E",
                    device_type=DeviceType.BROWSER_PC,
                    operating_system="Linux",
                    filtering_mode=FilteringMode.DEFAULT,
                    ips=[
                        DeviceIPCreateInput(
                            ip_address="192.168.70.10",
                            is_primary=True,
                        )
                    ],
                )
            )
            created_ids.append(created.id)

            assert created.name == "Office Workstation"
            assert created.hostname == "workstation-pc.lan"
            assert created.mac_address == "00:1a:2b:3c:4d:5e"
            assert created.is_randomized_mac is False
            assert len(created.ips) == 1
            assert created.ips[0].ip_address == "192.168.70.10"

            fetched = await service.get_device(created.id)
            assert fetched.id == created.id

            updated = await service.update_device(
                created.id,
                DeviceUpdateInput(
                    name="Renamed Workstation",
                    mac_address="02:1a:2b:3c:4d:5e",
                    status=DeviceStatus.INACTIVE,
                    filtering_mode=FilteringMode.STRICT,
                ),
            )
            assert updated.name == "Renamed Workstation"
            assert updated.is_randomized_mac is True
            assert updated.status == DeviceStatus.INACTIVE
            assert updated.filtering_mode == FilteringMode.STRICT

            await service.delete_device(created.id)
            created_ids.clear()

            with pytest.raises(DeviceNotFoundError):
                await service.get_device(created.id)

            orphan_ips = await session.execute(
                select(DeviceIP).where(DeviceIP.device_id == created.id)
            )
            assert orphan_ips.scalars().all() == []
    finally:
        await _cleanup_devices(created_ids)


async def test_pagination_and_search_by_name_hostname_mac_and_ip() -> None:
    """Verify paginated listing and search across name, hostname, MAC, and IPs."""
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            service = DeviceService(session)
            d1 = await service.register_device(
                DeviceCreateInput(
                    name="Step93 Search Alpha TV",
                    hostname="alpha-tv.lan",
                    mac_address="00:11:22:33:44:aa",
                    device_type=DeviceType.SMART_TV,
                    ips=[DeviceIPCreateInput(ip_address="192.168.71.21", is_primary=True)],
                )
            )
            d2 = await service.register_device(
                DeviceCreateInput(
                    name="Step93 Search Beta Plug",
                    hostname="beta-plug.lan",
                    mac_address="00:11:22:33:44:bb",
                    device_type=DeviceType.IOT,
                    ips=[DeviceIPCreateInput(ip_address="fd00::71:22", is_primary=True)],
                )
            )
            created_ids.extend([d1.id, d2.id])

            page1 = await service.list_devices(limit=1, offset=0, device_type=DeviceType.SMART_TV)
            assert page1.total >= 1
            assert len(page1.devices) == 1

            by_name = await service.search_devices("Alpha TV")
            assert any(d.id == d1.id for d in by_name.devices)

            by_mac = await service.search_devices("33:44:bb")
            assert [d.id for d in by_mac.devices] == [d2.id]

            by_partial_ipv4 = await service.search_devices("192.168.71")
            assert [d.id for d in by_partial_ipv4.devices] == [d1.id]

            by_ipv6 = await service.search_devices("fd00::71:22")
            assert [d.id for d in by_ipv6.devices] == [d2.id]
    finally:
        await _cleanup_devices(created_ids)


async def test_multiple_ips_reobserve_deactivate_and_duplicate_conflict() -> None:
    """Verify multi-IP association, re-observation, deactivation history, and conflict rejection."""
    created_ids: List[uuid.UUID] = []
    try:
        async with _postgres_session() as session:
            service = DeviceService(session)
            phone = await service.register_device(
                DeviceCreateInput(
                    name="Family Phone",
                    device_type=DeviceType.MOBILE,
                    ips=[DeviceIPCreateInput(ip_address="192.168.72.10", is_primary=True)],
                )
            )
            tv = await service.register_device(
                DeviceCreateInput(name="Bedroom TV", device_type=DeviceType.SMART_TV)
            )
            created_ids.extend([phone.id, tv.id])

            # Associate an IPv6 address on the same device
            ipv6_row = await service.associate_ip(
                phone.id,
                DeviceIPCreateInput(
                    ip_address="fd00::72:10",
                    source=RegistrationSource.DHCP_LEASE,
                ),
            )
            assert ipv6_row.ip_version == 6
            assert ipv6_row.is_active is True

            # Re-observing the same active IP updates last_seen_at without duplicating rows
            first_seen_before = phone.ips[0].first_seen_at
            last_seen_before = phone.ips[0].last_seen_at
            touched = await service.associate_ip(
                phone.id,
                DeviceIPCreateInput(ip_address="192.168.72.10", is_primary=True),
            )
            assert touched.id == phone.ips[0].id
            assert touched.first_seen_at == first_seen_before
            assert touched.last_seen_at >= last_seen_before

            # Attempting to assign phone's active IP to TV must raise conflict (no silent transfer)
            with pytest.raises(DuplicateDeviceConflictError):
                await service.associate_ip(
                    tv.id,
                    DeviceIPCreateInput(ip_address="192.168.72.10"),
                )

            # Deactivating phone's IPv4 preserves history while freeing the IP for DHCP reuse
            deactivated = await service.deactivate_ip(phone.id, "192.168.72.10")
            assert deactivated.is_active is False
            assert deactivated.is_primary is False

            # Full history keeps both inactive IPv4 and active IPv6; active_only excludes inactive
            full_history = await service.get_device_ip_history(phone.id, active_only=False)
            active_only = await service.get_device_ip_history(phone.id, active_only=True)
            assert len(full_history) == 2
            assert len(active_only) == 1
            assert active_only[0].ip_address == "fd00::72:10"

            # Now TV can legitimately receive the deactivated IPv4 while phone's history stays intact
            reassigned = await service.associate_ip(
                tv.id,
                DeviceIPCreateInput(
                    ip_address="192.168.72.10",
                    is_primary=True,
                    source=RegistrationSource.DHCP_LEASE,
                ),
            )
            assert reassigned.device_id == tv.id
            assert len(await service.get_device_ip_history(phone.id, active_only=False)) == 2
    finally:
        await _cleanup_devices(created_ids)


def test_invalid_inputs_raise_clear_validation_errors() -> None:
    """Verify DTOs reject malformed MAC, IP, hostname, and empty device name."""
    with pytest.raises(ValidationError):
        DeviceCreateInput(name="   ")

    with pytest.raises(ValidationError):
        DeviceCreateInput(name="Router", hostname="bad host name!")

    with pytest.raises(ValidationError):
        DeviceCreateInput(name="Phone", mac_address="not-a-mac")

    with pytest.raises(ValidationError):
        DeviceIPCreateInput(ip_address="999.1.2.3")


async def test_service_rolls_back_and_maps_integrity_error() -> None:
    """Verify repository IntegrityError triggers session rollback and clean conflict error."""
    mock_session = AsyncMock(spec=AsyncSession)
    mock_repo = MagicMock(spec=DeviceRepository)
    mock_repo.get_device_by_mac = AsyncMock(return_value=None)
    mock_repo.get_active_ip_record = AsyncMock(return_value=None)
    mock_repo.create_device = AsyncMock(
        side_effect=IntegrityError("INSERT", {}, Exception("unique violation"))
    )

    service = DeviceService(session=mock_session, repository=mock_repo)
    with pytest.raises(DuplicateDeviceConflictError):
        await service.register_device(DeviceCreateInput(name="Race Device"))

    mock_session.rollback.assert_awaited_once()


async def test_service_search_and_pagination_validation() -> None:
    """Verify service validates pagination bounds and rejects blank search queries."""
    mock_session = AsyncMock(spec=AsyncSession)
    service = DeviceService(session=mock_session, repository=MagicMock(spec=DeviceRepository))

    with pytest.raises(DeviceValidationError):
        await service.list_devices(limit=0)
    with pytest.raises(DeviceValidationError):
        await service.list_devices(offset=-1)
    with pytest.raises(DeviceValidationError):
        await service.search_devices("   ")
