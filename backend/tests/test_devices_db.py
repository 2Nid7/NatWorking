"""
Tests for Device & DeviceIP validation, ORM relationships, and live PostgreSQL behavior.

Covers all 12 Task 6 requirements:
1. Device creation & 2. Device retrieval
3. Multiple IP associations (IPv4 + IPv6 + historical inactive IPs)
4. IPv4 validation, 5. IPv6 validation, 6. Invalid IP rejection
7. MAC validation (formats & randomized detection), 8. Nullable MAC address
9. Device deletion & cascading IP deletion (`ON DELETE CASCADE`)
10. Duplicate active IP protection (partial unique index)
"""

from contextlib import asynccontextmanager
from typing import AsyncIterator
import uuid
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.network_validators import (
    is_locally_administered_mac,
    normalize_and_validate_ip,
    normalize_and_validate_mac,
)
from app.models.device import Device
from app.models.device_ip import DeviceIP
from app.models.enums import (
    DeviceStatus,
    DeviceType,
    FilteringMode,
    RegistrationSource,
)


@asynccontextmanager
async def _postgres_session() -> AsyncIterator[AsyncSession]:
    """Provide an isolated async PostgreSQL session tied to the test's event loop."""
    test_engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(
        bind=test_engine, class_=AsyncSession, expire_on_commit=False
    )
    try:
        async with session_factory() as session:
            yield session
    finally:
        await test_engine.dispose()


def test_mac_address_validation_and_randomization_detection() -> None:
    """Verify MAC normalization, nullable MAC support, invalid rejection, and LAA flag."""
    assert normalize_and_validate_mac(None) is None
    assert normalize_and_validate_mac("   ") is None
    assert normalize_and_validate_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_and_validate_mac("0011.2233.4455") == "00:11:22:33:44:55"

    # Global hardware MAC (bit 1 of first octet 0x00 is 0) vs randomized MAC (0x02 / 0x26)
    assert is_locally_administered_mac("00:11:22:33:44:55") is False
    assert is_locally_administered_mac("02:11:22:33:44:55") is True
    assert is_locally_administered_mac("a6:11:22:33:44:55") is True

    with pytest.raises(ValueError):
        normalize_and_validate_mac("zz:bb:cc:dd:ee:ff")
    with pytest.raises(ValueError):
        normalize_and_validate_mac("aa:bb:cc")


def test_ip_address_validation_ipv4_ipv6_and_rejection() -> None:
    """Verify IPv4, IPv6 normalization, and rejection of malformed IP strings."""
    assert normalize_and_validate_ip("192.168.1.50") == ("192.168.1.50", 4)
    assert normalize_and_validate_ip("2001:0db8:0000:0000:0000:0000:0000:0001") == (
        "2001:db8::1",
        6,
    )

    for bad_ip in ["999.999.1.1", "not-an-ip", "", "192.168.1"]:
        with pytest.raises(ValueError):
            normalize_and_validate_ip(bad_ip)


async def test_device_creation_retrieval_multiple_ips_and_cascade_delete() -> None:
    """Verify Device + multiple IPv4/IPv6 DeviceIP persistence and cascade delete."""
    created_id: uuid.UUID | None = None

    async with _postgres_session() as session:
        device = Device(
            name="Living Room Smart TV",
            hostname="lgwebostv.lan",
            mac_address="02-AA-BB-CC-DD-EE",
            device_type=DeviceType.SMART_TV.value,
            operating_system="webOS",
            vendor="LG Electronics",
            registration_source=RegistrationSource.MANUAL.value,
            status=DeviceStatus.ACTIVE.value,
            filtering_mode=FilteringMode.STRICT.value,
            notes="Step 9.2 DB integration test device",
        )
        device.ips.append(
            DeviceIP(
                ip_address="192.168.50.10",
                is_primary=True,
                is_active=True,
                source=RegistrationSource.MANUAL.value,
            )
        )
        device.ips.append(
            DeviceIP(
                ip_address="fd00::50:10",
                is_primary=False,
                is_active=True,
                source=RegistrationSource.MANUAL.value,
            )
        )
        device.ips.append(
            DeviceIP(
                ip_address="192.168.50.9",
                is_primary=False,
                is_active=False,
                source=RegistrationSource.DHCP_LEASE.value,
            )
        )

        session.add(device)
        await session.commit()
        created_id = device.id

    async with _postgres_session() as session:
        fetched = await session.get(Device, created_id)
        assert fetched is not None
        assert fetched.name == "Living Room Smart TV"
        assert fetched.mac_address == "02:aa:bb:cc:dd:ee"
        assert fetched.is_randomized_mac is True
        assert fetched.filtering_mode == "strict"
        assert len(fetched.ips) == 3
        versions = sorted(ip.ip_version for ip in fetched.ips)
        assert versions == [4, 4, 6]

        # Delete parent Device and confirm ON DELETE CASCADE removes all DeviceIP rows
        await session.delete(fetched)
        await session.commit()

    async with _postgres_session() as session:
        orphan_check = await session.execute(
            select(DeviceIP).where(DeviceIP.device_id == created_id)
        )
        assert orphan_check.scalars().all() == []


async def test_nullable_mac_and_duplicate_active_ip_protection() -> None:
    """Verify multiple null-MAC devices work and duplicate active IPs raise IntegrityError."""
    dev1_id: uuid.UUID | None = None
    dev2_id: uuid.UUID | None = None
    dev3_id: uuid.UUID | None = None

    try:
        async with _postgres_session() as session:
            dev1 = Device(
                name="Phone Alpha",
                mac_address=None,
                device_type=DeviceType.MOBILE.value,
            )
            dev1.ips.append(DeviceIP(ip_address="192.168.60.11", is_active=True))

            dev2 = Device(
                name="IoT Sensor Beta",
                mac_address=None,
                device_type=DeviceType.IOT.value,
            )
            # Same IP as dev1 but marked inactive/historical must be allowed
            dev2.ips.append(DeviceIP(ip_address="192.168.60.11", is_active=False))

            session.add_all([dev1, dev2])
            await session.commit()
            dev1_id, dev2_id = dev1.id, dev2.id

        # Attempting to assign the same ACTIVE IP to a third device must fail
        async with _postgres_session() as session:
            dev3 = Device(
                name="Conflicting Device",
                mac_address=None,
                device_type=DeviceType.OTHER.value,
            )
            dev3.ips.append(DeviceIP(ip_address="192.168.60.11", is_active=True))
            session.add(dev3)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
            dev3_id = None
    finally:
        # Clean up test records even if assertions fail
        async with _postgres_session() as session:
            for did in [dev1_id, dev2_id, dev3_id]:
                if did is not None:
                    row = await session.get(Device, did)
                    if row is not None:
                        await session.delete(row)
            await session.commit()


def test_device_ip_rejects_invalid_ip_and_invalid_enum_on_model() -> None:
    """Verify SQLAlchemy model @validates rejects malformed IPs and unknown enums."""
    with pytest.raises(ValueError):
        DeviceIP(ip_address="invalid.ip.address")

    with pytest.raises(ValueError):
        Device(name="Bad Type", device_type="spaceship")
