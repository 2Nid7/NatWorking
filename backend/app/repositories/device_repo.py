"""
PostgreSQL repository for `Device` and `DeviceIP` persistence operations.

All SQLAlchemy queries and database mutations live here. Write methods use
`flush()` (never `commit()`) so callers (`DeviceService` or API transaction
boundaries) can combine device mutations and audit logs atomically.
"""

from datetime import datetime, timezone
from typing import Any, List, Optional, Sequence, Tuple
import uuid
from sqlalchemy import String, cast, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.network_validators import normalize_and_validate_ip
from app.models.device import Device
from app.models.device_ip import DeviceIP


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class DeviceRepository:
    """Encapsulates async SQLAlchemy CRUD and search queries for devices and IPs."""

    def __init__(self, session: AsyncSession) -> None:
        """Bind repository operations to an active async database session."""
        self._session = session

    async def create_device(
        self,
        device: Device,
        initial_ips: Optional[List[DeviceIP]] = None,
    ) -> Device:
        """Stage and flush a new `Device` and optional initial `DeviceIP` rows."""
        if initial_ips:
            for ip_row in initial_ips:
                device.ips.append(ip_row)

        self._session.add(device)
        # Flush sends INSERTs to PostgreSQL (checking constraints & generating defaults)
        # without committing so caller-owned audit logs share this transaction.
        await self._session.flush()
        await self._session.refresh(device)
        return device

    async def get_device_by_id(self, device_id: uuid.UUID) -> Optional[Device]:
        """Retrieve a single device by its permanent UUID, or return None."""
        stmt = select(Device).where(Device.id == device_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_device_by_mac(self, mac_address: str) -> Optional[Device]:
        """Retrieve a single device matching a normalized MAC address."""
        stmt = select(Device).where(Device.mac_address == mac_address)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_devices(
        self,
        limit: int = 50,
        offset: int = 0,
        status: Optional[str] = None,
        device_type: Optional[str] = None,
    ) -> Tuple[List[Device], int]:
        """Retrieve a paginated list of devices and the total matching row count."""
        filters = []
        if status is not None:
            filters.append(Device.status == status)
        if device_type is not None:
            filters.append(Device.device_type == device_type)

        count_stmt = select(func.count()).select_from(Device)
        list_stmt = select(Device).order_by(Device.created_at.desc())

        if filters:
            count_stmt = count_stmt.where(*filters)
            list_stmt = list_stmt.where(*filters)

        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows = list(
            (await self._session.execute(list_stmt.limit(limit).offset(offset)))
            .scalars()
            .all()
        )
        return rows, total

    async def search_devices(
        self,
        query: str,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Device], int]:
        """
        Search devices by name, hostname, MAC address, or linked IPv4/IPv6 address.

        Casts PostgreSQL `INET` to `String` before applying `ILIKE` so partial IP
        searches (such as `192.168.1`) work without type-operator errors.
        """
        pattern = f"%{query.strip()}%"
        # Subquery avoids duplicate Device rows when a device has multiple matching IPs
        matching_ip_device_ids = select(DeviceIP.device_id).where(
            cast(DeviceIP.ip_address, String).ilike(pattern)
        )

        condition = or_(
            Device.name.ilike(pattern),
            Device.hostname.ilike(pattern),
            Device.mac_address.ilike(pattern),
            Device.id.in_(matching_ip_device_ids),
        )

        count_stmt = select(func.count()).select_from(Device).where(condition)
        list_stmt = (
            select(Device)
            .where(condition)
            .order_by(Device.name.asc())
            .limit(limit)
            .offset(offset)
        )

        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows = list((await self._session.execute(list_stmt)).scalars().all())
        return rows, total

    async def update_device(self, device: Device, **fields: Any) -> Device:
        """Apply updated fields to an existing `Device` and flush within transaction."""
        for key, value in fields.items():
            setattr(device, key, value)
        device.updated_at = _utc_now()

        await self._session.flush()
        await self._session.refresh(device)
        return device

    async def delete_device(self, device: Device) -> None:
        """Stage deletion of a device and flush (cascades `device_ips` in DB)."""
        await self._session.delete(device)
        await self._session.flush()

    async def get_device_ips(
        self, device_id: uuid.UUID, active_only: bool = False
    ) -> List[DeviceIP]:
        """Return active or full historical IP associations for a device."""
        stmt = (
            select(DeviceIP)
            .where(DeviceIP.device_id == device_id)
            .order_by(DeviceIP.is_active.desc(), DeviceIP.last_seen_at.desc())
        )
        if active_only:
            stmt = stmt.where(DeviceIP.is_active.is_(True))

        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_ip_associations_for_ips(
        self, ip_addresses: Sequence[str]
    ) -> List[DeviceIP]:
        """
        Batch-load all active and historical `DeviceIP` rows for a list of IPs.

        Normalizes and deduplicates IPv4/IPv6 addresses first, then issues a
        single SQL `JOIN` query (`joinedload(DeviceIP.device)`) so callers can
        resolve parent device metadata without N+1 queries.
        """
        # Return immediately without touching PostgreSQL when no IPs were requested.
        if not ip_addresses:
            return []

        # Validate, normalize (e.g., IPv6 compression), and preserve unique ordering.
        normalized_unique_ips = list(
            dict.fromkeys(
                normalize_and_validate_ip(raw_ip)[0] for raw_ip in ip_addresses
            )
        )
        if not normalized_unique_ips:
            return []

        # Query both active and inactive rows in one SQL JOIN with Device metadata.
        stmt = (
            select(DeviceIP)
            .options(joinedload(DeviceIP.device))
            .where(DeviceIP.ip_address.in_(normalized_unique_ips))
            .order_by(DeviceIP.first_seen_at.desc(), DeviceIP.id.asc())
        )
        result = await self._session.execute(stmt)
        # Call `.unique()` per SQLAlchemy joinedload rules to guarantee zero duplicates.
        return list(result.unique().scalars().all())

    async def get_active_ip_record(self, ip_address: str) -> Optional[DeviceIP]:
        """Look up whether an IP address is currently active on any device."""
        stmt = select(DeviceIP).where(
            DeviceIP.ip_address == ip_address,
            DeviceIP.is_active.is_(True),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_device_active_ip_record(
        self, device_id: uuid.UUID, ip_address: str
    ) -> Optional[DeviceIP]:
        """Look up an active IP record belonging specifically to `device_id`."""
        stmt = select(DeviceIP).where(
            DeviceIP.device_id == device_id,
            DeviceIP.ip_address == ip_address,
            DeviceIP.is_active.is_(True),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def clear_primary_flag(
        self, device_id: uuid.UUID, ip_version: Optional[int] = None
    ) -> None:
        """Unset `is_primary` on active IPs for a device before promoting a new primary."""
        stmt = (
            update(DeviceIP)
            .where(DeviceIP.device_id == device_id, DeviceIP.is_active.is_(True))
            .values(is_primary=False)
        )
        if ip_version is not None:
            stmt = stmt.where(DeviceIP.ip_version == ip_version)
        await self._session.execute(stmt)

    async def add_device_ip(self, device: Device, ip_record: DeviceIP) -> DeviceIP:
        """Flush a new `DeviceIP` association and update the device's `last_seen_at`."""
        now = _utc_now()
        device.last_seen_at = now
        device.updated_at = now
        self._session.add(ip_record)
        await self._session.flush()
        await self._session.refresh(ip_record)
        await self._session.refresh(device, attribute_names=["ips"])
        return ip_record

    async def touch_device_ip(
        self,
        device: Device,
        ip_record: DeviceIP,
        is_primary: Optional[bool] = None,
        expires_at: Optional[datetime] = None,
    ) -> DeviceIP:
        """Refresh `last_seen_at` and flush when an active IP is observed again."""
        now = _utc_now()
        ip_record.last_seen_at = now
        if is_primary is not None:
            ip_record.is_primary = is_primary
        if expires_at is not None:
            ip_record.expires_at = expires_at
        device.last_seen_at = now
        device.updated_at = now

        await self._session.flush()
        await self._session.refresh(ip_record)
        return ip_record

    async def deactivate_device_ip(
        self,
        device: Device,
        ip_record: DeviceIP,
    ) -> DeviceIP:
        """
        Mark an active IP association inactive and close its ownership interval cleanly.

        Preserves the historical `DeviceIP` row while setting `expires_at` to
        the current UTC time if `expires_at` is NULL or later than `now`, never
        extending an expiry timestamp that already lies in the past.
        """
        # Capture one consistent UTC timestamp for deactivation metadata.
        now = _utc_now()
        # Deactivate the association and clear primary flag while keeping the row.
        ip_record.is_active = False
        ip_record.is_primary = False
        ip_record.last_seen_at = now

        # Close open-ended or future leases at `now`; never extend past expirations.
        if ip_record.expires_at is None:
            ip_record.expires_at = now
        else:
            existing_expiry = (
                ip_record.expires_at.astimezone(timezone.utc)
                if ip_record.expires_at.tzinfo is not None
                else ip_record.expires_at.replace(tzinfo=timezone.utc)
            )
            if existing_expiry > now:
                ip_record.expires_at = now

        # Record update timestamp on parent device and flush within caller transaction.
        device.updated_at = now

        await self._session.flush()
        await self._session.refresh(ip_record)
        await self._session.refresh(device, attribute_names=["ips"])
        return ip_record
