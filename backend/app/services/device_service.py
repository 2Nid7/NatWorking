"""
Business logic service for managing LAN devices and their IP history.

Keeps validation, conflict rules, and orchestration separate from raw SQL
queries (`DeviceRepository`). Repository writes flush only; `DeviceService`
commits when invoked standalone (`commit=True`) or defers committing to an
outer atomic unit-of-work (`commit=False`, e.g., when paired with audit logs).
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional
import uuid
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.network_validators import (
    normalize_and_validate_device_name,
    normalize_and_validate_hostname,
    normalize_and_validate_ip,
    normalize_and_validate_mac,
)
from app.models.device import Device
from app.models.device_ip import DeviceIP
from app.models.enums import DeviceStatus, DeviceType
from app.repositories.device_repo import DeviceRepository
from app.schemas.device import (
    DeviceCreateInput,
    DeviceIPCreateInput,
    DeviceIPResponse,
    DeviceListResponse,
    DeviceResponse,
    DeviceUpdateInput,
)
from app.services.device_exceptions import (
    DeviceNotFoundError,
    DeviceValidationError,
    DuplicateDeviceConflictError,
)


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class DeviceService:
    """Coordinates device registration, search, updates, and IP lifecycle rules."""

    def __init__(
        self,
        session: AsyncSession,
        repository: Optional[DeviceRepository] = None,
    ) -> None:
        """Initialize service with an async session and `DeviceRepository`."""
        self._session = session
        self._repo = repository or DeviceRepository(session)

    async def register_device(
        self, data: DeviceCreateInput, commit: bool = True
    ) -> DeviceResponse:
        """
        Register a new device with optional initial IPv4/IPv6 associations.

        Enforces unique MAC addresses and ensures no initial IP is currently
        active on another device (never silently stealing active IPs).
        """
        if data.mac_address is not None:
            existing_by_mac = await self._repo.get_device_by_mac(data.mac_address)
            if existing_by_mac is not None:
                raise DuplicateDeviceConflictError(
                    f"A device with MAC address '{data.mac_address}' is already registered."
                )

        # Deduplicate initial IPs in the request and check active-IP conflicts
        seen_ips: set[str] = set()
        initial_ip_rows: List[DeviceIP] = []
        now = _utc_now()

        for ip_input in data.ips:
            normalized_ip, version = normalize_and_validate_ip(ip_input.ip_address)
            if normalized_ip in seen_ips:
                raise DeviceValidationError(
                    f"Duplicate IP '{normalized_ip}' in registration payload."
                )
            seen_ips.add(normalized_ip)

            active_conflict = await self._repo.get_active_ip_record(normalized_ip)
            if active_conflict is not None:
                raise DuplicateDeviceConflictError(
                    f"IP address '{normalized_ip}' is already active on another device."
                )

            initial_ip_rows.append(
                DeviceIP(
                    ip_address=normalized_ip,
                    ip_version=version,
                    is_primary=ip_input.is_primary,
                    is_active=True,
                    source=ip_input.source.value,
                    first_seen_at=now,
                    last_seen_at=now,
                    expires_at=ip_input.expires_at,
                )
            )

        device = Device(
            name=data.name,
            hostname=data.hostname,
            mac_address=data.mac_address,
            device_type=data.device_type.value,
            operating_system=data.operating_system.strip() if data.operating_system else None,
            vendor=data.vendor.strip() if data.vendor else None,
            registration_source=data.registration_source.value,
            status=data.status.value,
            filtering_mode=data.filtering_mode.value,
            notes=data.notes,
            first_seen_at=now,
            last_seen_at=now if initial_ip_rows else None,
        )

        try:
            created = await self._repo.create_device(device, initial_ips=initial_ip_rows)
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise DuplicateDeviceConflictError(
                "Device registration conflicted with an existing MAC or active IP."
            ) from exc

        return DeviceResponse.model_validate(created)

    async def get_device(self, device_id: uuid.UUID) -> DeviceResponse:
        """Retrieve a device by UUID or raise `DeviceNotFoundError`."""
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")
        return DeviceResponse.model_validate(device)

    async def list_devices(
        self,
        limit: int = 50,
        offset: int = 0,
        status: Optional[DeviceStatus] = None,
        device_type: Optional[DeviceType] = None,
    ) -> DeviceListResponse:
        """Return a paginated list of devices with optional status/category filters."""
        if limit < 1 or limit > 200:
            raise DeviceValidationError("Pagination limit must be between 1 and 200.")
        if offset < 0:
            raise DeviceValidationError("Pagination offset must be non-negative.")

        rows, total = await self._repo.list_devices(
            limit=limit,
            offset=offset,
            status=status.value if status else None,
            device_type=device_type.value if device_type else None,
        )
        return DeviceListResponse(
            devices=[DeviceResponse.model_validate(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    async def search_devices(
        self,
        query: str,
        limit: int = 50,
        offset: int = 0,
    ) -> DeviceListResponse:
        """Search devices by name, hostname, MAC address, or linked IPv4/IPv6 address."""
        if limit < 1 or limit > 200:
            raise DeviceValidationError("Pagination limit must be between 1 and 200.")
        if offset < 0:
            raise DeviceValidationError("Pagination offset must be non-negative.")

        cleaned_query = query.strip()
        if not cleaned_query:
            raise DeviceValidationError("Search query cannot be empty.")

        rows, total = await self._repo.search_devices(
            query=cleaned_query, limit=limit, offset=offset
        )
        return DeviceListResponse(
            devices=[DeviceResponse.model_validate(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    async def update_device(
        self,
        device_id: uuid.UUID,
        data: DeviceUpdateInput,
        commit: bool = True,
    ) -> DeviceResponse:
        """Update device metadata after checking existence and MAC uniqueness."""
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")

        updates: Dict[str, object] = {}
        provided_fields = data.model_fields_set

        if "name" in provided_fields:
            if data.name is None:
                raise DeviceValidationError("Device name cannot be null.")
            updates["name"] = normalize_and_validate_device_name(data.name)

        if "hostname" in provided_fields:
            updates["hostname"] = normalize_and_validate_hostname(data.hostname)

        if "mac_address" in provided_fields:
            normalized_mac = normalize_and_validate_mac(data.mac_address)
            if normalized_mac is not None:
                existing = await self._repo.get_device_by_mac(normalized_mac)
                if existing is not None and existing.id != device.id:
                    raise DuplicateDeviceConflictError(
                        f"MAC address '{normalized_mac}' belongs to another device."
                    )
            updates["mac_address"] = normalized_mac

        if "device_type" in provided_fields and data.device_type is not None:
            updates["device_type"] = data.device_type.value
        if "operating_system" in provided_fields:
            updates["operating_system"] = (
                data.operating_system.strip() if data.operating_system else None
            )
        if "vendor" in provided_fields:
            updates["vendor"] = data.vendor.strip() if data.vendor else None
        if "status" in provided_fields and data.status is not None:
            updates["status"] = data.status.value
        if "filtering_mode" in provided_fields and data.filtering_mode is not None:
            updates["filtering_mode"] = data.filtering_mode.value
        if "notes" in provided_fields:
            updates["notes"] = data.notes

        if not updates:
            return DeviceResponse.model_validate(device)

        try:
            updated = await self._repo.update_device(device, **updates)
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise DuplicateDeviceConflictError(
                "Device update conflicted with an existing unique MAC address."
            ) from exc

        return DeviceResponse.model_validate(updated)

    async def delete_device(
        self, device_id: uuid.UUID, commit: bool = True
    ) -> None:
        """Delete a device and cascade-remove its IP associations."""
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")
        await self._repo.delete_device(device)
        if commit:
            await self._session.commit()

    async def associate_ip(
        self,
        device_id: uuid.UUID,
        data: DeviceIPCreateInput,
        commit: bool = True,
    ) -> DeviceIPResponse:
        """
        Associate an IPv4/IPv6 address with a device without losing history.

        - If the IP is already active on *another* device, raises
          `DuplicateDeviceConflictError` (no silent transfer).
        - If the IP is already active on *this* device, refreshes `last_seen_at`.
        - Otherwise, inserts a new active `DeviceIP` row while keeping prior
          inactive historical rows intact.
        """
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")

        normalized_ip, version = normalize_and_validate_ip(data.ip_address)
        existing_active = await self._repo.get_active_ip_record(normalized_ip)

        if existing_active is not None:
            if existing_active.device_id != device.id:
                raise DuplicateDeviceConflictError(
                    f"IP '{normalized_ip}' is currently active on another device "
                    "and cannot be silently reassigned."
                )

            if data.is_primary:
                await self._repo.clear_primary_flag(device.id, ip_version=version)
            updated_ip = await self._repo.touch_device_ip(
                device=device,
                ip_record=existing_active,
                is_primary=data.is_primary if data.is_primary else None,
                expires_at=data.expires_at,
            )
            if commit:
                await self._session.commit()
            return DeviceIPResponse.model_validate(updated_ip)

        if data.is_primary:
            await self._repo.clear_primary_flag(device.id, ip_version=version)

        now = _utc_now()
        new_ip = DeviceIP(
            device_id=device.id,
            ip_address=normalized_ip,
            ip_version=version,
            is_primary=data.is_primary,
            is_active=True,
            source=data.source.value,
            first_seen_at=now,
            last_seen_at=now,
            expires_at=data.expires_at,
        )

        try:
            saved = await self._repo.add_device_ip(device=device, ip_record=new_ip)
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise DuplicateDeviceConflictError(
                f"IP '{normalized_ip}' is already active on another device."
            ) from exc

        return DeviceIPResponse.model_validate(saved)

    async def deactivate_ip(
        self,
        device_id: uuid.UUID,
        ip_address: str,
        commit: bool = True,
    ) -> DeviceIPResponse:
        """
        Mark an active IP association inactive while preserving its history row.
        """
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")

        try:
            normalized_ip, _ = normalize_and_validate_ip(ip_address)
        except ValueError as exc:
            raise DeviceValidationError(str(exc)) from exc

        active_record = await self._repo.get_device_active_ip_record(
            device_id=device.id, ip_address=normalized_ip
        )
        if active_record is None:
            raise DeviceNotFoundError(
                f"Active IP '{normalized_ip}' was not found on device '{device_id}'."
            )

        deactivated = await self._repo.deactivate_device_ip(
            device=device, ip_record=active_record
        )
        if commit:
            await self._session.commit()
        return DeviceIPResponse.model_validate(deactivated)

    async def get_device_ip_history(
        self, device_id: uuid.UUID, active_only: bool = False
    ) -> List[DeviceIPResponse]:
        """Return active or full historical IP associations for a device."""
        device = await self._repo.get_device_by_id(device_id)
        if device is None:
            raise DeviceNotFoundError(f"Device '{device_id}' was not found.")

        records = await self._repo.get_device_ips(
            device_id=device.id, active_only=active_only
        )
        return [DeviceIPResponse.model_validate(row) for row in records]
