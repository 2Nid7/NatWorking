"""
Device Management REST API endpoints (`/api/v1/devices/*`).

Exposes `DeviceService` safely behind administrator JWT authentication
(`require_admin`), maps domain errors to clear HTTP status codes, and records
PostgreSQL audit logs for successful mutations only.
"""

from typing import Optional
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_admin
from app.db.session import get_db_session
from app.models.enums import DeviceStatus, DeviceType
from app.models.user import User
from app.repositories.audit_repo import record_audit_log
from app.schemas.device import (
    DeviceCreateInput,
    DeviceIPCreateInput,
    DeviceIPListResponse,
    DeviceIPResponse,
    DeviceListResponse,
    DeviceResponse,
    DeviceUpdateInput,
)
from app.services.device_exceptions import (
    DeviceNotFoundError,
    DeviceServiceError,
    DeviceValidationError,
    DuplicateDeviceConflictError,
)
from app.services.device_service import DeviceService

router = APIRouter(prefix="/devices", tags=["Devices"])


def get_device_service(
    session: AsyncSession = Depends(get_db_session),
) -> DeviceService:
    """FastAPI dependency constructing `DeviceService` bound to the current session."""
    return DeviceService(session=session)


def _map_device_error(exc: DeviceServiceError) -> HTTPException:
    """Translate domain exceptions into safe HTTP responses without leaking internals."""
    if isinstance(exc, DeviceValidationError):
        return HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        )
    if isinstance(exc, DeviceNotFoundError):
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    if isinstance(exc, DuplicateDeviceConflictError):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Device operation could not be completed.",
    )


@router.post(
    "",
    response_model=DeviceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new LAN device",
)
async def register_device(
    payload: DeviceCreateInput,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DeviceService = Depends(get_device_service),
) -> DeviceResponse:
    """
    Register a new device with optional initial IPv4/IPv6 addresses.

    Note: `filtering_mode` is saved as configuration metadata only at this stage.
    """
    try:
        created = await service.register_device(payload)
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc

    # Record audit event strictly after registration succeeds
    await record_audit_log(
        session=session,
        action="device.register",
        target_type="device",
        user_id=admin_user.id,
        target_id=str(created.id),
        details={
            "name": created.name,
            "device_type": created.device_type.value,
            "ip_count": len(created.ips),
        },
    )
    return created


@router.get(
    "",
    response_model=DeviceListResponse,
    summary="List registered devices with pagination",
)
async def list_devices(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    device_status: Optional[DeviceStatus] = Query(default=None, alias="status"),
    device_type: Optional[DeviceType] = Query(default=None),
    _admin: User = Depends(require_admin),
    service: DeviceService = Depends(get_device_service),
) -> DeviceListResponse:
    """Retrieve a paginated list of devices with optional status/type filters."""
    try:
        return await service.list_devices(
            limit=limit,
            offset=offset,
            status=device_status,
            device_type=device_type,
        )
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc


# Registered BEFORE /{device_id} so "/devices/search" is never parsed as a UUID
@router.get(
    "/search",
    response_model=DeviceListResponse,
    summary="Search devices by name, hostname, MAC, or IP address",
)
async def search_devices(
    q: str = Query(..., min_length=1, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_admin),
    service: DeviceService = Depends(get_device_service),
) -> DeviceListResponse:
    """Search devices across name, hostname, MAC address, and linked IPv4/IPv6 IPs."""
    try:
        return await service.search_devices(query=q, limit=limit, offset=offset)
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc


@router.get(
    "/{device_id}",
    response_model=DeviceResponse,
    summary="Retrieve a single device by UUID",
)
async def get_device(
    device_id: uuid.UUID,
    _admin: User = Depends(require_admin),
    service: DeviceService = Depends(get_device_service),
) -> DeviceResponse:
    """Return full metadata and IP associations for a single device."""
    try:
        return await service.get_device(device_id)
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc


@router.patch(
    "/{device_id}",
    response_model=DeviceResponse,
    summary="Update device metadata",
)
async def update_device(
    device_id: uuid.UUID,
    payload: DeviceUpdateInput,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DeviceService = Depends(get_device_service),
) -> DeviceResponse:
    """Partially update device name, category, MAC, status, or filtering metadata."""
    try:
        updated = await service.update_device(device_id, payload)
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc

    await record_audit_log(
        session=session,
        action="device.update",
        target_type="device",
        user_id=admin_user.id,
        target_id=str(updated.id),
        details={"updated_fields": sorted(payload.model_fields_set)},
    )
    return updated


@router.delete(
    "/{device_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a device and its IP associations",
)
async def delete_device(
    device_id: uuid.UUID,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DeviceService = Depends(get_device_service),
) -> Response:
    """Delete a device record (cascading IP associations) and record an audit event."""
    try:
        await service.delete_device(device_id)
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc

    await record_audit_log(
        session=session,
        action="device.delete",
        target_type="device",
        user_id=admin_user.id,
        target_id=str(device_id),
        details={"deleted": True},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{device_id}/ips",
    response_model=DeviceIPListResponse,
    summary="List active and historical IPs for a device",
)
async def list_device_ips(
    device_id: uuid.UUID,
    active_only: bool = Query(default=False),
    _admin: User = Depends(require_admin),
    service: DeviceService = Depends(get_device_service),
) -> DeviceIPListResponse:
    """Return IPv4/IPv6 associations for a device (full history or active only)."""
    try:
        ips = await service.get_device_ip_history(
            device_id=device_id, active_only=active_only
        )
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc

    return DeviceIPListResponse(device_id=device_id, ips=ips, total=len(ips))


@router.post(
    "/{device_id}/ips",
    response_model=DeviceIPResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Associate an IPv4 or IPv6 address with a device",
)
async def associate_device_ip(
    device_id: uuid.UUID,
    payload: DeviceIPCreateInput,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DeviceService = Depends(get_device_service),
) -> DeviceIPResponse:
    """Associate a new active IP or refresh `last_seen_at` if already active on this device."""
    try:
        ip_record = await service.associate_ip(device_id=device_id, data=payload)
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc

    await record_audit_log(
        session=session,
        action="device.ip_associate",
        target_type="device_ip",
        user_id=admin_user.id,
        target_id=str(device_id),
        details={
            "ip_address": ip_record.ip_address,
            "ip_version": ip_record.ip_version,
            "is_primary": ip_record.is_primary,
        },
    )
    return ip_record


@router.delete(
    "/{device_id}/ips/{ip_address}",
    response_model=DeviceIPResponse,
    summary="Deactivate an IP association while preserving history",
)
async def deactivate_device_ip(
    device_id: uuid.UUID,
    ip_address: str,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DeviceService = Depends(get_device_service),
) -> DeviceIPResponse:
    """
    Deactivate an active IP association (`is_active=false`) without deleting history.
    """
    try:
        deactivated = await service.deactivate_ip(
            device_id=device_id, ip_address=ip_address
        )
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc

    await record_audit_log(
        session=session,
        action="device.ip_deactivate",
        target_type="device_ip",
        user_id=admin_user.id,
        target_id=str(device_id),
        details={"ip_address": deactivated.ip_address},
    )
    return deactivated
