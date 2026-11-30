"""
Device Management REST API endpoints (`/api/v1/devices/*`).

Exposes `DeviceService` safely behind administrator JWT authentication
(`require_admin`). Each mutating endpoint owns a single atomic transaction
boundary so the device/IP mutation and its PostgreSQL `audit_logs` record
commit together—or roll back together if either operation fails.
"""

from datetime import datetime
import logging
from typing import Any, Awaitable, Callable, Dict, Optional, TypeVar
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_admin
from app.api.v1.dns import _map_pihole_error, get_dns_provider
from app.db.session import get_db_session
from app.integrations.pihole.base import DNSProvider
from app.integrations.pihole.exceptions import PiholeError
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
from app.schemas.device_activity import (
    DeviceDNSQueryListResponse,
    DeviceDNSStatsResponse,
)
from app.services.device_activity_service import DeviceActivityService
from app.services.device_exceptions import (
    DeviceNotFoundError,
    DeviceServiceError,
    DeviceValidationError,
    DuplicateDeviceConflictError,
)
from app.services.device_service import DeviceService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/devices", tags=["Devices"])

_T = TypeVar("_T")


def get_device_service(
    session: AsyncSession = Depends(get_db_session),
) -> DeviceService:
    """FastAPI dependency constructing `DeviceService` bound to the current session."""
    return DeviceService(session=session)


def get_device_activity_service(
    session: AsyncSession = Depends(get_db_session),
    provider: DNSProvider = Depends(get_dns_provider),
) -> DeviceActivityService:
    """FastAPI dependency constructing `DeviceActivityService` for activity reads."""
    # Inject both database session and configured DNS provider cleanly for test overrides.
    return DeviceActivityService(session=session, provider=provider)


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


async def _run_atomic_mutation(
    session: AsyncSession,
    operation: Callable[[], Awaitable[_T]],
    admin_user: User,
    action: str,
    target_type: str,
    target_id_fn: Callable[[_T], str],
    details_fn: Callable[[_T], Dict[str, Any]],
) -> _T:
    """
    Execute a device/IP mutation and its audit log inside one atomic transaction.

    Note: `require_admin` has already run a SELECT on `session`, so SQLAlchemy's
    autobegin transaction is already open. Calling `flush()` inside the service
    and repository and calling a single `session.commit()` here avoids nested
    transaction errors while guaranteeing full rollback if audit logging fails.
    """
    try:
        result = await operation()
        await record_audit_log(
            session=session,
            action=action,
            target_type=target_type,
            user_id=admin_user.id,
            target_id=target_id_fn(result),
            details=details_fn(result),
        )
        await session.commit()
        return result
    except DeviceServiceError as exc:
        await session.rollback()
        raise _map_device_error(exc) from exc
    except Exception as exc:
        await session.rollback()
        logger.exception("Atomic device operation '%s' failed; rolled back.", action)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Device operation failed due to an internal error.",
        ) from exc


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
    Register a new device with optional initial IPv4/IPv6 addresses atomically.

    Note: `filtering_mode` is saved as configuration metadata only at this stage.
    """
    return await _run_atomic_mutation(
        session=session,
        operation=lambda: service.register_device(payload, commit=False),
        admin_user=admin_user,
        action="device.register",
        target_type="device",
        target_id_fn=lambda created: str(created.id),
        details_fn=lambda created: {
            "name": created.name,
            "device_type": created.device_type.value,
            "ip_count": len(created.ips),
        },
    )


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
    """Partially update device metadata and record audit log in one transaction."""
    return await _run_atomic_mutation(
        session=session,
        operation=lambda: service.update_device(device_id, payload, commit=False),
        admin_user=admin_user,
        action="device.update",
        target_type="device",
        target_id_fn=lambda updated: str(updated.id),
        details_fn=lambda _updated: {"updated_fields": sorted(payload.model_fields_set)},
    )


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
    """Delete a device and record its audit event in the same atomic transaction."""
    await _run_atomic_mutation(
        session=session,
        operation=lambda: service.delete_device(device_id, commit=False),
        admin_user=admin_user,
        action="device.delete",
        target_type="device",
        target_id_fn=lambda _res: str(device_id),
        details_fn=lambda _res: {"deleted": True},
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
    """Associate a new active IP (or refresh `last_seen_at`) and audit atomically."""
    return await _run_atomic_mutation(
        session=session,
        operation=lambda: service.associate_ip(
            device_id=device_id, data=payload, commit=False
        ),
        admin_user=admin_user,
        action="device.ip_associate",
        target_type="device_ip",
        target_id_fn=lambda _ip: str(device_id),
        details_fn=lambda ip_record: {
            "ip_address": ip_record.ip_address,
            "ip_version": ip_record.ip_version,
            "is_primary": ip_record.is_primary,
        },
    )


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
    """Deactivate an active IP association (`is_active=false`) and audit atomically."""
    return await _run_atomic_mutation(
        session=session,
        operation=lambda: service.deactivate_ip(
            device_id=device_id, ip_address=ip_address, commit=False
        ),
        admin_user=admin_user,
        action="device.ip_deactivate",
        target_type="device_ip",
        target_id_fn=lambda _ip: str(device_id),
        details_fn=lambda deactivated: {"ip_address": deactivated.ip_address},
    )


@router.get(
    "/{device_id}/queries",
    response_model=DeviceDNSQueryListResponse,
    summary="List attributed DNS queries for a specific device",
)
async def get_device_dns_queries(
    device_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    from_ts: Optional[datetime] = Query(default=None),
    until_ts: Optional[datetime] = Query(default=None),
    domain: Optional[str] = Query(default=None, max_length=253),
    query_status: Optional[str] = Query(default=None, alias="status", max_length=40),
    _admin: User = Depends(require_admin),
    activity_service: DeviceActivityService = Depends(get_device_activity_service),
) -> DeviceDNSQueryListResponse:
    """
    Retrieve globally merged, bounded DNS queries attributed to `device_id`.

    Delegates historical ownership filtering, cursor-pinned Pi-hole pagination,
    and truncation metadata directly to `DeviceActivityService`. Read-only GET
    endpoints do not write `audit_logs`.
    """
    try:
        return await activity_service.get_device_queries(
            device_id=device_id,
            limit=limit,
            offset=offset,
            from_ts=from_ts,
            until_ts=until_ts,
            domain=domain,
            status=query_status,
        )
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc
    except Exception as exc:
        # Log full traceback server-side while returning a sanitized 500 to callers.
        logger.exception("Failed to fetch DNS queries for device '%s'.", device_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve device DNS queries due to an internal error.",
        ) from exc


@router.get(
    "/{device_id}/stats",
    response_model=DeviceDNSStatsResponse,
    summary="Get bounded DNS query statistics for a specific device",
)
async def get_device_dns_stats(
    device_id: uuid.UUID,
    window_hours: int = Query(default=24, ge=1, le=168),
    _admin: User = Depends(require_admin),
    activity_service: DeviceActivityService = Depends(get_device_activity_service),
) -> DeviceDNSStatsResponse:
    """
    Compute retention-window DNS statistics for `device_id`.

    Exposes blocked/allowed/other counts, unique domains, block rate, and
    bounded-scan truncation metadata without logging audit rows for reads.
    """
    try:
        return await activity_service.get_device_stats(
            device_id=device_id,
            window_hours=window_hours,
        )
    except DeviceServiceError as exc:
        raise _map_device_error(exc) from exc
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc
    except Exception as exc:
        # Never expose raw exception messages or internal stack details in HTTP responses.
        logger.exception("Failed to fetch DNS statistics for device '%s'.", device_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve device DNS statistics due to an internal error.",
        ) from exc
